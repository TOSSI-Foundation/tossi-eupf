// SPDX-FileCopyrightText: 2023-2025 Edgecom LLC
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/config"
	"github.com/TOSSI-Foundation/tossi-eupf/cmd/core/service"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/ebpf"
	"github.com/rs/zerolog/log"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

type AssociationConnector interface {
	getAddress() string
	sendAssociationSetupRequest(connection *PfcpConnection)
}

var pfcpHandlers = PfcpHandlerMap{
	message.MsgTypeHeartbeatRequest:            HandlePfcpHeartbeatRequest,
	message.MsgTypeHeartbeatResponse:           HandlePfcpHeartbeatResponse,
	message.MsgTypeAssociationSetupRequest:     HandlePfcpAssociationSetupRequest,
	message.MsgTypeAssociationSetupResponse:    HandlePfcpAssociationSetupResponse,
	message.MsgTypeAssociationUpdateRequest:    HandlePfcpAssociationUpdateRequest,
	message.MsgTypeAssociationReleaseRequest:   HandlePfcpAssociationReleaseRequest,
	message.MsgTypePFDManagementRequest:        HandlePfcpPFDManagementRequest,
	message.MsgTypeSessionEstablishmentRequest: HandlePfcpSessionEstablishmentRequest,
	message.MsgTypeSessionDeletionRequest:      HandlePfcpSessionDeletionRequest,
	message.MsgTypeSessionModificationRequest:  HandlePfcpSessionModificationRequest,
}

type PfcpConnection struct {
	udpConn           *net.UDPConn
	pfcpHandlerMap    PfcpHandlerMap
	associationMutex  *sync.Mutex
	NodeAssociations  map[string]*NodeAssociation
	nodeId            string
	nodeAddrV4        net.IP
	n3Address         net.IP
	n9Address         net.IP
	mapOperations     ebpf.ForwardingPlaneController
	RecoveryTimestamp time.Time
	featuresOctets    []uint8
	ResourceManager   *service.ResourceManager
	heartbeatFailedC  chan string
	nodes             []AssociationConnector
	appPFDs           map[string]AppPFD // application PFDs from PFD Management (app-id -> flow descs)
	appPFDsMutex      sync.Mutex
}

func (connection *PfcpConnection) GetAssociation(assocAddr string) *NodeAssociation {
	if assoc, ok := connection.NodeAssociations[assocAddr]; ok {
		return assoc
	}
	return nil
}

func NewPfcpConnection(addr string, nodeId string, n3Ip string, n9Ip string, mapOperations ebpf.ForwardingPlaneController, resourceManager *service.ResourceManager) (*PfcpConnection, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		log.Warn().Err(err).Msg("PFCP address could not be resolved")
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Warn().Err(err).Msg("PFCP socket could not be opened")
		return nil, err
	}

	n3Addr := net.ParseIP(n3Ip)
	if n3Addr == nil {
		return nil, fmt.Errorf("failed to parse N3 IP address ID: %s", n3Ip)
	}
	n9Addr := net.ParseIP(n9Ip)
	if n9Addr == nil {
		return nil, fmt.Errorf("failed to parse N9 IP address ID: %s", n9Ip)
	}

	log.Info().Stringer("pfcp_addr", udpAddr).Str("node_id", nodeId).Stringer("n3_addr", n3Addr).Stringer("n9_addr", n9Addr).Msg("PFCP server starting")

	featuresOctets := []uint8{0, 0, 0}
	featuresOctets[1] = setBit(featuresOctets[1], 0)
	featuresOctets[0] = setBit(featuresOctets[0], 5) // PFDM: PFD Management procedure supported (octet 5 bit 6)
	if config.Conf.FeatureFTUP {
		featuresOctets[0] = setBit(featuresOctets[0], 4)
	}
	if config.Conf.FeatureUEIP {
		featuresOctets[2] = setBit(featuresOctets[2], 2)
	}

	return &PfcpConnection{
		udpConn:           udpConn,
		pfcpHandlerMap:    pfcpHandlers,
		associationMutex:  &sync.Mutex{},
		NodeAssociations:  map[string]*NodeAssociation{},
		nodeId:            nodeId,
		nodeAddrV4:        udpAddr.IP,
		n3Address:         n3Addr,
		n9Address:         n9Addr,
		mapOperations:     mapOperations,
		RecoveryTimestamp: time.Now(),
		featuresOctets:    featuresOctets,
		ResourceManager:   resourceManager,
		heartbeatFailedC:  make(chan string),
		nodes:             []AssociationConnector{},
		appPFDs:           map[string]AppPFD{},
	}, nil
}

func (connection *PfcpConnection) SetRemoteNodes(nodes []AssociationConnector) {
	connection.nodes = nodes
}

func (connection *PfcpConnection) Run() {

	ticker := time.NewTicker(time.Duration(config.Conf.AssociationSetupTimeout) * time.Second)
	buf := make([]byte, 1500)

	for {
		select {
		case <-ticker.C:
			connection.RefreshAssociations()
		case associationAddr := <-connection.heartbeatFailedC:
			connection.DeleteAssociation(associationAddr)
		default:
			_ = connection.udpConn.SetReadDeadline(time.Now().Add(time.Second))
			n, addr, err := connection.Receive(buf)
			if err != nil {
				if err.(*net.OpError).Timeout() {
					continue
				}
				log.Warn().Err(err).Msg("PFCP socket read failed")
				time.Sleep(1 * time.Second)
				continue
			}
			log.Debug().Interface("bytes", n).Stringer("smf_addr", addr).Msg("PFCP message received")
			connection.Handle(buf[:n], addr)
		}
	}
}

func (connection *PfcpConnection) Close() {
	connection.udpConn.Close()
}

func (connection *PfcpConnection) Receive(b []byte) (n int, addr *net.UDPAddr, err error) {
	return connection.udpConn.ReadFromUDP(b)
}

func (connection *PfcpConnection) Handle(b []byte, addr *net.UDPAddr) {
	err := connection.pfcpHandlerMap.Handle(connection, b, addr)
	if err != nil {
		log.Warn().Err(err).Msg("PFCP message not handled")
	}
}

func (connection *PfcpConnection) Send(b []byte, addr *net.UDPAddr) (int, error) {
	return connection.udpConn.WriteTo(b, addr)
}

func (connection *PfcpConnection) SendMessage(msg message.Message, addr *net.UDPAddr) error {
	responseBytes := make([]byte, msg.MarshalLen())
	if err := msg.MarshalTo(responseBytes); err != nil {
		log.Warn().Err(err).Str("type", msg.MessageTypeName()).Stringer("smf_addr", addr).Msg("PFCP message could not be encoded")
		return err
	}
	if _, err := connection.Send(responseBytes, addr); err != nil {
		log.Warn().Err(err).Str("type", msg.MessageTypeName()).Stringer("smf_addr", addr).Msg("PFCP message not sent")
		return err
	}
	return nil
}

func (connection *PfcpConnection) RefreshAssociations() {
	for _, node := range connection.nodes {
		if connection.GetAssociation(node.getAddress()) == nil {
			node.sendAssociationSetupRequest(connection)
		}
	}
}

// DeleteAssociation deletes an association and all sessions associated with it.
func (connection *PfcpConnection) DeleteAssociation(assocAddr string) {
	assoc := connection.GetAssociation(assocAddr)
	log.Info().Str("smf_addr", assocAddr).Msg("Expired PFCP association removed")
	for sessionId, session := range assoc.Sessions {
		log.Info().Msgf("Deleting session: %d", sessionId)
		connection.DeleteSession(session)
	}
	delete(connection.NodeAssociations, assocAddr)
}

// DeleteSession deletes a session and all PDRs, FARs and QERs associated with it.
func (connection *PfcpConnection) DeleteSession(session *Session) {
	for _, far := range session.FARs {
		_ = connection.mapOperations.DeleteFar(far.GlobalId)
	}
	for _, qer := range session.QERs {
		_ = connection.mapOperations.DeleteQer(qer.GlobalId)
	}
	pdrContext := NewPDRCreationContext(session, connection.ResourceManager)
	for _, PDR := range session.PDRs {
		_ = pdrContext.deletePDR(PDR, connection.mapOperations)
	}
}

func (connection *PfcpConnection) GetSessionCount() int {
	count := 0
	for _, assoc := range connection.NodeAssociations {
		count += len(assoc.Sessions)
	}
	return count
}

func (connection *PfcpConnection) GetAssiciationCount() int {
	return len(connection.NodeAssociations)
}

func (connection *PfcpConnection) ReleaseResources(seID uint64) {
	if connection.ResourceManager == nil {
		return
	}

	if connection.ResourceManager.IPAM != nil {
		connection.ResourceManager.IPAM.ReleaseIP(seID)
	}

	if connection.ResourceManager.FTEIDM != nil {
		connection.ResourceManager.FTEIDM.ReleaseTEID(seID)
	}
}

type DefaultAssociationConnector struct {
	address string
}

func NewDefaultAssociationConnector(address string) *DefaultAssociationConnector {
	return &DefaultAssociationConnector{
		address: address,
	}
}

func (connector *DefaultAssociationConnector) getAddress() string {
	return connector.address
}

func (connector *DefaultAssociationConnector) sendAssociationSetupRequest(connection *PfcpConnection) {

	associationAddr := connector.getAddress()
	AssociationSetupRequest := message.NewAssociationSetupRequest(0,
		newIeNodeID(connection.nodeId),
		ie.NewRecoveryTimeStamp(connection.RecoveryTimestamp),
		ie.NewUPFunctionFeatures(connection.featuresOctets[:]...),
	)
	log.Info().Str("smf_addr", associationAddr).Msg("PFCP association setup request sent to the SMF")

	udpAddr, err := net.ResolveUDPAddr("udp", associationAddr+":8805")
	if err != nil {
		log.Error().Str("smf_addr", associationAddr).Err(err).Msg("SMF address could not be resolved")
		return
	}
	if err := connection.SendMessage(AssociationSetupRequest, udpAddr); err != nil {
		log.Warn().Err(err).Msg("PFCP association setup request not sent")
	}
}
