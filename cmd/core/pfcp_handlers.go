// SPDX-FileCopyrightText: 2023-2025 Edgecom LLC
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"fmt"
	"net"
	"time"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/config"
	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

type PfcpFunc func(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error)

type PfcpHandlerMap map[uint8]PfcpFunc

func (handlerMap PfcpHandlerMap) Handle(conn *PfcpConnection, buf []byte, addr *net.UDPAddr) error {
	log.Debug().Stringer("smf_addr", addr).Msg("Handling a PFCP message")
	incomingMsg, err := message.Parse(buf)
	if err != nil {
		log.Warn().Hex("message", buf).Err(err).Msg("Undecodable PFCP message ignored")
		return err
	}
	PfcpMessageRx.WithLabelValues(incomingMsg.MessageTypeName()).Inc()
	if handler, ok := handlerMap[incomingMsg.MessageType()]; ok {
		startTime := time.Now()
		// TODO: Trim port as a workaround for NAT changing the port. Explore proper solutions.
		stringIpAddr := addr.IP.String()
		outgoingMsg, err := handler(conn, incomingMsg, stringIpAddr)
		if err != nil {
			log.Warn().Err(err).Msg("PFCP message not handled")
			return err
		}
		duration := time.Since(startTime)
		UpfMessageRxLatency.WithLabelValues(incomingMsg.MessageTypeName()).Observe(float64(duration.Microseconds()))
		// Now assumption that all handlers will return a message to send is not true.
		if outgoingMsg != nil {
			PfcpMessageTx.WithLabelValues(outgoingMsg.MessageTypeName()).Inc()
			return conn.SendMessage(outgoingMsg, addr)
		}
		return nil
	} else {
		log.Warn().Str("type", incomingMsg.MessageTypeName()).Str("message", fmt.Sprint(incomingMsg)).Stringer("smf_addr", addr).Msg("Unexpected PFCP message")
	}
	return nil
}

func setBit(n uint8, pos uint) uint8 {
	n |= (1 << pos)
	return n
}

// https://www.etsi.org/deliver/etsi_ts/129200_129299/129244/16.04.00_60/ts_129244v160400p.pdf page 95
func HandlePfcpAssociationSetupRequest(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	asreq := msg.(*message.AssociationSetupRequest)
	log.Info().Str("smf_addr", addr).Msg("PFCP association setup request received")
	if asreq.NodeID == nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup request has no node ID")
		// Reject with cause

		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEMissing)).Inc()
		asres := message.NewAssociationSetupResponse(asreq.SequenceNumber,
			ie.NewCause(ie.CauseMandatoryIEMissing),
		)
		return asres, nil
	}
	printAssociationSetupRequest(asreq)
	// Get NodeID
	remoteNodeID, err := asreq.NodeID.NodeID()
	if err != nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup request has an invalid node ID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEIncorrect)).Inc()
		asres := message.NewAssociationSetupResponse(asreq.SequenceNumber,
			ie.NewCause(ie.CauseMandatoryIEIncorrect),
		)
		return asres, nil
	}

	// Recovery Time Stamp
	if asreq.RecoveryTimeStamp == nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup request has no recovery timestamp")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEMissing)).Inc()
		asres := message.NewAssociationSetupResponse(asreq.SequenceNumber,
			ie.NewCause(ie.CauseMandatoryIEMissing),
		)
		return asres, nil
	}
	_, err = asreq.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup request has an invalid recovery timestamp")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEIncorrect)).Inc()
		asres := message.NewAssociationSetupResponse(asreq.SequenceNumber,
			ie.NewCause(ie.CauseMandatoryIEIncorrect),
		)
		return asres, nil
	}

	// If the PFCP Association Setup Request contains a Node ID for which a PFCP association was already established
	// proceed with establishing the new PFCP association (regardless of the Recovery AssociationStart received in the request), overwriting the existing association;
	// if the request is accepted:
	// shall store the Node ID of the CP function as the identifier of the PFCP association;

	// Check if the PFCP Association Setup Request contains a Node ID for which a PFCP association was already established
	conn.associationMutex.Lock()
	defer conn.associationMutex.Unlock()
	if _, ok := conn.NodeAssociations[addr]; ok {
		log.Warn().Str("smf_node_id", remoteNodeID).Str("smf_addr", addr).Msg("PFCP association with this SMF already exists: it is set up again")
		// retain the PFCP sessions that were established with the existing PFCP association and that are requested to be retained, if the PFCP Session Retention Information IE was received in the request; otherwise, delete the PFCP sessions that were established with the existing PFCP association;
		//log.Warn().Msg("Sessions of the old association are not kept: session retention is not supported yet")
	} else {
		// Create RemoteNode from AssociationSetupRequest
		remoteNode := NewNodeAssociation(remoteNodeID, addr)
		// Add or replace RemoteNode to NodeAssociationMap
		conn.NodeAssociations[addr] = remoteNode

		log.Info().Str("smf_node_id", remoteNode.ID).Str("smf_addr", remoteNode.Addr).Msg("PFCP association saved")
		if config.Conf.HeartbeatTimeout != 0 {
			go remoteNode.ScheduleHeartbeat(conn)
		}
	}

	// shall send a PFCP Association Setup Response including:
	asres := message.NewAssociationSetupResponse(asreq.SequenceNumber,
		ie.NewCause(ie.CauseRequestAccepted), // a successful cause
		newIeNodeID(conn.nodeId),             // its Node ID;
		ie.NewRecoveryTimeStamp(conn.RecoveryTimestamp),
		ie.NewUPFunctionFeatures(conn.featuresOctets[:]...),
	)

	// Send AssociationSetupResponse
	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()
	return asres, nil
}

func HandlePfcpAssociationUpdateRequest(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	asreq := msg.(*message.AssociationUpdateRequest)
	log.Info().Str("smf_addr", addr).Msg("PFCP association update request received")
	if asreq.NodeID == nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association update request has no node ID")
		// Reject with cause

		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEMissing)).Inc()
		asres := message.NewAssociationUpdateResponse(asreq.SequenceNumber,
			ie.NewCause(ie.CauseMandatoryIEMissing),
		)
		return asres, nil
	}
	printAssociationUpdateRequest(asreq)
	// Get NodeID
	remoteNodeID, err := asreq.NodeID.NodeID()
	if err != nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association update request has an invalid node ID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEIncorrect)).Inc()
		asres := message.NewAssociationUpdateResponse(asreq.SequenceNumber,
			ie.NewCause(ie.CauseMandatoryIEIncorrect),
		)
		return asres, nil
	}

	conn.associationMutex.Lock()
	defer conn.associationMutex.Unlock()
	if _, ok := conn.NodeAssociations[addr]; !ok {
		log.Warn().Str("smf_node_id", remoteNodeID).Str("smf_addr", addr).Msg("No PFCP association with this SMF")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseNoEstablishedPFCPAssociation)).Inc()
		asres := message.NewAssociationUpdateResponse(asreq.SequenceNumber,
			ie.NewCause(ie.CauseNoEstablishedPFCPAssociation),
		)
		return asres, nil
	}

	// shall send a PFCP Association Update Response including:
	asres := message.NewAssociationUpdateResponse(asreq.SequenceNumber,
		newIeNodeID(conn.nodeId),             // its Node ID;
		ie.NewCause(ie.CauseRequestAccepted), // a successful cause
	)

	// Send AssociationUpdateResponse
	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()
	return asres, nil
}

// HandlePfcpAssociationReleaseRequest implements the PFCP Association Release
// procedure (TS 29.244 6.2.8). On a valid request it tears down the association
// and every session under it, then replies with a successful cause.
func HandlePfcpAssociationReleaseRequest(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	arreq := msg.(*message.AssociationReleaseRequest)
	log.Info().Str("smf_addr", addr).Msg("PFCP association release request received")
	if arreq.NodeID == nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association release request has no node ID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEMissing)).Inc()
		return message.NewAssociationReleaseResponse(arreq.SequenceNumber,
			newIeNodeID(conn.nodeId),
			ie.NewCause(ie.CauseMandatoryIEMissing),
		), nil
	}
	remoteNodeID, err := arreq.NodeID.NodeID()
	if err != nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association release request has an invalid node ID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEIncorrect)).Inc()
		return message.NewAssociationReleaseResponse(arreq.SequenceNumber,
			newIeNodeID(conn.nodeId),
			ie.NewCause(ie.CauseMandatoryIEIncorrect),
		), nil
	}

	conn.associationMutex.Lock()
	defer conn.associationMutex.Unlock()
	if _, ok := conn.NodeAssociations[addr]; !ok {
		log.Warn().Str("smf_node_id", remoteNodeID).Str("smf_addr", addr).Msg("No PFCP association with this SMF")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseNoEstablishedPFCPAssociation)).Inc()
		return message.NewAssociationReleaseResponse(arreq.SequenceNumber,
			newIeNodeID(conn.nodeId),
			ie.NewCause(ie.CauseNoEstablishedPFCPAssociation),
		), nil
	}

	// Release: delete the association and all of its sessions (reuses the prune path).
	conn.DeleteAssociation(addr)
	log.Info().Str("smf_node_id", remoteNodeID).Str("smf_addr", addr).Msg("PFCP association released")

	arres := message.NewAssociationReleaseResponse(arreq.SequenceNumber,
		newIeNodeID(conn.nodeId),             // its Node ID
		ie.NewCause(ie.CauseRequestAccepted), // a successful cause
	)
	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()
	return arres, nil
}

func newIeNodeID(nodeID string) *ie.IE {
	ip := net.ParseIP(nodeID)
	if ip != nil {
		if ip.To4() != nil {
			return ie.NewNodeID(nodeID, "", "")
		}
		return ie.NewNodeID("", nodeID, "")
	}
	return ie.NewNodeID("", "", nodeID)
}

func HandlePfcpAssociationSetupResponse(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	asres := msg.(*message.AssociationSetupResponse)
	log.Info().Str("smf_addr", addr).Msg("PFCP association setup response received")

	// Node ID
	if asres.NodeID == nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup response has no node ID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEMissing)).Inc()
		return nil, nil
	}
	remoteNodeID, err := asres.NodeID.NodeID()
	if err != nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup response has an invalid node ID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEIncorrect)).Inc()
		return nil, err
	}

	// Cause
	if asres.Cause == nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup response has no cause")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEMissing)).Inc()
		return nil, nil
	}
	cause, err := asres.Cause.Cause()
	if err != nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup response has an invalid cause")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEIncorrect)).Inc()
		return nil, err
	}
	if cause != ie.CauseRequestAccepted {
		log.Warn().Str("smf_addr", addr).Str("cause", causeToString(cause)).Msg("PFCP association setup refused by the SMF")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(cause)).Inc()
		return nil, nil
	}

	// CP Function Features
	if asres.CPFunctionFeatures == nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP association setup response has no CP function features")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseConditionalIEMissing)).Inc()
		return nil, nil
	}
	cpFunctionFeatures, err := asres.CPFunctionFeatures.CPFunctionFeatures()
	if err != nil {
		log.Warn().Str("smf_addr", addr).Str("cp_features", fmt.Sprintf("%b", cpFunctionFeatures)).Msg("PFCP association setup response has invalid CP function features")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseConditionalIEMissing)).Inc()
		return nil, err
	}
	log.Info().Str("smf_addr", addr).Str("cp_features", fmt.Sprintf("%b", cpFunctionFeatures)).Msg("CP function features of the SMF received")

	// Check if the PFCP Association Setup Request contains a Node ID for which a PFCP association was already established
	conn.associationMutex.Lock()
	defer conn.associationMutex.Unlock()
	if _, ok := conn.NodeAssociations[addr]; ok {
		log.Warn().Str("smf_node_id", remoteNodeID).Str("smf_addr", addr).Msg("PFCP association with this SMF already exists: it is set up again")
		// retain the PFCP sessions that were established with the existing PFCP association and that are requested to be retained, if the PFCP Session Retention Information IE was received in the request; otherwise, delete the PFCP sessions that were established with the existing PFCP association;
		//log.Warn().Msg("Sessions of the old association are not kept: session retention is not supported yet")
	} else {
		// Create RemoteNode from AssociationSetupResponse
		remoteNode := NewNodeAssociation(remoteNodeID, addr)
		// Add or replace RemoteNode to NodeAssociationMap
		conn.NodeAssociations[addr] = remoteNode
		log.Info().Str("smf_node_id", remoteNode.ID).Str("smf_addr", remoteNode.Addr).Msg("PFCP association saved")

		if config.Conf.HeartbeatTimeout != 0 {
			go remoteNode.ScheduleHeartbeat(conn)
		}
	}

	return nil, nil
}
