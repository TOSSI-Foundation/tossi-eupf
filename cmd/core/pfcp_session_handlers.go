// SPDX-FileCopyrightText: 2023-2025 Edgecom LLC
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/ebpf"

	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"golang.org/x/exp/slices"
)

var errMandatoryIeMissing = fmt.Errorf("mandatory IE missing")
var errNoEstablishedAssociation = fmt.Errorf("no established association")

func HandlePfcpSessionEstablishmentRequest(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	req := msg.(*message.SessionEstablishmentRequest)
	log.Info().Str("smf_addr", addr).Msg("PFCP session establishment request received")
	remoteSEID, err := validateRequest(req.NodeID, req.CPFSEID)
	if err != nil {
		log.Warn().Str("smf_addr", addr).Msg("PFCP session establishment rejected: no node ID or F-SEID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseMandatoryIEMissing)).Inc()
		return message.NewSessionEstablishmentResponse(0, 0, 0, req.Sequence(), 0, newIeNodeID(conn.nodeId), convertErrorToIeCause(err)), nil
	}

	association, ok := conn.NodeAssociations[addr]
	if !ok {
		log.Warn().Str("smf_addr", addr).Msg("PFCP session establishment rejected: no PFCP association with this SMF")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseNoEstablishedPFCPAssociation)).Inc()
		return message.NewSessionEstablishmentResponse(0, 0, 0, req.Sequence(), 0, newIeNodeID(conn.nodeId), ie.NewCause(ie.CauseNoEstablishedPFCPAssociation)), nil
	}

	localSEID := association.NewLocalSEID()

	session := NewSession(localSEID, remoteSEID.SEID)

	printSessionEstablishmentRequest(req)
	// #TODO: Implement rollback on error
	createdPDRs := []SPDRInfo{}
	pdrContext := NewPDRCreationContext(session, conn.ResourceManager)

	err = func() error {
		mapOperations := conn.mapOperations
		for _, far := range req.CreateFAR {
			farInfo, err := composeFarInfo(far, ebpf.FarInfo{})
			if err != nil {
				log.Error().Err(err).Msg("FAR could not be read from the request")
				return err
			}

			farid, _ := far.FARID()
			log.Info().Interface("far_id", farid).Interface("far", farInfo).Msg("FAR saved")
			if internalId, err := mapOperations.NewFar(farInfo); err == nil {
				session.NewFar(farid, internalId, farInfo)
			} else {
				log.Error().Err(err).Msg("FAR could not be written to the datapath")
				return err
			}
		}

		for _, qer := range req.CreateQER {
			qerInfo := ebpf.QerInfo{}
			qerId, err := qer.QERID()
			if err != nil {
				return fmt.Errorf("QER ID missing")
			}
			updateQer(&qerInfo, qer)
			log.Info().Interface("qer_id", qerId).Interface("qer", qerInfo).Msg("QER saved")
			if internalId, err := mapOperations.NewQer(qerInfo); err == nil {
				session.NewQer(qerId, internalId, qerInfo)
			} else {
				log.Error().Err(err).Msg("QER could not be written to the datapath")
				return err
			}
		}

		for _, urr := range req.CreateURR {
			urrInfo := ebpf.UrrInfo{}
			urrId, err := urr.URRID()
			if err != nil {
				return fmt.Errorf("URR ID missing")
			}
			updateUrr(&urrInfo, urr)
			log.Info().Interface("urr_id", urrId).Interface("urr", urrInfo).Msg("URR saved")
			if internalId, err := mapOperations.NewUrr(urrInfo); err == nil {
				session.NewUrr(urrId, internalId, urrInfo)
				// Time Threshold -> report on elapsed duration (handled in Go, wall-clock).
				if td, err := urr.TimeThreshold(); err == nil && td > 0 {
					session.SetUrrTimeThreshold(urrId, uint32(td.Seconds()))
				}
			} else {
				log.Error().Err(err).Msg("URR could not be written to the datapath")
				return err
			}
		}

		for _, pdr := range req.CreatePDR {
			// PDR should be created last, because we need to reference FARs and QERs global id
			pdrId, err := pdr.PDRID()
			if err != nil {
				return fmt.Errorf("PDR ID missing")
			}

			spdrInfo := SPDRInfo{PdrID: uint32(pdrId)}

			if err := pdrContext.extractPDR(pdr, &spdrInfo); err == nil {
				session.PutPDR(spdrInfo.PdrID, spdrInfo)
				if err := applyPDR(spdrInfo, mapOperations); err == nil {
					createdPDRs = append(createdPDRs, spdrInfo)
				} else {
					return err
				}
			} else {
				log.Error().Err(err).Msg("PDR could not be read from the request")
				return err
			}
		}

		return nil
	}()

	if err != nil {
		log.Warn().Err(err).Str("smf_addr", addr).Msg("PFCP session establishment rejected: its rules could not be applied")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
		return message.NewSessionEstablishmentResponse(0, 0, remoteSEID.SEID, req.Sequence(), 0, newIeNodeID(conn.nodeId), ie.NewCause(ie.CauseRuleCreationModificationFailure)), nil
	}

	// Reassigning is the best I can think of for now
	association.Sessions[localSEID] = session
	conn.NodeAssociations[addr] = association

	additionalIEs := []*ie.IE{
		newIeNodeID(conn.nodeId),
		ie.NewCause(ie.CauseRequestAccepted),
		ie.NewFSEID(localSEID, cloneIP(conn.nodeAddrV4), nil),
	}

	pdrIEs := processCreatedPDRs(createdPDRs, cloneIP(conn.n3Address))
	additionalIEs = append(additionalIEs, pdrIEs...)

	// Send SessionEstablishmentResponse
	estResp := message.NewSessionEstablishmentResponse(0, 0, remoteSEID.SEID, req.Sequence(), 0, additionalIEs...)
	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()
	log.Info().Str("smf_addr", addr).Interface("smf_seid", remoteSEID.SEID).Msg("PFCP session established")
	return estResp, nil
}

func HandlePfcpSessionDeletionRequest(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	req := msg.(*message.SessionDeletionRequest)
	log.Info().Str("smf_addr", addr).Msg("PFCP session deletion request received")
	association, ok := conn.NodeAssociations[addr]
	if !ok {
		log.Warn().Str("smf_addr", addr).Msg("PFCP session deletion rejected: no PFCP association with this SMF")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseNoEstablishedPFCPAssociation)).Inc()
		return message.NewSessionDeletionResponse(0, 0, 0, req.Sequence(), 0, ie.NewCause(ie.CauseNoEstablishedPFCPAssociation)), nil
	}
	printSessionDeleteRequest(req)

	session, ok := association.Sessions[req.SEID()]
	if !ok {
		log.Warn().Str("smf_addr", addr).Interface("seid", req.SEID()).Msg("PFCP session deletion rejected: unknown SEID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseSessionContextNotFound)).Inc()
		return message.NewSessionDeletionResponse(0, 0, 0, req.Sequence(), 0, ie.NewCause(ie.CauseSessionContextNotFound)), nil
	}
	deletedURRs := make([]*ie.IE, 0, len(session.URRs))
	mapOperations := conn.mapOperations
	pdrContext := NewPDRCreationContext(session, conn.ResourceManager)
	for _, pdrInfo := range session.PDRs {
		if err := pdrContext.deletePDR(pdrInfo, mapOperations); err != nil {
			PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
			return message.NewSessionDeletionResponse(0, 0, 0, req.Sequence(), 0, ie.NewCause(ie.CauseRuleCreationModificationFailure)), err
		}
	}
	for _, farInfo := range session.FARs {
		if err := mapOperations.DeleteFar(farInfo.GlobalId); err != nil {
			PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
			return message.NewSessionDeletionResponse(0, 0, 0, req.Sequence(), 0, ie.NewCause(ie.CauseRuleCreationModificationFailure)), err
		}
	}
	for _, qerInfo := range session.QERs {
		if err := mapOperations.DeleteQer(qerInfo.GlobalId); err != nil {
			PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
			return message.NewSessionDeletionResponse(0, 0, 0, req.Sequence(), 0, ie.NewCause(ie.CauseRuleCreationModificationFailure)), err
		}
	}
	for id, urr := range session.URRs {
		err, urrInfo := mapOperations.DeleteUrr(urr.GlobalId)
		if err != nil {
			log.Error().Interface("urr_id", id).Err(err).Msg("URR could not be removed from the datapath")
			continue
		}
		urr.ReportSeqNumber = urr.ReportSeqNumber + 1
		// Final usage report: bytes + packet counts (0x3F = TOVOL|ULVOL|DLVOL|TONOP|ULNOP|DLNOP)
		// plus a Duration Measurement (elapsed since the URR was installed), consistent with the
		// threshold/quota/time Session Reports.
		totalVol := urrInfo.UplinkVolume + urrInfo.DownlinkVolume
		totalPkts := urrInfo.UplinkPackets + urrInfo.DownlinkPackets
		deletedURRs = append(deletedURRs, ie.NewUsageReportWithinSessionDeletionResponse(
			ie.NewURRID(id),
			ie.NewURSEQN(urr.ReportSeqNumber),
			ie.NewUsageReportTrigger([]uint8{0, 1 << 3, 0}...),
			ie.NewEndTime(time.Now()),
			ie.NewVolumeMeasurement(0x3F, totalVol, urrInfo.UplinkVolume, urrInfo.DownlinkVolume,
				totalPkts, urrInfo.UplinkPackets, urrInfo.DownlinkPackets),
			ie.NewDurationMeasurement(time.Since(urr.StartTime)),
		))
	}

	additionalIEs := []*ie.IE{
		ie.NewCause(ie.CauseRequestAccepted),
	}
	if len(deletedURRs) != 0 {
		additionalIEs = append(additionalIEs, deletedURRs...)
	}

	log.Info().Msgf("Deleting session: %d", req.SEID())
	delete(association.Sessions, req.SEID())

	conn.ReleaseResources(req.SEID())

	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()
	delResp := message.NewSessionDeletionResponse(0, 0, session.RemoteSEID, req.Sequence(), 0, additionalIEs...)
	return delResp, nil
}

func HandlePfcpSessionModificationRequest(conn *PfcpConnection, msg message.Message, addr string) (message.Message, error) {
	req := msg.(*message.SessionModificationRequest)
	log.Info().Str("smf_addr", addr).Msg("PFCP session modification request received")

	log.Info().Str("smf_addr", addr).Msg("Looking up the PFCP association")
	association, ok := conn.NodeAssociations[addr]
	if !ok {
		log.Warn().Str("smf_addr", addr).Msg("PFCP session modification rejected: no PFCP association with this SMF")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseNoEstablishedPFCPAssociation)).Inc()
		return message.NewSessionModificationResponse(0, 0, req.SEID(), req.Sequence(), 0, ie.NewCause(ie.CauseNoEstablishedPFCPAssociation)), nil
	}

	log.Info().Interface("seid", req.SEID()).Msg("Looking up the PFCP session")
	session, ok := association.Sessions[req.SEID()]
	if !ok {
		log.Warn().Str("smf_addr", addr).Interface("seid", req.SEID()).Msg("PFCP session modification rejected: unknown SEID")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseSessionContextNotFound)).Inc()
		return message.NewSessionModificationResponse(0, 0, 0, req.Sequence(), 0, ie.NewCause(ie.CauseSessionContextNotFound)), nil
	}

	// This IE shall be present if the CP function decides to change its F-SEID for the PFCP session. The UP function
	// shall use the new CP F-SEID for subsequent PFCP Session related messages for this PFCP Session
	if req.CPFSEID != nil {
		remoteSEID, err := req.CPFSEID.FSEID()
		if err == nil {
			session.RemoteSEID = remoteSEID.SEID

			association.Sessions[req.SEID()] = session // FIXME
			conn.NodeAssociations[addr] = association  // FIXME
		}
	}

	printSessionModificationRequest(req)

	// #TODO: Implement rollback on error
	createdPDRs := []SPDRInfo{}
	removedURRs := make([]*ie.IE, 0, len(req.RemoveURR))
	pdrContext := NewPDRCreationContext(session, conn.ResourceManager)

	err := func() error {
		mapOperations := conn.mapOperations

		for _, far := range req.CreateFAR {
			farInfo, err := composeFarInfo(far, ebpf.FarInfo{})
			if err != nil {
				log.Warn().Err(err).Msg("FAR could not be read from the request")
				return err
			}

			farid, _ := far.FARID()
			log.Info().Interface("far_id", farid).Interface("far", farInfo).Msg("FAR saved")
			if internalId, err := mapOperations.NewFar(farInfo); err == nil {
				session.NewFar(farid, internalId, farInfo)
			} else {
				log.Error().Err(err).Msg("FAR could not be written to the datapath")
				return err
			}
		}

		for _, far := range req.UpdateFAR {
			farid, err := far.FARID()
			if err != nil {
				return err
			}
			sFarInfo := session.GetFar(farid)
			sFarInfo.FarInfo, err = composeFarInfo(far, sFarInfo.FarInfo)
			if err != nil {
				log.Warn().Err(err).Msg("FAR could not be read from the request")
				return err
			}
			log.Info().Interface("far_id", farid).Interface("far", sFarInfo).Msg("FAR updated")
			session.UpdateFar(farid, sFarInfo.FarInfo)
			if err := mapOperations.UpdateFar(sFarInfo.GlobalId, sFarInfo.FarInfo); err != nil {
				log.Error().Err(err).Msg("FAR could not be updated in the datapath")
				return err
			}
		}

		for _, far := range req.RemoveFAR {
			farid, _ := far.FARID()
			log.Info().Interface("far_id", farid).Msg("FAR removed")
			sFarInfo := session.RemoveFar(farid)
			if err := mapOperations.DeleteFar(sFarInfo.GlobalId); err != nil {
				log.Error().Err(err).Msg("FAR could not be removed from the datapath")
				return err
			}
		}

		for _, qer := range req.CreateQER {
			qerInfo := ebpf.QerInfo{}
			qerId, err := qer.QERID()
			if err != nil {
				return fmt.Errorf("QER ID missing")
			}
			updateQer(&qerInfo, qer)
			log.Info().Interface("qer_id", qerId).Interface("qer", qerInfo).Msg("QER saved")
			if internalId, err := mapOperations.NewQer(qerInfo); err == nil {
				session.NewQer(qerId, internalId, qerInfo)
			} else {
				log.Error().Err(err).Msg("QER could not be written to the datapath")
				return err
			}
		}

		for _, qer := range req.UpdateQER {
			qerId, err := qer.QERID() // Probably will be used as ebpf map key
			if err != nil {
				return fmt.Errorf("QER ID missing")
			}
			sQerInfo := session.GetQer(qerId)
			updateQer(&sQerInfo.QerInfo, qer)
			log.Info().Interface("qer_id", qerId).Interface("qer", sQerInfo).Msg("QER updated")
			session.UpdateQer(qerId, sQerInfo.QerInfo)
			if err := mapOperations.UpdateQer(sQerInfo.GlobalId, sQerInfo.QerInfo); err != nil {
				log.Error().Err(err).Msg("QER could not be updated in the datapath")
				return err
			}
		}

		for _, qer := range req.RemoveQER {
			qerId, err := qer.QERID()
			if err != nil {
				return fmt.Errorf("QER ID missing")
			}
			log.Info().Interface("qer_id", qerId).Msg("QER removed")
			sQerInfo := session.RemoveQer(qerId)
			if err := mapOperations.DeleteQer(sQerInfo.GlobalId); err != nil {
				log.Error().Err(err).Msg("QER could not be removed from the datapath")
				return err
			}
		}

		for _, urr := range req.CreateURR {
			urrInfo := ebpf.UrrInfo{}
			urrId, err := urr.URRID()
			if err != nil {
				return fmt.Errorf("URR ID missing")
			}
			updateUrr(&urrInfo, urr)
			log.Info().Interface("urr_id", urrId).Interface("urr", urrInfo).Msg("URR saved")
			if internalId, err := mapOperations.NewUrr(urrInfo); err == nil {
				session.NewUrr(urrId, internalId, urrInfo)
				// Time Threshold -> report on elapsed duration (handled in Go, wall-clock).
				if td, err := urr.TimeThreshold(); err == nil && td > 0 {
					session.SetUrrTimeThreshold(urrId, uint32(td.Seconds()))
				}
			} else {
				log.Error().Err(err).Msg("URR could not be written to the datapath")
				return err
			}
		}

		for _, urr := range req.UpdateURR {
			urrId, err := urr.URRID()
			if err != nil {
				return fmt.Errorf("URR ID missing")
			}
			sUrrInfo := session.GetUrr(urrId)
			updateUrr(&sUrrInfo.UrrInfo, urr)
			log.Info().Interface("urr_id", urrId).Interface("urr", sUrrInfo).Msg("URR updated")
			session.UpdateUrr(urrId, sUrrInfo.UrrInfo)
			if err := mapOperations.UpdateUrr(sUrrInfo.GlobalId, sUrrInfo.UrrInfo); err != nil {
				log.Error().Err(err).Msg("URR could not be updated in the datapath")
				return err
			}
		}

		for _, urr := range req.RemoveURR {
			urrId, err := urr.URRID()
			if err != nil {
				return fmt.Errorf("URR ID missing")
			}
			log.Info().Interface("urr_id", urrId).Msg("URR removed")
			sUrrInfo := session.RemoveUrr(urrId)

			err, urrInfo := mapOperations.DeleteUrr(sUrrInfo.GlobalId)
			if err != nil {
				log.Error().Err(err).Msg("URR could not be removed from the datapath")
				return err
			}

			sUrrInfo.ReportSeqNumber = sUrrInfo.ReportSeqNumber + 1
			removedURRs = append(removedURRs, ie.NewUsageReportWithinSessionModificationResponse(
				ie.NewURRID(urrId),
				ie.NewURSEQN(sUrrInfo.ReportSeqNumber),
				ie.NewUsageReportTrigger([]uint8{0, 1 << 3, 0}...),
				ie.NewEndTime(time.Now()),
				ie.NewVolumeMeasurement(0x7, urrInfo.UplinkVolume+urrInfo.DownlinkVolume, urrInfo.UplinkVolume, urrInfo.DownlinkVolume, 0, 0, 0),
			))
		}

		for _, pdr := range req.CreatePDR {
			// PDR should be created last, because we need to reference FARs and QERs global id
			pdrId, err := pdr.PDRID()
			if err != nil {
				log.Warn().Err(err).Msg("PDR has no ID")
				return err
			}

			spdrInfo := SPDRInfo{PdrID: uint32(pdrId)}

			if err := pdrContext.extractPDR(pdr, &spdrInfo); err == nil {
				session.PutPDR(spdrInfo.PdrID, spdrInfo)
				if err := applyPDR(spdrInfo, mapOperations); err == nil {
					createdPDRs = append(createdPDRs, spdrInfo)
				} else {
					return err
				}
			} else {
				log.Warn().Err(err).Msg("PDR could not be read from the request")
				return err
			}
		}

		for _, pdr := range req.UpdatePDR {
			pdrId, err := pdr.PDRID()
			if err != nil {
				return fmt.Errorf("PDR ID missing")
			}

			spdrInfo := session.GetPDR(pdrId)
			if err := pdrContext.extractPDR(pdr, &spdrInfo); err == nil {
				session.PutPDR(uint32(pdrId), spdrInfo)
				if err := applyPDR(spdrInfo, mapOperations); err != nil {
					return err
				}
			} else {
				log.Warn().Err(err).Msg("PDR could not be read from the request")
				return err
			}
		}

		for _, pdr := range req.RemovePDR {
			pdrId, _ := pdr.PDRID()
			if _, ok := session.PDRs[uint32(pdrId)]; ok {
				log.Info().Interface("pdr_id", pdrId).Msg("Uplink PDR removed")
				sPDRInfo := session.RemovePDR(uint32(pdrId))

				if err := pdrContext.deletePDR(sPDRInfo, mapOperations); err != nil {
					log.Error().Err(err).Msg("Uplink PDR could not be removed from the datapath")
					return err
				}
			}
		}

		return nil
	}()
	if err != nil {
		log.Warn().Err(err).Str("smf_addr", addr).Msg("PFCP session modification rejected: its rules could not be applied")
		PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRuleCreationModificationFailure)).Inc()
		return message.NewSessionModificationResponse(0, 0, session.RemoteSEID, req.Sequence(), 0, ie.NewCause(ie.CauseRuleCreationModificationFailure)), nil
	}

	association.Sessions[req.SEID()] = session

	additionalIEs := []*ie.IE{
		ie.NewCause(ie.CauseRequestAccepted),
	}

	pdrIEs := processCreatedPDRs(createdPDRs, conn.n3Address)
	additionalIEs = append(additionalIEs, pdrIEs...)
	if len(removedURRs) != 0 {
		additionalIEs = append(additionalIEs, removedURRs...)
	}

	// Send SessionEstablishmentResponse
	modResp := message.NewSessionModificationResponse(0, 0, session.RemoteSEID, req.Sequence(), 0, additionalIEs...)
	PfcpMessageRxErrors.WithLabelValues(msg.MessageTypeName(), causeToString(ie.CauseRequestAccepted)).Inc()
	return modResp, nil
}

func convertErrorToIeCause(err error) *ie.IE {
	switch err {
	case errMandatoryIeMissing:
		return ie.NewCause(ie.CauseMandatoryIEMissing)
	case errNoEstablishedAssociation:
		return ie.NewCause(ie.CauseNoEstablishedPFCPAssociation)
	default:
		log.Warn().Err(err).Msg("Unexpected error: the request is rejected")
		return ie.NewCause(ie.CauseRequestRejected)
	}
}

func validateRequest(nodeId *ie.IE, cpfseid *ie.IE) (fseid *ie.FSEIDFields, err error) {
	if nodeId == nil || cpfseid == nil {
		return nil, errMandatoryIeMissing
	}

	_, err = nodeId.NodeID()
	if err != nil {
		return nil, errMandatoryIeMissing
	}

	fseid, err = cpfseid.FSEID()
	if err != nil {
		return nil, errMandatoryIeMissing
	}

	return fseid, nil
}

func findIEindex(ieArr []*ie.IE, ieType uint16) int {
	arrIndex := slices.IndexFunc(ieArr, func(ie *ie.IE) bool {
		return ie.Type == ieType
	})
	return arrIndex
}

func causeToString(cause uint8) string {
	switch cause {
	case ie.CauseRequestAccepted:
		return "RequestAccepted"
	case ie.CauseRequestRejected:
		return "RequestRejected"
	case ie.CauseSessionContextNotFound:
		return "SessionContextNotFound"
	case ie.CauseMandatoryIEMissing:
		return "MandatoryIEMissing"
	case ie.CauseConditionalIEMissing:
		return "ConditionalIEMissing"
	case ie.CauseInvalidLength:
		return "InvalidLength"
	case ie.CauseMandatoryIEIncorrect:
		return "MandatoryIEIncorrect"
	case ie.CauseInvalidForwardingPolicy:
		return "InvalidForwardingPolicy"
	case ie.CauseInvalidFTEIDAllocationOption:
		return "InvalidFTEIDAllocationOption"
	case ie.CauseNoEstablishedPFCPAssociation:
		return "NoEstablishedPFCPAssociation"
	case ie.CauseRuleCreationModificationFailure:
		return "RuleCreationModificationFailure"
	case ie.CausePFCPEntityInCongestion:
		return "PFCPEntityInCongestion"
	case ie.CauseNoResourcesAvailable:
		return "NoResourcesAvailable"
	case ie.CauseServiceNotSupported:
		return "ServiceNotSupported"
	case ie.CauseSystemFailure:
		return "SystemFailure"
	case ie.CauseRedirectionRequested:
		return "RedirectionRequested"
	default:
		return "UnknownCause"
	}
}

func cloneIP(ip net.IP) net.IP {
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}

func composeFarInfo(far *ie.IE, farInfo ebpf.FarInfo) (ebpf.FarInfo, error) {
	if applyAction, err := far.ApplyAction(); err == nil {
		farInfo.Action = applyAction[0]
	}
	var forward []*ie.IE
	var err error
	if far.Type == ie.CreateFAR {
		forward, err = far.ForwardingParameters()
	} else if far.Type == ie.UpdateFAR {
		forward, err = far.UpdateForwardingParameters()
	} else {
		return ebpf.FarInfo{}, fmt.Errorf("unsupported IE type")
	}
	if err == nil {
		outerHeaderCreationIndex := findIEindex(forward, 84) // IE Type Outer Header Creation
		if outerHeaderCreationIndex == -1 {
			log.Warn().Msg("Forwarding parameters have no outer header creation")
		} else {
			outerHeaderCreation, _ := forward[outerHeaderCreationIndex].OuterHeaderCreation()
			farInfo.OuterHeaderCreation = uint8(outerHeaderCreation.OuterHeaderCreationDescription >> 8)

			farInfo.Teid = outerHeaderCreation.TEID
			if outerHeaderCreation.HasIPv4() {
				farInfo.RemoteIP = binary.LittleEndian.Uint32(outerHeaderCreation.IPv4Address)
				// This FAR forwards downlink over GTP-U to a gNB N3 endpoint —
				// monitor that path with periodic GTP Echo (auto-add).
				AddGtpPeerForMonitoring(fmt.Sprintf("%s:2152", net.IP(outerHeaderCreation.IPv4Address).String()))
			}
			if outerHeaderCreation.HasIPv6() {
				log.Warn().Msg("IPv6 outer header not supported yet: the FAR is refused")
				return ebpf.FarInfo{}, fmt.Errorf("IPv6 not supported yet")
			}
		}
	}
	transportLevelMarking, err := GetTransportLevelMarking(far)
	if err == nil {
		farInfo.TransportLevelMarking = transportLevelMarking
	}
	return farInfo, nil
}

func updateQer(qerInfo *ebpf.QerInfo, qer *ie.IE) {

	gateStatusDL, err := qer.GateStatusDL()
	if err == nil {
		qerInfo.GateStatusDL = gateStatusDL
	}
	gateStatusUL, err := qer.GateStatusUL()
	if err == nil {
		qerInfo.GateStatusUL = gateStatusUL
	}
	maxBitrateDL, err := qer.MBRDL()
	if err == nil {
		qerInfo.MaxBitrateDL = uint32(maxBitrateDL) * 1000
	}
	maxBitrateUL, err := qer.MBRUL()
	if err == nil {
		qerInfo.MaxBitrateUL = uint32(maxBitrateUL) * 1000
	}
	qfi, err := qer.QFI()
	if err == nil {
		qerInfo.Qfi = qfi
	}
	qerInfo.StartUL = 0
	qerInfo.StartDL = 0
}

func GetTransportLevelMarking(far *ie.IE) (uint16, error) {
	for _, informationalElement := range far.ChildIEs {
		if informationalElement.Type == ie.TransportLevelMarking {
			return informationalElement.TransportLevelMarking()
		}
	}
	return 0, fmt.Errorf("no TransportLevelMarking found")
}

// TODO: add making or updating UrrInfo
func updateUrr(urrInfo *ebpf.UrrInfo, urr *ie.IE) {
	// Volume Threshold -> report when total volume is reached (TS 29.244 8.2.30).
	if vt, err := urr.VolumeThreshold(); err == nil && vt != nil {
		urrInfo.VolThreshold = vt.TotalVolume
	}
	// Volume Quota -> block when total volume is reached (TS 29.244 8.2.31).
	if vq, err := urr.VolumeQuota(); err == nil && vq != nil {
		urrInfo.VolQuota = vq.TotalVolume
	}
}
