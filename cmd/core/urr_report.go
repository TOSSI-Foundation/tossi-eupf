// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"net"
	"time"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/ebpf"
	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

const urrReportPollInterval = 1 * time.Second

// Usage Report Trigger octets (TS 29.244 8.2.41).
var (
	trigVOLTH = []uint8{0x02, 0x00, 0x00} // octet5 bit2 - Volume Threshold
	trigTIMTH = []uint8{0x04, 0x00, 0x00} // octet5 bit3 - Time Threshold
	trigVOLQU = []uint8{0x00, 0x01, 0x00} // octet6 bit1 - Volume Quota
)

// StartUrrReporter polls the URR state and sends PFCP Session Report Requests:
//   - volume threshold/quota flags set by the eBPF datapath (VOLTH / VOLQU), and
//   - time thresholds tracked in Go (TIMTH).
// Every report carries a Volume Measurement (bytes + packets) and a Duration
// Measurement (elapsed since the URR was installed).
func (conn *PfcpConnection) StartUrrReporter(bpf *ebpf.BpfObjects) {
	reported := map[uint32]uint32{} // global URR id -> volume flag bits already reported
	go func() {
		ticker := time.NewTicker(urrReportPollInterval)
		defer ticker.Stop()
		for range ticker.C {
			elements, err := ebpf.ListUrrMapContents(bpf.IpEntrypointObjects.UrrMap)
			if err != nil {
				continue
			}
			byID := make(map[uint32]ebpf.UrrMapElement, len(elements))
			for _, e := range elements {
				byID[e.Id] = e
			}
			// volume threshold/quota (flags from the datapath)
			for _, e := range elements {
				if e.Flags == 0 {
					continue
				}
				newBits := e.Flags &^ reported[e.Id]
				if newBits == 0 {
					continue
				}
				if conn.sendUrrVolumeReport(e, newBits) {
					reported[e.Id] |= newBits
				}
			}
			// time thresholds (wall-clock, Go-side)
			conn.sendUrrTimeReports(byID)
		}
	}()
	log.Info().Msg("Usage reporter started: volume threshold, volume quota and time threshold trigger a Session Report Request to the SMF")
}

// emitUsageReport builds and sends a Session Report Request with one Usage Report
// (URR ID, UR-SEQN, trigger, Volume Measurement incl. packets, Duration Measurement).
func (conn *PfcpConnection) emitUsageReport(peerAddr string, remoteSEID uint64, seq, localUrrID, seqn uint32,
	trigger []uint8, e ebpf.UrrMapElement, dur time.Duration) bool {
	totalVol := e.UplinkVolume + e.DownlinkVolume
	totalPkts := e.UplinkPackets + e.DownlinkPackets
	volMeas := ie.NewVolumeMeasurement(0x3F, totalVol, e.UplinkVolume, e.DownlinkVolume,
		totalPkts, e.UplinkPackets, e.DownlinkPackets) // TOVOL|ULVOL|DLVOL|TONOP|ULNOP|DLNOP

	usageReport := ie.NewUsageReportWithinSessionReportRequest(
		ie.NewURRID(localUrrID),
		ie.NewURSEQN(seqn),
		ie.NewUsageReportTrigger(trigger...),
		volMeas,
		ie.NewDurationMeasurement(dur),
	)
	report := message.NewSessionReportRequest(0, 0, remoteSEID, seq, 0,
		ie.NewReportType(0, 0, 1, 0), // USAR
		usageReport,
	)
	udpAddr := &net.UDPAddr{IP: net.ParseIP(peerAddr), Port: 8805}
	if err := conn.SendMessage(report, udpAddr); err != nil {
		log.Warn().Str("smf_addr", peerAddr).Err(err).Msg("Usage report not sent to the SMF")
		return false
	}
	return true
}

// sendUrrVolumeReport reports a volume threshold/quota crossing for a global URR id.
func (conn *PfcpConnection) sendUrrVolumeReport(e ebpf.UrrMapElement, newBits uint32) bool {
	conn.associationMutex.Lock()
	var (
		peerAddr   string
		remoteSEID uint64
		localUrrID, seq, seqn uint32
		dur        time.Duration
		found      bool
	)
	for addr, assoc := range conn.NodeAssociations {
		for _, sess := range assoc.Sessions {
			for uid, surr := range sess.URRs {
				if surr.GlobalId != e.Id {
					continue
				}
				peerAddr, remoteSEID, localUrrID = addr, sess.RemoteSEID, uid
				surr.ReportSeqNumber++
				seqn = surr.ReportSeqNumber
				dur = time.Since(surr.StartTime)
				sess.URRs[uid] = surr
				seq = assoc.NewSequenceID()
				found = true
				break
			}
			if found {
				break
			}
		}
		if found {
			break
		}
	}
	conn.associationMutex.Unlock()
	if !found {
		return false
	}

	trigger := trigVOLTH
	kind := "threshold(VOLTH)"
	if newBits&ebpf.UrrFlagQuotaReached != 0 {
		trigger, kind = trigVOLQU, "quota(VOLQU)"
	}
	if !conn.emitUsageReport(peerAddr, remoteSEID, seq, localUrrID, seqn, trigger, e, dur) {
		return false
	}
	log.Info().Str("trigger", kind).Interface("urr_id", localUrrID).Interface("seid", remoteSEID).Interface("bytes", e.UplinkVolume+e.DownlinkVolume).Interface("packets", e.UplinkPackets+e.DownlinkPackets).Str("duration", dur.Round(time.Millisecond).String()).Str("smf_addr", peerAddr).Msg("Usage report sent to the SMF")
	return true
}

// sendUrrTimeReports scans sessions for URRs whose time threshold has elapsed and
// sends a TIMTH Session Report (once per threshold).
func (conn *PfcpConnection) sendUrrTimeReports(byID map[uint32]ebpf.UrrMapElement) {
	type job struct {
		addr       string
		remoteSEID uint64
		localUrrID, globalID, seq, seqn uint32
		dur        time.Duration
	}
	var jobs []job

	conn.associationMutex.Lock()
	for addr, assoc := range conn.NodeAssociations {
		for _, sess := range assoc.Sessions {
			for uid, surr := range sess.URRs {
				if surr.TimeThresholdSec == 0 || surr.TimeReported {
					continue
				}
				if time.Since(surr.StartTime) < time.Duration(surr.TimeThresholdSec)*time.Second {
					continue
				}
				surr.TimeReported = true
				surr.ReportSeqNumber++
				jobs = append(jobs, job{addr, sess.RemoteSEID, uid, surr.GlobalId,
					assoc.NewSequenceID(), surr.ReportSeqNumber, time.Since(surr.StartTime)})
				sess.URRs[uid] = surr
			}
		}
	}
	conn.associationMutex.Unlock()

	for _, j := range jobs {
		if conn.emitUsageReport(j.addr, j.remoteSEID, j.seq, j.localUrrID, j.seqn, trigTIMTH, byID[j.globalID], j.dur) {
			log.Info().Str("trigger", "time(TIMTH)").Interface("urr_id", j.localUrrID).Interface("seid", j.remoteSEID).Str("duration", j.dur.Round(time.Millisecond).String()).Str("smf_addr", j.addr).Msg("Usage report sent to the SMF")
		}
	}
}
