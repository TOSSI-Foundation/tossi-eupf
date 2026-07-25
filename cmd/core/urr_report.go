package core

import (
	"net"
	"time"

	"github.com/edgecomllc/eupf/cmd/ebpf"
	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

const urrReportPollInterval = 1 * time.Second

// StartUrrReporter starts a goroutine that polls the URR map for threshold/quota
// flags set by the datapath (fast path only bumps counters and sets a flag), and
// for each newly-reached URR sends a PFCP Session Report Request (Usage Report) to
// the owning SMF. Threshold -> VOLTH trigger; quota -> VOLQU trigger (the datapath
// also drops traffic once the quota flag is set — see urr_quota_exhausted()).
func (conn *PfcpConnection) StartUrrReporter(bpf *ebpf.BpfObjects) {
	reported := map[uint32]uint32{} // global URR id -> flag bits already reported
	go func() {
		ticker := time.NewTicker(urrReportPollInterval)
		defer ticker.Stop()
		for range ticker.C {
			elements, err := ebpf.ListUrrMapContents(bpf.IpEntrypointObjects.UrrMap)
			if err != nil {
				continue
			}
			for _, e := range elements {
				if e.Flags == 0 {
					continue
				}
				newBits := e.Flags &^ reported[e.Id]
				if newBits == 0 {
					continue
				}
				if conn.sendUrrReport(e, newBits) {
					reported[e.Id] |= newBits
				}
			}
		}
	}()
	log.Info().Msg("URR reporter started (threshold/quota -> Session Report Request)")
}

// sendUrrReport locates the session/peer that owns the global URR id and sends a
// Session Report Request with a Usage Report. Returns true on send.
func (conn *PfcpConnection) sendUrrReport(e ebpf.UrrMapElement, newBits uint32) bool {
	conn.associationMutex.Lock()
	var (
		peerAddr   string
		remoteSEID uint64
		localUrrID uint32
		seq        uint32
		seqn       uint32
		found      bool
	)
	for addr, assoc := range conn.NodeAssociations {
		for _, sess := range assoc.Sessions {
			for uid, surr := range sess.URRs {
				if surr.GlobalId != e.Id {
					continue
				}
				peerAddr = addr
				remoteSEID = sess.RemoteSEID
				localUrrID = uid
				surr.ReportSeqNumber++
				seqn = surr.ReportSeqNumber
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

	// Usage Report Trigger: quota -> VOLQU (octet 6 bit 1); else threshold -> VOLTH (octet 5 bit 2).
	var trigger []uint8
	quota := newBits&ebpf.UrrFlagQuotaReached != 0
	if quota {
		trigger = []uint8{0x00, 0x01, 0x00}
	} else {
		trigger = []uint8{0x02, 0x00, 0x00}
	}

	totalVol := e.UplinkVolume + e.DownlinkVolume
	totalPkts := e.UplinkPackets + e.DownlinkPackets
	// VolumeMeasurement flags: TOVOL|ULVOL|DLVOL|TONOP|ULNOP|DLNOP = 0x3F
	volMeas := ie.NewVolumeMeasurement(0x3F, totalVol, e.UplinkVolume, e.DownlinkVolume,
		totalPkts, e.UplinkPackets, e.DownlinkPackets)

	usageReport := ie.NewUsageReportWithinSessionReportRequest(
		ie.NewURRID(localUrrID),
		ie.NewURSEQN(seqn),
		ie.NewUsageReportTrigger(trigger...),
		volMeas,
	)

	report := message.NewSessionReportRequest(0, 0, remoteSEID, seq, 0,
		ie.NewReportType(0, 0, 1, 0), // USAR: Usage Report
		usageReport,
	)

	udpAddr := &net.UDPAddr{IP: net.ParseIP(peerAddr), Port: 8805}
	if err := conn.SendMessage(report, udpAddr); err != nil {
		log.Warn().Msgf("URR report: failed to send Session Report Request to %s: %s", peerAddr, err)
		return false
	}
	kind := "threshold(VOLTH)"
	if quota {
		kind = "quota(VOLQU)"
	}
	log.Info().Msgf("URR report sent: %s urr=%d seid=%d vol=%d pkts=%d -> %s",
		kind, localUrrID, remoteSEID, totalVol, totalPkts, peerAddr)
	return true
}
