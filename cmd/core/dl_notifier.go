// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/edgecomllc/eupf/cmd/ebpf"
	"github.com/rs/zerolog/log"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// dlNotifyDebounce rate-limits Downlink Data Reports per UE (the BESS UPF uses a
// similar notification interval in pfcpiface/notifier.go).
const dlNotifyDebounce = 5 * time.Second

// dlNotifyEvent mirrors `struct dl_notify_event` in cmd/ebpf/xdp/buffer.h.
type dlNotifyEvent struct {
	Family uint8
	_      [3]uint8
	UeIP   [16]byte
}

// StartDlDataNotifier consumes downlink-buffer events from the eBPF ring buffer
// (emitted when a DL packet hits a FAR marked BUFF) and sends a PFCP Session
// Report Request with a Downlink Data Report so the SMF can page the UE.
func (conn *PfcpConnection) StartDlDataNotifier(bpf *ebpf.BpfObjects) {
	rd, err := ringbuf.NewReader(bpf.IpEntrypointObjects.DlNotifyRingbuf)
	if err != nil {
		log.Error().Msgf("DL notifier: cannot open ring buffer: %s", err)
		return
	}

	lastSent := map[string]time.Time{}
	var mu sync.Mutex

	go func() {
		defer rd.Close()
		for {
			rec, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				continue
			}
			var ev dlNotifyEvent
			if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
				continue
			}
			var ueIP net.IP
			if ev.Family == 6 {
				ueIP = net.IP(append([]byte(nil), ev.UeIP[:]...))
			} else {
				ueIP = net.IP(append([]byte(nil), ev.UeIP[:4]...))
			}

			// Debounce per UE so a burst of DL packets yields one report.
			mu.Lock()
			if t, ok := lastSent[ueIP.String()]; ok && time.Since(t) < dlNotifyDebounce {
				mu.Unlock()
				continue
			}
			lastSent[ueIP.String()] = time.Now()
			mu.Unlock()

			conn.sendDownlinkDataReport(ueIP)
		}
	}()
	log.Info().Msg("DL data notifier started (buffered downlink -> Downlink Data Report)")
}

// sendDownlinkDataReport finds the session owning the UE address and emits a
// Downlink Data Report (TS 29.244) to that session's peer.
func (conn *PfcpConnection) sendDownlinkDataReport(ueIP net.IP) {
	conn.associationMutex.Lock()
	var (
		peerAddr   string
		remoteSEID uint64
		pdrID      uint32
		seq        uint32
		found      bool
	)
	for addr, assoc := range conn.NodeAssociations {
		for _, sess := range assoc.Sessions {
			for _, pdr := range sess.PDRs {
				if pdr.Ipv4 != nil && pdr.Ipv4.Equal(ueIP) {
					peerAddr, remoteSEID, pdrID = addr, sess.RemoteSEID, pdr.PdrID
					seq = assoc.NewSequenceID()
					found = true
					break
				}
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
		log.Warn().Msgf("DL Data Report: no session found for UE %s", ueIP)
		return
	}

	report := message.NewSessionReportRequest(0, 0, remoteSEID, seq, 0,
		ie.NewReportType(0, 0, 0, 1), // DLDR
		ie.NewDownlinkDataReport(ie.NewPDRID(uint16(pdrID))),
	)
	udpAddr := &net.UDPAddr{IP: net.ParseIP(peerAddr), Port: 8805}
	if err := conn.SendMessage(report, udpAddr); err != nil {
		log.Warn().Msgf("DL Data Report: send to %s failed: %s", peerAddr, err)
		return
	}
	log.Info().Msgf("Downlink Data Report sent: UE=%s pdr=%d seid=%d -> %s", ueIP, pdrID, remoteSEID, peerAddr)
}
