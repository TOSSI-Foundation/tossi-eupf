// SPDX-FileCopyrightText: 2023-2025 Edgecom LLC
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/rs/zerolog/log"
)

// gtpPathDownThreshold is the number of consecutive missed GTP Echo responses
// after which a path is declared DOWN.
const gtpPathDownThreshold = 3

// defaultGtpPathManager is the process-wide manager, set from main, so PFCP
// session handling can auto-register gNB peers and the REST API can read status.
var defaultGtpPathManager *GtpPathManager

// SetDefaultGtpPathManager registers the process-wide GTP path manager.
func SetDefaultGtpPathManager(m *GtpPathManager) { defaultGtpPathManager = m }

// AddGtpPeerForMonitoring registers a gNB N3 endpoint for GTP path monitoring
// (no-op if no manager is set).
func AddGtpPeerForMonitoring(peer string) {
	if defaultGtpPathManager != nil {
		defaultGtpPathManager.AddGtpPath(peer)
	}
}

// GtpPaths returns the monitored path snapshot (nil if no manager is set).
func GtpPaths() []GtpPathStatus {
	if defaultGtpPathManager != nil {
		return defaultGtpPathManager.Paths()
	}
	return nil
}

// GtpPathStatus is the monitored state of one N3 (gNB) GTP-U path.
type GtpPathStatus struct {
	Peer              string `json:"peer"`
	State             string `json:"state"` // "up" | "down" | "unknown"
	LastRTTms         int64  `json:"last_rtt_ms"`
	EchoSent          uint64 `json:"echo_sent"`
	EchoLost          uint64 `json:"echo_lost"`
	ConsecutiveMisses uint32 `json:"consecutive_misses"`
	seq               uint16
}

type GtpPathManager struct {
	localAddress  string
	peers         map[string]*GtpPathStatus
	mu            sync.Mutex
	checkInterval time.Duration
	ctx           context.Context
	cancelCtx     context.CancelFunc
}

func NewGtpPathManager(localAddress string, interval time.Duration) *GtpPathManager {
	ctx, cancelCtx := context.WithCancel(context.Background())
	return &GtpPathManager{
		localAddress:  localAddress,
		peers:         map[string]*GtpPathStatus{},
		checkInterval: interval,
		ctx:           ctx,
		cancelCtx:     cancelCtx,
	}
}

// AddGtpPath registers a peer (e.g. a gNB N3 endpoint "ip:2152") to monitor.
// Idempotent — re-adding an existing peer keeps its stats.
func (gtpPathManager *GtpPathManager) AddGtpPath(gtpPeerAddress string) {
	gtpPathManager.mu.Lock()
	defer gtpPathManager.mu.Unlock()
	if _, ok := gtpPathManager.peers[gtpPeerAddress]; !ok {
		gtpPathManager.peers[gtpPeerAddress] = &GtpPathStatus{Peer: gtpPeerAddress, State: "unknown"}
		log.Info().Str("gtp_peer", gtpPeerAddress).Msg("GTP-U path monitoring started for a peer")
	}
}

// Paths returns a snapshot of all monitored paths (for the REST API).
func (gtpPathManager *GtpPathManager) Paths() []GtpPathStatus {
	gtpPathManager.mu.Lock()
	defer gtpPathManager.mu.Unlock()
	out := make([]GtpPathStatus, 0, len(gtpPathManager.peers))
	for _, s := range gtpPathManager.peers {
		out = append(out, *s)
	}
	return out
}

func (gtpPathManager *GtpPathManager) Run() {
	go func() {
		ticker := time.NewTicker(gtpPathManager.checkInterval)
		defer ticker.Stop()
		for {
			select {
			case <-gtpPathManager.ctx.Done():
				return
			case <-ticker.C:
				// snapshot the peer list so we don't hold the lock during network I/O
				gtpPathManager.mu.Lock()
				addrs := make([]string, 0, len(gtpPathManager.peers))
				for a := range gtpPathManager.peers {
					addrs = append(addrs, a)
				}
				gtpPathManager.mu.Unlock()

				for _, peer := range addrs {
					gtpPathManager.mu.Lock()
					s := gtpPathManager.peers[peer]
					seq := s.seq
					gtpPathManager.mu.Unlock()

					elapseTime, err := gtpPathManager.sendEcho(peer, seq)

					gtpPathManager.mu.Lock()
					s.seq = seq + 1
					s.EchoSent++
					if err != nil {
						s.EchoLost++
						s.ConsecutiveMisses++
						if s.ConsecutiveMisses >= gtpPathDownThreshold && s.State != "down" {
							s.State = "down"
							log.Warn().Str("gtp_peer", peer).Interface("missed_echoes", s.ConsecutiveMisses).Msg("GTP-U path down: the peer stopped answering echo requests")
						}
						log.Trace().Msgf("GTP Echo to %s failed: %v", peer, err)
					} else {
						if s.State != "up" {
							log.Info().Str("gtp_peer", peer).Interface("rtt_ms", elapseTime.Milliseconds()).Msg("GTP-U path up")
						}
						s.State = "up"
						s.ConsecutiveMisses = 0
						s.LastRTTms = elapseTime.Milliseconds()
					}
					gtpPathManager.mu.Unlock()
				}
			}
		}
	}()
}

func (gtpPathManager *GtpPathManager) Stop() {
	gtpPathManager.cancelCtx()
}

func (gtpPathManager *GtpPathManager) sendEcho(gtpPeerAddress string, seq uint16) (time.Duration, error) {
	gtpEchoRequest := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(gtpEchoRequest, gopacket.SerializeOptions{},
		&layers.GTPv1U{
			Version:            1,
			MessageType:        1, // GTPU_ECHO_REQUEST
			MessageLength:      4,
			TEID:               0,
			SequenceNumberFlag: true,
			SequenceNumber:     seq,
		},
	); err != nil {
		return 0, fmt.Errorf("serializing input packet failed: %v", err)
	}

	udpLocalAddr, err := net.ResolveUDPAddr("udp", gtpPathManager.localAddress)
	if err != nil {
		return 0, fmt.Errorf("can't resolve local UDP address: %v", err)
	}
	udpRemoteAddr, err := net.ResolveUDPAddr("udp", gtpPeerAddress)
	if err != nil {
		return 0, fmt.Errorf("can't resolve remote UDP address: %v", err)
	}
	conn, err := net.DialUDP("udp", udpLocalAddr, udpRemoteAddr)
	if err != nil {
		return 0, fmt.Errorf("can't create UDP connection: %v", err)
	}
	defer conn.Close()

	receiveBuffer := make([]byte, 1500)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second * 3))

	sendTime := time.Now()
	if _, err := conn.Write(gtpEchoRequest.Bytes()); err != nil {
		return 0, fmt.Errorf("can't send echo request: %v", err)
	}

	n, err := conn.Read(receiveBuffer)
	if err != nil {
		return 0, fmt.Errorf("can't read echo response: %v", err)
	}
	elapsedTime := time.Since(sendTime)

	response := gopacket.NewPacket(receiveBuffer[:n], layers.LayerTypeGTPv1U, gopacket.Default)
	if gtpLayer := response.Layer(layers.LayerTypeGTPv1U); gtpLayer != nil {
		gtp, _ := gtpLayer.(*layers.GTPv1U)

		if gtp.MessageType != 2 { //GTPU_ECHO_RESPONSE
			return 0, fmt.Errorf("unexpected gtp echo response: %d", gtp.MessageType)
		}
		//if gtp.SequenceNumberFlag && gtp.SequenceNumber != seq {
		//	return 0, fmt.Errorf("unexpected gtp echo response sequence: %d", gtp.SequenceNumber)
		//}
		if gtp.TEID != 0 {
			return 0, fmt.Errorf("unexpected gtp echo response TEID: %d", gtp.TEID)
		}
	} else {
		return 0, errors.New("unexpected gtp echo response")
	}

	return elapsedTime, nil
}
