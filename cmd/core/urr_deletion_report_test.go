// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/ebpf"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// TestSessionDeletionFinalReport verifies the final Usage Report emitted in the
// Session Deletion Response carries the full measurement we now track: uplink/
// downlink byte volumes AND packet counts, plus a Duration Measurement. Upstream
// only reported bytes (packets hardcoded 0, no duration); this asserts the
// enrichment.
func TestSessionDeletionFinalReport(t *testing.T) {
	// DeleteUrr returns this accumulated URR state to the handler.
	mapOps := &MapOperationsMock{urr: ebpf.UrrInfo{
		UplinkVolume: 1000, DownlinkVolume: 2000,
		UplinkPackets: 10, DownlinkPackets: 20,
	}}

	conn := PfcpConnection{
		NodeAssociations: map[string]*NodeAssociation{},
		nodeId:           "test-node",
		mapOperations:    mapOps,
		n3Address:        net.ParseIP("127.0.0.1"),
		associationMutex: &sync.Mutex{},
	}

	const addr = "127.0.0.1"
	assoc := NewNodeAssociation("smf", addr)
	sess := NewSession(1, 0xDEAD) // local SEID 1 == the key the handler looks up
	// URR installed 10s ago -> non-zero duration expected.
	sess.URRs[5] = SUrrInfo{GlobalId: 9, StartTime: time.Now().Add(-10 * time.Second)}
	assoc.Sessions[1] = sess
	conn.NodeAssociations[addr] = assoc

	req := message.NewSessionDeletionRequest(0, 0, 1 /*SEID*/, 7 /*seq*/, 0)
	respMsg, err := HandlePfcpSessionDeletionRequest(&conn, req, addr)
	if err != nil {
		t.Fatalf("handler error: %v", err)
	}

	resp0, ok := respMsg.(*message.SessionDeletionResponse)
	if !ok {
		t.Fatalf("expected *SessionDeletionResponse, got %T", respMsg)
	}
	// Round-trip through the wire to exercise the real encoding.
	b, err := resp0.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := message.Parse(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	resp, ok := parsed.(*message.SessionDeletionResponse)
	if !ok {
		t.Fatalf("expected *SessionDeletionResponse, got %T", parsed)
	}

	if cause, err := resp.Cause.Cause(); err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d (err %v), want RequestAccepted", cause, err)
	}
	if len(resp.UsageReport) != 1 {
		t.Fatalf("expected 1 usage report, got %d", len(resp.UsageReport))
	}
	ur := resp.UsageReport[0]

	// Volume Measurement must include packet counts (the enrichment).
	vmIE, err := ur.FindByType(ie.VolumeMeasurement)
	if err != nil {
		t.Fatalf("usage report missing Volume Measurement: %v", err)
	}
	vm, err := vmIE.VolumeMeasurement()
	if err != nil {
		t.Fatalf("decode Volume Measurement: %v", err)
	}
	if vm.UplinkVolume != 1000 || vm.DownlinkVolume != 2000 || vm.TotalVolume != 3000 {
		t.Errorf("volumes = tot %d ul %d dl %d, want 3000/1000/2000",
			vm.TotalVolume, vm.UplinkVolume, vm.DownlinkVolume)
	}
	if vm.UplinkNumberOfPackets != 10 || vm.DownlinkNumberOfPackets != 20 || vm.TotalNumberOfPackets != 30 {
		t.Errorf("packets = tot %d ul %d dl %d, want 30/10/20 (upstream sent 0/0/0)",
			vm.TotalNumberOfPackets, vm.UplinkNumberOfPackets, vm.DownlinkNumberOfPackets)
	}

	// Duration Measurement must be present and non-zero (URR installed 10s ago).
	dmIE, err := ur.FindByType(ie.DurationMeasurement)
	if err != nil {
		t.Fatalf("usage report missing Duration Measurement: %v", err)
	}
	if dur, err := dmIE.DurationMeasurement(); err != nil || dur <= 0 {
		t.Errorf("duration = %v (err %v), want > 0", dur, err)
	}

	// Session must be gone.
	if _, ok := assoc.Sessions[1]; ok {
		t.Error("session was not deleted")
	}
	t.Logf("OK: deletion final report — vol tot=%d (ul %d/dl %d), pkts tot=%d (ul %d/dl %d), duration present",
		vm.TotalVolume, vm.UplinkVolume, vm.DownlinkVolume,
		vm.TotalNumberOfPackets, vm.UplinkNumberOfPackets, vm.DownlinkNumberOfPackets)
}
