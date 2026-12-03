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

// TestUrrReportSend verifies that sendUrrReport, given a session that owns a
// global URR id, actually emits a parseable PFCP Session Report Request (with a
// Usage Report) to that session's peer — proving the reporting path end to end
// (minus a real SMF), independent of the eBPF datapath.
func TestUrrReportSend(t *testing.T) {
	// Stand-in SMF: listen on the PFCP port sendUrrReport targets (127.0.0.1:8805).
	smfConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8805})
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:8805 (in use?): %v", err)
	}
	defer smfConn.Close()

	// The eUPF side's own UDP socket (source for the report).
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("cannot open eUPF udp socket: %v", err)
	}
	defer udpConn.Close()

	conn := &PfcpConnection{
		udpConn:          udpConn,
		associationMutex: &sync.Mutex{},
		NodeAssociations: map[string]*NodeAssociation{},
		nodeId:           "test-upf",
	}
	// One association -> one session (remote SEID 0xABCD) -> local URR 3 == global URR 7.
	assoc := NewNodeAssociation("smf", "127.0.0.1")
	sess := NewSession(1, 0xABCD)
	sess.URRs[3] = SUrrInfo{GlobalId: 7}
	assoc.Sessions[1] = sess
	conn.NodeAssociations["127.0.0.1"] = assoc

	e := ebpf.UrrMapElement{
		Id: 7, UplinkVolume: 1000, DownlinkVolume: 2000,
		UplinkPackets: 10, DownlinkPackets: 20, Flags: ebpf.UrrFlagQuotaReached,
	}
	if ok := conn.sendUrrVolumeReport(e, ebpf.UrrFlagQuotaReached); !ok {
		t.Fatal("sendUrrVolumeReport returned false (no owning session found / send failed)")
	}

	buf := make([]byte, 2048)
	_ = smfConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := smfConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("SMF received no Session Report Request: %v", err)
	}
	msg, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatalf("could not parse received PFCP message: %v", err)
	}
	srr, ok := msg.(*message.SessionReportRequest)
	if !ok {
		t.Fatalf("expected *SessionReportRequest, got %T", msg)
	}
	if srr.Header.SEID != 0xABCD {
		t.Errorf("report SEID = %#x, want 0xABCD (peer remote SEID)", srr.Header.SEID)
	}
	if srr.ReportType == nil {
		t.Errorf("Session Report Request missing Report Type IE")
	}
	if len(srr.UsageReport) == 0 {
		t.Errorf("Session Report Request carried no Usage Report IE")
	}
	t.Logf("OK: SessionReportRequest SEID=%#x, %d usage report(s)", srr.Header.SEID, len(srr.UsageReport))
}

// TestUrrTimeReport verifies the time-threshold path: a URR whose time threshold
// has elapsed produces a TIMTH Session Report Request with a Duration Measurement.
func TestUrrTimeReport(t *testing.T) {
	smfConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8805})
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:8805: %v", err)
	}
	defer smfConn.Close()
	udpConn, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	defer udpConn.Close()

	conn := &PfcpConnection{
		udpConn:          udpConn,
		associationMutex: &sync.Mutex{},
		NodeAssociations: map[string]*NodeAssociation{},
		nodeId:           "test-upf",
	}
	assoc := NewNodeAssociation("smf", "127.0.0.1")
	sess := NewSession(1, 0xBEEF)
	// URR installed 5s ago with a 1s time threshold -> already elapsed.
	sess.URRs[4] = SUrrInfo{GlobalId: 9, StartTime: time.Now().Add(-5 * time.Second), TimeThresholdSec: 1}
	assoc.Sessions[1] = sess
	conn.NodeAssociations["127.0.0.1"] = assoc

	byID := map[uint32]ebpf.UrrMapElement{9: {Id: 9, UplinkVolume: 500, DownlinkVolume: 700}}
	conn.sendUrrTimeReports(byID)

	buf := make([]byte, 2048)
	_ = smfConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := smfConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no time-threshold Session Report received: %v", err)
	}
	msg, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	srr, ok := msg.(*message.SessionReportRequest)
	if !ok {
		t.Fatalf("expected *SessionReportRequest, got %T", msg)
	}
	if srr.Header.SEID != 0xBEEF || len(srr.UsageReport) == 0 {
		t.Fatalf("bad report: SEID=%#x usageReports=%d", srr.Header.SEID, len(srr.UsageReport))
	}
	// confirm a Duration Measurement is present in the usage report
	dm, err := srr.UsageReport[0].FindByType(ie.DurationMeasurement)
	if err != nil {
		t.Errorf("usage report missing Duration Measurement IE: %v", err)
	} else {
		t.Logf("OK: TIMTH report SEID=%#x with Duration Measurement present (%v)", srr.Header.SEID, dm != nil)
	}

	// second call must NOT re-report (TimeReported set)
	conn.sendUrrTimeReports(byID)
	_ = smfConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, err := smfConn.ReadFromUDP(buf); err == nil {
		t.Error("time threshold re-reported (should fire once)")
	}
}
