// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ebpf

import (
	"encoding/binary"
	"net"
	"testing"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	xdpDrop     = 1
	xdpRedirect = 4
)

// buildDownlinkPacket makes an N6 IPv4/ICMP packet destined to the UE, which the
// datapath matches to a downlink PDR (by UE IP) and forwards toward the gNB.
func buildDownlinkPacket(t *testing.T, ueIP net.IP) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{
			SrcMAC:       net.HardwareAddr{1, 0, 0, 3, 0, 10},
			DstMAC:       net.HardwareAddr{1, 0, 0, 3, 0, 20},
			EthernetType: layers.EthernetTypeIPv4,
		},
		&layers.IPv4{Version: 4, IHL: 5, SrcIP: net.IP{1, 1, 1, 1}, DstIP: ueIP, Protocol: layers.IPProtocolICMPv4},
		&layers.ICMPv4{TypeCode: layers.ICMPv4TypeEchoReply},
	); err != nil {
		t.Fatalf("serialize packet: %v", err)
	}
	return buf.Bytes()
}

// TestUrrDatapathMeteringAndQuota drives real packets through the compiled XDP
// program with a PDR that references a REAL URR (id 1) and proves, on the actual
// datapath: (1) volume+packet metering, (2) quota enforcement (XDP_DROP once the
// quota is crossed), (3) unblock after the quota is cleared. It then proves the
// id-0 sentinel: a quota on slot 0 (the "no URR" slot) never drops traffic.
func TestUrrDatapathMeteringAndQuota(t *testing.T) {
	if err := IncreaseResourceLimits(); err != nil {
		t.Fatalf("rlimit: %v", err)
	}
	bpf := NewBpfObjects()
	if err := bpf.Load(); err != nil {
		t.Fatalf("load bpf: %v", err)
	}
	defer bpf.Close()
	if err := bpf.GlobalConfig.Set(IpEntrypointDataplaneConfig{
		N3Ipv4Address: binary.LittleEndian.Uint32(net.ParseIP("10.3.0.10").To4()),
		N9Ipv4Address: binary.LittleEndian.Uint32(net.ParseIP("10.3.0.20").To4()),
	}); err != nil {
		t.Fatalf("global config: %v", err)
	}

	ueIP := net.IP{10, 60, 0, 1}
	far := FarInfo{Action: 2 /*FORW*/, OuterHeaderCreation: 1 /*GTP/UDP/IPv4*/, RemoteIP: binary.LittleEndian.Uint32(net.IP{10, 3, 0, 10}), Teid: 2}
	qer := QerInfo{GateStatusUL: 0, GateStatusDL: 0, Qfi: 1, MaxBitrateUL: 0, MaxBitrateDL: 0}
	if err := bpf.FarMap.Put(uint32(1), unsafe.Pointer(&far)); err != nil {
		t.Fatalf("put far: %v", err)
	}
	if err := bpf.QerMap.Put(uint32(1), unsafe.Pointer(&qer)); err != nil {
		t.Fatalf("put qer: %v", err)
	}
	// PDR references a REAL URR (id 1) — this is what the SMF would install and
	// what the slot-0 path could never exercise.
	if err := bpf.PutPdrDownlink(ueIP, PdrInfo{FarId: 1, QerId: 1, Urr1Id: 1}); err != nil {
		t.Fatalf("put pdr: %v", err)
	}
	pkt := buildDownlinkPacket(t, ueIP)

	lookupUrr := func(id uint32) UrrInfo {
		var u UrrInfo
		if err := bpf.UrrMap.Lookup(id, unsafe.Pointer(&u)); err != nil {
			t.Fatalf("lookup urr %d: %v", id, err)
		}
		return u
	}
	setUrr := func(id uint32, u UrrInfo) {
		if err := bpf.UrrMap.Update(id, unsafe.Pointer(&u), 0 /*BPF_ANY*/); err != nil {
			t.Fatalf("set urr %d: %v", id, err)
		}
	}

	// NB: the quota check and update_urr() run BEFORE the packet is forwarded/
	// routed, so URR correctness is asserted via deterministic map state (counters/
	// flags) and the quota XDP_DROP — independent of whether the test container can
	// actually route the outer packet (forward may return REDIRECT/TX/PASS).

	// ---- (1) metering: a DL packet increments URR 1's volume + packet count ----
	setUrr(1, UrrInfo{}) // clear
	ret, _, err := bpf.UpfIpEntrypointFunc.Test(pkt)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if ret == xdpDrop {
		t.Fatalf("packet 1 unexpectedly dropped (ret=%d) with no quota set", ret)
	}
	u := lookupUrr(1)
	if u.DownlinkVolume == 0 || u.DownlinkPackets != 1 {
		t.Fatalf("metering failed: urr1 dlVol=%d dlPkts=%d, want vol>0 pkts=1", u.DownlinkVolume, u.DownlinkPackets)
	}
	pktBytes := u.DownlinkVolume
	t.Logf("(1) metering OK: 1 DL packet -> urr1 vol=%d pkts=%d (fwd ret=%d)", u.DownlinkVolume, u.DownlinkPackets, ret)

	// ---- (2) quota enforcement ----
	setUrr(1, UrrInfo{VolQuota: 10}) // counters/flags cleared, quota 10 bytes
	// Packet A: quota not yet crossed when checked (flag clear) -> metered; update_urr trips the flag.
	ret, _, _ = bpf.UpfIpEntrypointFunc.Test(pkt)
	if ret == xdpDrop {
		t.Fatalf("packet crossing quota was dropped early (ret=%d), should meter first", ret)
	}
	u = lookupUrr(1)
	if u.DownlinkPackets != 1 {
		t.Fatalf("crossing packet not metered: dlPkts=%d want 1", u.DownlinkPackets)
	}
	if u.Flags&UrrFlagQuotaReached == 0 {
		t.Fatalf("quota flag not set after crossing (flags=%#x, vol=%d quota=10)", u.Flags, u.DownlinkVolume)
	}
	// Packet B: quota already exhausted -> XDP_DROP *before* update_urr, so the
	// counter must stay frozen (this distinguishes a real quota drop from a route drop).
	ret, _, _ = bpf.UpfIpEntrypointFunc.Test(pkt)
	uAfter := lookupUrr(1)
	if ret != xdpDrop {
		t.Fatalf("quota NOT enforced: expected XDP_DROP=%d, got %d", xdpDrop, ret)
	}
	if uAfter.DownlinkPackets != 1 {
		t.Fatalf("quota drop happened after metering (dlPkts=%d, want frozen at 1) — not a real quota drop", uAfter.DownlinkPackets)
	}
	t.Logf("(2) quota enforcement OK: pktSize=%d, quota=10 -> flag set -> next packet XDP_DROP, counter frozen at %d", pktBytes, uAfter.DownlinkPackets)

	// ---- (3) unblock: clear the quota, traffic is metered (forwarded) again ----
	setUrr(1, UrrInfo{}) // clear quota + flags + counters
	ret, _, _ = bpf.UpfIpEntrypointFunc.Test(pkt)
	if ret == xdpDrop {
		t.Fatalf("after quota reset: packet still dropped (ret=%d)", ret)
	}
	if u = lookupUrr(1); u.DownlinkPackets != 1 {
		t.Fatalf("after reset: packet not metered (dlPkts=%d want 1) -> not truly unblocked", u.DownlinkPackets)
	}
	t.Logf("(3) unblock OK: quota cleared -> packet metered/forwarded again (dlPkts=%d)", u.DownlinkPackets)

	// ---- (4) id-0 sentinel: a forced quota on slot 0 must NEVER meter nor drop no-URR traffic ----
	ueIP2 := net.IP{10, 60, 0, 2}
	if err := bpf.PutPdrDownlink(ueIP2, PdrInfo{FarId: 1, QerId: 1, Urr1Id: 0}); err != nil {
		t.Fatalf("put pdr2: %v", err)
	}
	setUrr(0, UrrInfo{VolQuota: 1, Flags: UrrFlagQuotaReached}) // flag forced on
	pkt2 := buildDownlinkPacket(t, ueIP2)
	ret, _, _ = bpf.UpfIpEntrypointFunc.Test(pkt2)
	if ret == xdpDrop {
		t.Fatalf("id-0 sentinel broken: slot-0 quota dropped no-URR traffic (ret=%d)", ret)
	}
	if u0 := lookupUrr(0); u0.DownlinkVolume != 0 || u0.DownlinkPackets != 0 {
		t.Fatalf("id-0 sentinel broken: slot 0 was metered (vol=%d pkts=%d)", u0.DownlinkVolume, u0.DownlinkPackets)
	}
	t.Logf("(4) id-0 sentinel OK: slot-0 quota ignored (ret=%d, not DROP), slot 0 stayed 0", ret)
}

// TestUrrDatapathSdfPdr verifies URR metering when the PDR carries an SDF filter
// (the real SMF always installs a match-all SDF). eUPF stores the URR id in
// pdr.sdf_rules.urr1_id, so the datapath must switch to it on SDF match — exactly
// like far_id/qer_id. Before this was fixed, metering used the top-level
// pdr->urr1_id (== 0 for an SDF PDR) and silently no-op'd. Regression guard.
func TestUrrDatapathSdfPdr(t *testing.T) {
	if err := IncreaseResourceLimits(); err != nil {
		t.Fatalf("rlimit: %v", err)
	}
	bpf := NewBpfObjects()
	if err := bpf.Load(); err != nil {
		t.Fatalf("load bpf: %v", err)
	}
	defer bpf.Close()
	if err := bpf.GlobalConfig.Set(IpEntrypointDataplaneConfig{
		N3Ipv4Address: binary.LittleEndian.Uint32(net.ParseIP("10.3.0.10").To4()),
		N9Ipv4Address: binary.LittleEndian.Uint32(net.ParseIP("10.3.0.20").To4()),
	}); err != nil {
		t.Fatalf("global config: %v", err)
	}

	ueIP := net.IP{10, 60, 0, 1}
	far := FarInfo{Action: 2, OuterHeaderCreation: 1, RemoteIP: binary.LittleEndian.Uint32(net.IP{10, 3, 0, 10}), Teid: 2}
	qer := QerInfo{GateStatusUL: 0, GateStatusDL: 0, Qfi: 1}
	if err := bpf.FarMap.Put(uint32(1), unsafe.Pointer(&far)); err != nil {
		t.Fatalf("put far: %v", err)
	}
	if err := bpf.QerMap.Put(uint32(1), unsafe.Pointer(&qer)); err != nil {
		t.Fatalf("put qer: %v", err)
	}
	// DL PDR WITH a match-all SDF filter, referencing URR 1 — as the SMF installs.
	sdf := SdfFilter{
		Protocol:     1, // ip (any)
		SrcAddress:   IpWMask{Type: 0},
		DstAddress:   IpWMask{Type: 0},
		SrcPortRange: PortRange{LowerBound: 0, UpperBound: 65535},
		DstPortRange: PortRange{LowerBound: 0, UpperBound: 65535},
	}
	if err := bpf.PutPdrDownlink(ueIP, PdrInfo{FarId: 1, QerId: 1, Urr1Id: 1, SdfFilter: &sdf}); err != nil {
		t.Fatalf("put pdr: %v", err)
	}
	if err := bpf.UrrMap.Update(uint32(1), unsafe.Pointer(&UrrInfo{}), 0); err != nil {
		t.Fatalf("clear urr: %v", err)
	}

	ret, _, err := bpf.UpfIpEntrypointFunc.Test(buildDownlinkPacket(t, ueIP))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if ret == xdpDrop {
		t.Fatalf("SDF-PDR packet dropped (ret=%d)", ret)
	}
	var u UrrInfo
	if err := bpf.UrrMap.Lookup(uint32(1), unsafe.Pointer(&u)); err != nil {
		t.Fatalf("lookup urr: %v", err)
	}
	if u.DownlinkPackets != 1 || u.DownlinkVolume == 0 {
		t.Fatalf("SDF-PDR URR NOT metered: dlPkts=%d dlVol=%d — datapath must use sdf_rules.urr1_id on SDF match", u.DownlinkPackets, u.DownlinkVolume)
	}
	t.Logf("OK: SDF-PDR URR metered via sdf_rules: dlVol=%d dlPkts=%d", u.DownlinkVolume, u.DownlinkPackets)
}
