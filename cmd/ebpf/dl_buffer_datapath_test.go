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
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"
)

const farActionBuff = 0x04 // FAR_BUFF (no FORW bit)

type dlNotifyEventTest struct {
	Family uint8
	_      [3]uint8
	UeIP   [16]byte
}

// TestDlBufferNotify verifies downlink buffering support: a DL packet hitting a
// FAR marked BUFF is dropped by XDP *and* emits a downlink-data event (UE IP) on
// the ring buffer — the trigger the control plane turns into a Downlink Data
// Report. A FAR marked FORW must NOT emit an event.
func TestDlBufferNotify(t *testing.T) {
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
	qer := QerInfo{GateStatusUL: 0, GateStatusDL: 0, Qfi: 1}
	if err := bpf.QerMap.Put(uint32(1), unsafe.Pointer(&qer)); err != nil {
		t.Fatalf("put qer: %v", err)
	}

	rd, err := ringbuf.NewReader(bpf.DlNotifyRingbuf)
	if err != nil {
		t.Fatalf("open ringbuf: %v", err)
	}
	defer rd.Close()

	pkt := buildDownlinkPacket(t, ueIP)

	// ---- (A) BUFF FAR: packet dropped + one ring event with the UE IP ----
	farBuff := FarInfo{Action: farActionBuff, OuterHeaderCreation: 1, RemoteIP: binary.LittleEndian.Uint32(net.IP{10, 3, 0, 10}), Teid: 2}
	if err := bpf.FarMap.Put(uint32(1), unsafe.Pointer(&farBuff)); err != nil {
		t.Fatalf("put far buff: %v", err)
	}
	if err := bpf.PutPdrDownlink(ueIP, PdrInfo{FarId: 1, QerId: 1}); err != nil {
		t.Fatalf("put pdr: %v", err)
	}

	ret, _, err := bpf.UpfIpEntrypointFunc.Test(pkt)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if ret != xdpDrop {
		t.Fatalf("BUFF FAR: expected XDP_DROP=%d, got %d", xdpDrop, ret)
	}

	rd.SetDeadline(time.Now().Add(2 * time.Second))
	rec, err := rd.Read()
	if err != nil {
		t.Fatalf("expected a DL-buffer ring event, got: %v", err)
	}
	var ev dlNotifyEventTest
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
		t.Fatalf("decode event: %v", err)
	}
	if ev.Family != 4 {
		t.Errorf("event family = %d, want 4 (IPv4)", ev.Family)
	}
	if got := net.IP(ev.UeIP[:4]); !got.Equal(ueIP) {
		t.Errorf("event UE IP = %s, want %s", got, ueIP)
	}
	t.Logf("(A) BUFF OK: DL packet dropped + ring event for UE %s", net.IP(ev.UeIP[:4]))

	// ---- (B) FORW FAR: packet handled normally, NO event ----
	farForw := FarInfo{Action: 0x02 /*FORW*/, OuterHeaderCreation: 1, RemoteIP: binary.LittleEndian.Uint32(net.IP{10, 3, 0, 10}), Teid: 2}
	if err := bpf.FarMap.Update(uint32(1), unsafe.Pointer(&farForw), 0); err != nil {
		t.Fatalf("update far forw: %v", err)
	}
	if ret, _, _ = bpf.UpfIpEntrypointFunc.Test(pkt); ret == xdpDrop {
		t.Fatalf("FORW FAR unexpectedly dropped (ret=%d)", ret)
	}
	rd.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := rd.Read(); err == nil {
		t.Error("FORW FAR must NOT emit a DL-buffer event")
	}
	t.Logf("(B) FORW OK: no DL-buffer event emitted for a forwarding FAR")
}
