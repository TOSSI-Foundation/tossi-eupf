// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"testing"

	"github.com/wmnsk/go-pfcp/ie"
)

func TestApplyActionText(t *testing.T) {
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{[]byte{0x02}, "FORW"},
		{[]byte{0x0c}, "BUFF+NOCP"},
		{[]byte{0x01, 0x04}, "DROP+DDPN"},
		{[]byte{0x00}, "none"},
		{nil, "none"},
	} {
		if got := applyActionText(c.in); got != c.want {
			t.Errorf("applyActionText(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFlagText(t *testing.T) {
	if got := flagText(0x03, "DURAT", "VOLUM", "EVENT"); got != "DURAT+VOLUM" {
		t.Errorf("got %q", got)
	}
	if got := flagText(0x08, "DURAT", "VOLUM", "EVENT"); got != "none" {
		t.Errorf("a bit without a name: got %q", got)
	}
}

func TestInterfaceName(t *testing.T) {
	for _, c := range []struct {
		v           uint8
		destination bool
		want        string
	}{
		{ie.SrcInterfaceAccess, false, "access"},
		{ie.DstInterfaceCore, true, "core"},
		{ie.DstInterfaceSGiLANN6LAN, true, "n6-lan"},
		{4, true, "li-function"},
		{4, false, "5g-vn-internal"},
		{5, true, "5g-vn-internal"},
		{9, false, "9"},
	} {
		if got := interfaceName(c.v, c.destination); got != c.want {
			t.Errorf("interfaceName(%d, %v) = %q, want %q", c.v, c.destination, got, c.want)
		}
	}
}

func TestGateText(t *testing.T) {
	if gateText(0) != "OPEN" || gateText(1) != "CLOSED" || gateText(7) != "7" {
		t.Errorf("gate names wrong: %q %q %q", gateText(0), gateText(1), gateText(7))
	}
}
