// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package logline

import (
	"bytes"
	"errors"
	stdlog "log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.uber.org/zap/zapcore"
)

// logged returns what one zerolog call writes through a Writer, after the 23-character time.
func logged(t *testing.T, write func(l zerolog.Logger)) string {
	t.Helper()
	var buf bytes.Buffer
	write(zerolog.New(NewWriter(zapcore.AddSync(&buf), false)).With().Timestamp().Logger())
	line := strings.TrimSuffix(buf.String(), "\n")
	if len(line) < 23 || strings.Contains(line, "\n") {
		t.Fatalf("not one TossiCore line: %q", buf.String())
	}
	return line[23:]
}

func TestInfoLine(t *testing.T) {
	got := logged(t, func(l zerolog.Logger) {
		l.Info().Str("caller", "/app/cmd/core/pfcp_server.go:88").Msgf("Attached XDP program to iface %q (index %d)", "n3", 7)
	})
	if want := `  UPF    CORE      INFO   Attached XDP program to iface "n3" (index 7)`; got != want {
		t.Errorf("\n got  %q\n want %q", got, want)
	}
}

func TestWarnLineWithFieldsAndLocation(t *testing.T) {
	got := logged(t, func(l zerolog.Logger) {
		l.Warn().Str("caller", "/app/cmd/main.go:163").Err(errors.New("no route to host")).Int("tries", 3).Msg("PFCP peer unreachable")
	})
	if want := `  UPF    MAIN      WARN   PFCP peer unreachable  error="no route to host" tries=3  (cmd/main.go:163)`; got != want {
		t.Errorf("\n got  %q\n want %q", got, want)
	}
}

func TestAPIRequestLine(t *testing.T) {
	got := logged(t, func(l zerolog.Logger) {
		l.Info().Str("category", "API").Int("status", 200).Str("client", "127.0.0.1").Str("took", "89µs").Msg("GET /api/v1/packet_stats")
	})
	if want := `  UPF    API       INFO   GET /api/v1/packet_stats  status=200 client=127.0.0.1 took=89µs`; got != want {
		t.Errorf("\n got  %q\n want %q", got, want)
	}
}

func TestTextThatIsNotAnEventPassesThrough(t *testing.T) {
	var buf bytes.Buffer
	if _, err := NewWriter(zapcore.AddSync(&buf), false).Write([]byte("plain text\n")); err != nil || buf.String() != "plain text\n" {
		t.Errorf("got %q, %v", buf.String(), err)
	}
}

func TestStandardLogLine(t *testing.T) {
	var buf bytes.Buffer
	std := stdlog.New(NewWriter(zapcore.AddSync(&buf), false).StdWriter(), "", stdlog.Llongfile)
	std.Printf("Startup config: map[interface_name:[access core] xdp_attach_mode:native]")
	line := strings.TrimSuffix(buf.String(), "\n")
	if want := "  UPF    LOGLINE   INFO   Startup config: map[interface_name:[access core] xdp_attach_mode:native]"; line[23:] != want {
		t.Errorf("\n got  %q\n want %q", line[23:], want)
	}
}

func TestAccessLogAndRecovery(t *testing.T) {
	var buf bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(NewWriter(zapcore.AddSync(&buf), false)).With().Timestamp().Logger()
	t.Cleanup(func() { log.Logger = saved })

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(AccessLog(), Recovery())
	r.GET("/api/v1/packet_stats", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/api/v1/boom", func(c *gin.Context) { panic("map lookup failed") })
	for _, path := range []string{"/api/v1/packet_stats", "/api/v1/boom"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:50000"
		r.ServeHTTP(httptest.NewRecorder(), req)
	}

	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines, want 3:\n%s", len(lines), buf.String())
	}
	if want := "  UPF    API       INFO   GET /api/v1/packet_stats  status=200 client=127.0.0.1 took="; !strings.HasPrefix(lines[0][23:], want) {
		t.Errorf("request line\n got  %q\n want %q...", lines[0][23:], want)
	}
	if want := "  UPF    API       ERROR  panic in GET /api/v1/boom: map lookup failed"; lines[1][23:] != want {
		t.Errorf("panic line\n got  %q\n want %q", lines[1][23:], want)
	}
	if !strings.Contains(lines[2], " GET /api/v1/boom  status=500 ") {
		t.Errorf("panicked request not answered 500: %q", lines[2])
	}
}

// far is shaped like the eUPF's ebpf.FarInfo JSON: an object logged whole as one field.
type far struct {
	Action   uint8  `json:"action"`
	Teid     uint32 `json:"teid"`
	RemoteIP string `json:"remote_ip"`
}

func TestObjectFieldBecomesFlatFields(t *testing.T) {
	got := logged(t, func(l zerolog.Logger) {
		l.Info().Str("caller", "/app/cmd/core/pfcp_session_handlers.go:56").Uint32("far_id", 2).
			Interface("far", far{Action: 2, Teid: 4096, RemoteIP: "10.1.1.7"}).
			Interface("qer", struct{ GateStatusUL, MaxBitrateUL uint32 }{0, 100000}).Interface("empty", struct{}{}).
			Msg("FAR saved")
	})
	want := `  UPF    CORE      INFO   FAR saved  far_id=2 far.action=2 far.teid=4096 far.remote_ip=10.1.1.7` +
		` qer.gate_status_ul=0 qer.max_bitrate_ul=100000 empty={}`
	if got != want {
		t.Errorf("\n got  %q\n want %q", got, want)
	}
}

func TestSnakeCase(t *testing.T) {
	for in, want := range map[string]string{
		"MaxBitrateUL": "max_bitrate_ul", "Qfi": "qfi", "remote_ip": "remote_ip", "ULBitrate": "ul_bitrate",
		"UplinkVolume": "uplink_volume", "N3Address": "n3_address", "": "",
	} {
		if got := snakeCase(in); got != want {
			t.Errorf("snakeCase(%q) = %q, want %q", in, got, want)
		}
	}
}
