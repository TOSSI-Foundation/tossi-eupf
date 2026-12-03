// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

// Package logline makes the eUPF's zerolog events TossiCore log lines, written by the same line-maker as every other
// TossiCore NF (Tossi-libs/util/logger).
package logline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// out is the writer every eUPF line goes through: zerolog's events and Go's standard log.
var out = NewWriter(zapcore.Lock(os.Stdout), tossilog.ColourWanted())

// init sets up the eUPF's logging while Go starts the program: before main, and before the config package's own init
// logs (that package imports this one for this reason). Its first line is the eUPF's TossiCore start line.
func init() {
	zerolog.TimeFieldFormat = time.RFC3339Nano
	log.Logger = zerolog.New(out).With().Timestamp().Caller().Logger()
	stdlog.SetFlags(stdlog.Llongfile)
	stdlog.SetOutput(out.StdWriter())

	version, build := tossilog.BuildInfo()
	log.Info().Str("category", "MAIN").Str("version", version).Str("build", build).Str("go", runtime.Version()).
		Str("times", "UTC").Msg("TossiCore UPF starting")
	if note := os.Getenv("TOSSI_START_NOTE"); note != "" {
		log.Info().Str("category", "MAIN").Msg(note)
	}
}

// Writer receives zerolog's events (one JSON object per write) and writes each as one TossiCore line.
type Writer struct {
	core zapcore.Core
	raw  io.Writer
}

// NewWriter returns a Writer that writes TossiCore lines to out, coloured when colour is true.
func NewWriter(out zapcore.WriteSyncer, colour bool) *Writer {
	return &Writer{core: tossilog.NewTossiCore(zapcore.DebugLevel, out, colour), raw: out}
}

// Write writes the event in p as one TossiCore line; text that is not a zerolog event passes through unchanged.
func (w *Writer) Write(p []byte) (int, error) {
	ent, fields, err := eventOf(p)
	if err != nil {
		return w.raw.Write(p)
	}
	return len(p), w.core.Write(ent, fields)
}

// eventOf reads one zerolog event: its level, time, message and code location, and its other fields in the order the
// code added them. The NF is UPF; the category is the event's own "category" field, or else the Go package that logged.
func eventOf(p []byte) (zapcore.Entry, []zapcore.Field, error) {
	d := json.NewDecoder(bytes.NewReader(p))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return zapcore.Entry{}, nil, fmt.Errorf("not a zerolog event")
	}
	ent := zapcore.Entry{Level: zapcore.InfoLevel, Time: time.Now()}
	category := ""
	var rest []zapcore.Field
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return zapcore.Entry{}, nil, err
		}
		key, _ := tok.(string)
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return zapcore.Entry{}, nil, err
		}
		var text string
		_ = json.Unmarshal(raw, &text)
		switch key {
		case zerolog.LevelFieldName:
			ent.Level = levelOf(text)
		case zerolog.TimestampFieldName:
			if t, err := time.Parse(time.RFC3339Nano, text); err == nil {
				ent.Time = t
			}
		case zerolog.MessageFieldName:
			ent.Message = text
		case zerolog.CallerFieldName:
			ent.Caller = callerOf(text)
		case "category":
			category = text
		default:
			rest = appendField(rest, key, raw)
		}
	}
	if category == "" {
		category = packageOf(ent.Caller)
	}
	fields := append([]zapcore.Field{zap.String("component", "UPF"), zap.String("category", category)}, rest...)
	return ent, fields, nil
}

// appendField adds one zerolog field to fields. A JSON object, such as a FAR an eUPF line logs whole, becomes one
// field per member, named parent.member in snake_case (far.remote_ip, qer.max_bitrate_ul) and in the object's own
// order, so the line stays flat key=value text.
func appendField(fields []zapcore.Field, key string, raw json.RawMessage) []zapcore.Field {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		if _, err := d.Token(); err == nil {
			members := 0
			for d.More() {
				tok, err := d.Token()
				if err != nil {
					break
				}
				var member json.RawMessage
				if err := d.Decode(&member); err != nil {
					break
				}
				name, _ := tok.(string)
				fields = appendField(fields, key+"."+snakeCase(name), member)
				members++
			}
			if members == 0 {
				fields = append(fields, zap.String(key, "{}"))
			}
			return fields
		}
	}
	var value interface{}
	if err := d.Decode(&value); err != nil {
		return append(fields, zap.String(key, string(raw)))
	}
	return append(fields, zap.Any(key, value))
}

// snakeCase writes a Go field name in snake_case: MaxBitrateUL -> max_bitrate_ul, Qfi -> qfi; remote_ip stays.
func snakeCase(name string) string {
	runes := []rune(name)
	var b strings.Builder
	for i, r := range runes {
		if unicode.IsUpper(r) {
			afterLower := i > 0 && (unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1]))
			acronymEnds := i > 0 && unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if afterLower || acronymEnds {
				b.WriteByte('_')
			}
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// levelOf returns the zap level of a zerolog level name (trace is shown as DEBUG).
func levelOf(name string) zapcore.Level {
	switch name {
	case "trace", "debug":
		return zapcore.DebugLevel
	case "warn":
		return zapcore.WarnLevel
	case "error":
		return zapcore.ErrorLevel
	case "fatal":
		return zapcore.FatalLevel
	case "panic":
		return zapcore.PanicLevel
	}
	return zapcore.InfoLevel
}

// callerOf reads zerolog's "file.go:123" code location.
func callerOf(s string) zapcore.EntryCaller {
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return zapcore.EntryCaller{}
	}
	line, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return zapcore.EntryCaller{}
	}
	return zapcore.EntryCaller{Defined: true, File: s[:i], Line: line}
}

// packageOf names the Go package a line came from, as its category: core -> CORE, ebpf -> EBPF, the eUPF's main
// (package folder cmd) -> MAIN; "-" when the location is unknown.
func packageOf(c zapcore.EntryCaller) string {
	if !c.Defined {
		return "-"
	}
	dir := path.Base(path.Dir(c.File))
	if dir == "cmd" {
		return "MAIN"
	}
	return dir
}

// StdWriter returns a writer for Go's standard log package, set up with log.Llongfile: each line it gets, such as
// "/app/cmd/config/config.go:115: Startup config: map[...]", becomes one TossiCore INFO line.
func (w *Writer) StdWriter() io.Writer {
	return stdWriter{w}
}

type stdWriter struct {
	w *Writer
}

func (s stdWriter) Write(p []byte) (int, error) {
	text := strings.TrimRight(string(p), "\n")
	ent := zapcore.Entry{Level: zapcore.InfoLevel, Time: time.Now(), Message: text}
	if i := strings.Index(text, ": "); i > 0 {
		if c := callerOf(text[:i]); c.Defined {
			ent.Caller, ent.Message = c, text[i+2:]
		}
	}
	fields := []zapcore.Field{zap.String("component", "UPF"), zap.String("category", packageOf(ent.Caller))}
	return len(p), s.w.core.Write(ent, fields)
}

// AccessLog writes one TossiCore line per API request: "GET /api/v1/packet_stats  status=200 client=127.0.0.1 took=89µs".
func AccessLog() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		target := c.Request.URL.Path
		if q := c.Request.URL.RawQuery; q != "" {
			target += "?" + q
		}
		ev := log.Info().Str("category", "API").Int("status", c.Writer.Status()).Str("client", c.ClientIP()).
			Str("took", time.Since(start).Round(time.Microsecond).String())
		if msg := c.Errors.ByType(gin.ErrorTypePrivate).String(); msg != "" {
			ev = ev.Str("error", msg)
		}
		ev.Msg(c.Request.Method + " " + target)
	}
}

// Recovery answers 500 to a request whose handler panicked, and writes the panic as one TossiCore ERROR line.
func Recovery() gin.HandlerFunc {
	return gin.CustomRecoveryWithWriter(io.Discard, func(c *gin.Context, err any) {
		log.Error().Str("category", "API").Msgf("panic in %s %s: %v", c.Request.Method, c.Request.URL.Path, err)
		c.AbortWithStatus(500)
	})
}
