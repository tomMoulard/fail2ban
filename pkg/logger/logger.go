// Package logger provides structured JSON logging for the fail2ban plugin.
//
// Traefik gives a plugin two outputs: it logs the plugin stdout at its DEBUG
// level and the plugin stderr at its ERROR level. A Logger writes the entries
// at or above its threshold to stderr, so that Traefik shows them with its
// default configuration. It writes the other entries to stdout, so that they
// stay available when Traefik runs at its DEBUG level.
//
// Under Yaegi, only fmt.Print, fmt.Printf and fmt.Println reach the plugin
// stdout of Traefik, and only the log package reaches its stderr. os.Stdout
// and os.Stderr stay the outputs of the Traefik process, because Traefik
// gives Yaegi writers that are not files. Thus a Logger writes with
// fmt.Print and log.Writer, never with os.Stdout or os.Stderr.
package logger

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"
)

// Level is the severity of a log entry.
type Level int

// The log levels, from the most verbose to the least verbose.
const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

// DefaultLevel is the threshold of a Logger when the configuration does not
// set one.
const DefaultLevel = LevelError

// String returns the name of the level, as written in the log entries.
func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	default:
		return fmt.Sprintf("level(%d)", int(l))
	}
}

// ParseLevel returns the level named s. It ignores the case of s. An empty s
// gives DefaultLevel.
func ParseLevel(s string) (Level, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "":
		return DefaultLevel, nil
	case "DEBUG":
		return LevelDebug, nil
	case "INFO":
		return LevelInfo, nil
	case "WARN", "WARNING":
		return LevelWarn, nil
	case "ERROR":
		return LevelError, nil
	default:
		return DefaultLevel, fmt.Errorf("unknown log level %q, use DEBUG, INFO, WARN or ERROR", s)
	}
}

// Event represents a structured log entry.
type Event struct {
	Time       string `json:"time"`
	Level      string `json:"level"`
	Msg        string `json:"msg"`
	IP         string `json:"ip,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Bantime    string `json:"bantime,omitempty"`
	StatusCode int    `json:"statusCode,omitempty"`
	Method     string `json:"method,omitempty"`
	Path       string `json:"path,omitempty"`
	UA         string `json:"ua,omitempty"`
	Header     string `json:"header,omitempty"`
	FallbackIP string `json:"fallbackIp,omitempty"`
	Err        string `json:"error,omitempty"`
}

// Logger writes JSON log entries. The entries at or above its threshold go to
// stderr, the other entries go to stdout. A nil *Logger writes with the
// default Logger, which has the DefaultLevel threshold.
type Logger struct {
	threshold Level
	stdout    io.Writer
	stderr    io.Writer
	mu        sync.Mutex
}

// New returns a Logger that writes to the plugin stdout and stderr of
// Traefik.
func New(threshold Level) *Logger {
	return &Logger{threshold: threshold}
}

// NewWithWriters returns a Logger that writes to stdout and stderr instead of
// the plugin stdout and stderr of Traefik.
func NewWithWriters(threshold Level, stdout, stderr io.Writer) *Logger {
	return &Logger{threshold: threshold, stdout: stdout, stderr: stderr}
}

var std = New(DefaultLevel)

// Debug writes a debug-level JSON log entry with the default Logger.
func Debug(msg string, fields ...func(*Event)) { std.Debug(msg, fields...) }

// Info writes an info-level JSON log entry with the default Logger.
func Info(msg string, fields ...func(*Event)) { std.Info(msg, fields...) }

// Warn writes a warn-level JSON log entry with the default Logger.
func Warn(msg string, fields ...func(*Event)) { std.Warn(msg, fields...) }

// Error writes an error-level JSON log entry with the default Logger.
func Error(msg string, fields ...func(*Event)) { std.Error(msg, fields...) }

// Debug writes a debug-level JSON log entry.
func (l *Logger) Debug(msg string, fields ...func(*Event)) { l.write(LevelDebug, msg, fields...) }

// Info writes an info-level JSON log entry.
func (l *Logger) Info(msg string, fields ...func(*Event)) { l.write(LevelInfo, msg, fields...) }

// Warn writes a warn-level JSON log entry.
func (l *Logger) Warn(msg string, fields ...func(*Event)) { l.write(LevelWarn, msg, fields...) }

// Error writes an error-level JSON log entry.
func (l *Logger) Error(msg string, fields ...func(*Event)) { l.write(LevelError, msg, fields...) }

// Ban writes an info-level entry for the ban of ip. When bantime ends, it
// writes an info-level entry for the unban of ip. It never blocks, so the
// jail can call it with its lock held.
func (l *Logger) Ban(ip, reason string, bantime time.Duration) {
	l.Info("Plugin: FailToBan: IP banned",
		WithIP(ip),
		WithReason(reason),
		WithBantime(bantime),
	)

	time.AfterFunc(bantime, func() {
		l.Info("Plugin: FailToBan: IP unbanned",
			WithIP(ip),
			WithReason("bantime ended"),
		)
	})
}

func (l *Logger) write(level Level, msg string, fields ...func(*Event)) {
	if l == nil {
		l = std
	}

	e := &Event{
		Time:  time.Now().UTC().Format(time.RFC3339),
		Level: level.String(),
		Msg:   msg,
	}

	for _, f := range fields {
		f(e)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	b, err := json.Marshal(e)
	if err != nil {
		_, _ = fmt.Fprintf(l.errWriter(), `{"level":"error","msg":"failed to marshal log event","error":%q,"fallback":%q}`+"\n", err.Error(), e.Msg)

		return
	}

	out := l.outWriter()
	if level >= l.threshold {
		out = l.errWriter()
	}

	_, _ = fmt.Fprintln(out, string(b))
}

// printWriter writes with fmt.Print, the only way to the plugin stdout of
// Traefik under Yaegi.
type printWriter struct{}

func (printWriter) Write(p []byte) (int, error) {
	n, err := fmt.Print(string(p))
	if err != nil {
		return n, fmt.Errorf("failed to print the log entry: %w", err)
	}

	return n, nil
}

func (l *Logger) outWriter() io.Writer {
	if l.stdout != nil {
		return l.stdout
	}

	return printWriter{}
}

// errWriter returns the output of the log package, the only way to the
// plugin stderr of Traefik under Yaegi.
func (l *Logger) errWriter() io.Writer {
	if l.stderr != nil {
		return l.stderr
	}

	return log.Writer()
}

// WithIP sets the IP field.
func WithIP(ip string) func(*Event) {
	return func(e *Event) { e.IP = ip }
}

// WithReason sets the Reason field.
func WithReason(reason string) func(*Event) {
	return func(e *Event) { e.Reason = reason }
}

// WithBantime sets the Bantime field.
func WithBantime(bantime time.Duration) func(*Event) {
	return func(e *Event) { e.Bantime = bantime.String() }
}

// WithStatusCode sets the StatusCode field.
func WithStatusCode(code int) func(*Event) {
	return func(e *Event) { e.StatusCode = code }
}

// WithMethod sets the Method field.
func WithMethod(method string) func(*Event) {
	return func(e *Event) { e.Method = method }
}

// WithPath sets the Path field.
func WithPath(path string) func(*Event) {
	return func(e *Event) { e.Path = path }
}

// WithUA sets the UA (user-agent) field.
func WithUA(ua string) func(*Event) {
	return func(e *Event) { e.UA = ua }
}

// WithHeader sets the Header field.
func WithHeader(header string) func(*Event) {
	return func(e *Event) { e.Header = header }
}

// WithFallbackIP sets the FallbackIP field.
func WithFallbackIP(ip string) func(*Event) {
	return func(e *Event) { e.FallbackIP = ip }
}

// WithErr sets the Err field.
func WithErr(err string) func(*Event) {
	return func(e *Event) { e.Err = err }
}
