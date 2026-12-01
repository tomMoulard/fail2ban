package logger_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tomMoulard/fail2ban/pkg/logger"
)

// syncBuffer is a bytes.Buffer that a timer goroutine can write to while the
// test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n, err := b.buf.Write(p)
	if err != nil {
		return n, fmt.Errorf("failed to write to the buffer: %w", err)
	}

	return n, nil
}

func (b *syncBuffer) events(t *testing.T) []logger.Event {
	t.Helper()

	b.mu.Lock()
	defer b.mu.Unlock()

	var events []logger.Event

	for line := range strings.SplitSeq(strings.TrimSpace(b.buf.String()), "\n") {
		if line == "" {
			continue
		}

		var e logger.Event

		require.NoError(t, json.Unmarshal([]byte(line), &e), line)

		events = append(events, e)
	}

	return events
}

func TestParseLevel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input   string
		want    logger.Level
		wantErr bool
	}{
		{input: "", want: logger.LevelError},
		{input: "DEBUG", want: logger.LevelDebug},
		{input: "debug", want: logger.LevelDebug},
		{input: "Info", want: logger.LevelInfo},
		{input: "WARN", want: logger.LevelWarn},
		{input: "warning", want: logger.LevelWarn},
		{input: " ERROR ", want: logger.LevelError},
		{input: "TRACE", want: logger.LevelError, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			t.Parallel()

			got, err := logger.ParseLevel(test.input)
			if test.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, test.want, got)
		})
	}
}

// TestLoggerThreshold checks that the entries at or above the threshold go to
// stderr, which Traefik shows at its ERROR level, and that the other entries
// go to stdout, which Traefik shows at its DEBUG level only (#246).
func TestLoggerThreshold(t *testing.T) {
	t.Parallel()

	tests := []struct {
		threshold  logger.Level
		wantStdout []string
		wantStderr []string
	}{
		{
			threshold:  logger.LevelDebug,
			wantStdout: []string{},
			wantStderr: []string{"debug", "info", "warn", "error"},
		},
		{
			threshold:  logger.LevelInfo,
			wantStdout: []string{"debug"},
			wantStderr: []string{"info", "warn", "error"},
		},
		{
			threshold:  logger.LevelWarn,
			wantStdout: []string{"debug", "info"},
			wantStderr: []string{"warn", "error"},
		},
		{
			threshold:  logger.LevelError,
			wantStdout: []string{"debug", "info", "warn"},
			wantStderr: []string{"error"},
		},
	}

	for _, test := range tests {
		t.Run(test.threshold.String(), func(t *testing.T) {
			t.Parallel()

			var stdout, stderr syncBuffer

			l := logger.NewWithWriters(test.threshold, &stdout, &stderr)
			l.Debug("debug")
			l.Info("info")
			l.Warn("warn")
			l.Error("error")

			assert.Equal(t, test.wantStdout, messages(stdout.events(t)))
			assert.Equal(t, test.wantStderr, messages(stderr.events(t)))

			for _, e := range append(stdout.events(t), stderr.events(t)...) {
				assert.Equal(t, e.Msg, e.Level, "the entry keeps its own level")
			}
		})
	}
}

func TestLoggerBan(t *testing.T) {
	t.Parallel()

	var stdout, stderr syncBuffer

	l := logger.NewWithWriters(logger.LevelInfo, &stdout, &stderr)
	l.Ban("10.0.0.1", "3 requests in 10m0s, maxretry is 3", 20*time.Millisecond)

	events := stderr.events(t)
	require.Len(t, events, 1)
	assert.Equal(t, "info", events[0].Level)
	assert.Equal(t, "Plugin: FailToBan: IP banned", events[0].Msg)
	assert.Equal(t, "10.0.0.1", events[0].IP)
	assert.Equal(t, "3 requests in 10m0s, maxretry is 3", events[0].Reason)
	assert.Equal(t, "20ms", events[0].Bantime)

	assert.Eventually(t, func() bool {
		return len(stderr.events(t)) == 2
	}, time.Second, 5*time.Millisecond)

	events = stderr.events(t)
	assert.Equal(t, "Plugin: FailToBan: IP unbanned", events[1].Msg)
	assert.Equal(t, "10.0.0.1", events[1].IP)
	assert.Equal(t, "bantime ended", events[1].Reason)
	assert.Empty(t, stdout.events(t))
}

func messages(events []logger.Event) []string {
	msgs := make([]string, 0, len(events))
	for _, e := range events {
		msgs = append(msgs, e.Msg)
	}

	return msgs
}
