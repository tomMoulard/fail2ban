package status

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// callRecorder is a response writer that records the order of the calls it
// gets, to show when the codeCatcher flushes.
type callRecorder struct {
	header http.Header
	calls  []string
}

func (r *callRecorder) Header() http.Header { return r.header }

func (r *callRecorder) Write(buf []byte) (int, error) {
	r.calls = append(r.calls, "write "+string(buf))

	return len(buf), nil
}

func (r *callRecorder) WriteHeader(code int) {
	r.calls = append(r.calls, "header "+strconv.Itoa(code))
}

func (r *callRecorder) Flush() { r.calls = append(r.calls, "flush") }

// TestCodeCatcherFlushesStreams reproduces issue #336: under Yaegi, the
// compiled reverse proxy cannot call codeCatcher.Flush, so the catcher must
// flush a streamed response itself, as httputil.ReverseProxy does.
func TestCodeCatcherFlushesStreams(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		header    map[string]string
		code      int
		wantCalls []string
	}{
		{
			name:      "server-sent events",
			header:    map[string]string{"Content-Type": "text/event-stream"},
			code:      http.StatusOK,
			wantCalls: []string{"header 200", "flush", "write data: a\n\n", "flush"},
		},
		{
			name:      "server-sent events with parameters and a Content-Length",
			header:    map[string]string{"Content-Type": "text/event-stream; charset=utf-8", "Content-Length": "10"},
			code:      http.StatusOK,
			wantCalls: []string{"header 200", "flush", "write data: a\n\n", "flush"},
		},
		{
			name:      "unknown length",
			header:    map[string]string{"Content-Type": "application/x-ndjson"},
			code:      http.StatusOK,
			wantCalls: []string{"header 200", "flush", "write data: a\n\n", "flush"},
		},
		{
			name:      "unknown length without Content-Type",
			header:    map[string]string{},
			code:      http.StatusOK,
			wantCalls: []string{"header 200", "write data: a\n\n", "flush"},
		},
		{
			name:      "known length",
			header:    map[string]string{"Content-Type": "text/plain", "Content-Length": "10"},
			code:      http.StatusOK,
			wantCalls: []string{"header 200", "write data: a\n\n"},
		},
		{
			name:      "filtered code",
			header:    map[string]string{"Content-Type": "text/event-stream"},
			code:      http.StatusUnauthorized,
			wantCalls: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rec := &callRecorder{header: make(http.Header)}
			httpCodeRanges, err := NewHTTPCodeRanges([]string{"400-499"})
			require.NoError(t, err)

			cc := newCodeCatcher(rec, httpCodeRanges)

			// Like the reverse proxy under Yaegi: no call to cc.Flush.
			for k, v := range test.header {
				cc.Header().Set(k, v)
			}

			cc.WriteHeader(test.code)

			_, err = cc.Write([]byte("data: a\n\n"))
			require.NoError(t, err)

			assert.Equal(t, test.wantCalls, rec.calls)
		})
	}
}

// TestCodeCatcherKeepsContentTypeSniffing checks that net/http still sets the
// Content-Type from the body when the backend sets no Content-Type: the
// catcher must not flush the headers before the first body bytes.
func TestCodeCatcherKeepsContentTypeSniffing(t *testing.T) {
	t.Parallel()

	httpCodeRanges, err := NewHTTPCodeRanges([]string{"400-499"})
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cc := newCodeCatcher(w, httpCodeRanges)
		cc.WriteHeader(http.StatusOK)

		_, err := cc.Write([]byte("<html><body>hello</body></html>"))
		assert.NoError(t, err)
	}))
	t.Cleanup(server.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := server.Client().Do(req)
	require.NoError(t, err)

	t.Cleanup(func() { assert.NoError(t, resp.Body.Close()) })

	assert.Equal(t, "text/html; charset=utf-8", resp.Header.Get("Content-Type"))
}
