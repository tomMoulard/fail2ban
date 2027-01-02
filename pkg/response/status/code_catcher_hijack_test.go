package status

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCodeCatcherAfterHijack(t *testing.T) {
	for _, contentType := range []string{"", "text/plain"} {
		t.Run("content-type="+contentType, func(t *testing.T) {
			recovered := make(chan any, 1)

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				defer func() { recovered <- recover() }()

				catcher := newCodeCatcher(w, HTTPCodeRanges{{401, 401}})
				if contentType != "" {
					catcher.Header().Set("Content-Type", contentType)
				}

				conn, _, err := catcher.Hijack()
				if err != nil {
					t.Errorf("hijack: %v", err)

					return
				}

				_, _ = fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				_ = conn.Close()

				// What status.ServeHTTP does once next.ServeHTTP returns.
				catcher.WriteHeader(catcher.getCode())
			}))
			defer srv.Close()

			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			_, _ = fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_, _ = bufio.NewReader(conn).ReadString('\n')

			if r := <-recovered; r != nil {
				t.Fatalf("panic after hijack: %v", r)
			}
		})
	}
}
