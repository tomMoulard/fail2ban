package fail2ban

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tomMoulard/fail2ban/pkg/rules"
	"golang.org/x/net/websocket"
)

const testRemoteAddr = "10.0.0.0"

func TestDummy(t *testing.T) {
	t.Parallel()

	cfg := CreateConfig()
	t.Log(cfg)
}

func TestImportIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		list    List
		strWant []string
		err     error
	}{
		{
			name: "empty list",
			list: List{
				IP:    []string{},
				Files: []string{},
			},
			strWant: []string{},
			err:     nil,
		},

		{
			name: "simple import",
			list: List{
				IP:    []string{"192.168.0.0", "0.0.0.0", "255.255.255.255"},
				Files: []string{"tests/test-ipfile.txt"},
			},
			strWant: []string{"192.168.0.0", "255.0.0.0", "42.42.42.42", "13.38.70.00", "192.168.0.0", "0.0.0.0", "255.255.255.255"},
			err:     nil,
		},

		{
			name: "import only file",
			list: List{
				IP:    []string{},
				Files: []string{"tests/test-ipfile.txt"},
			},
			strWant: []string{"192.168.0.0", "255.0.0.0", "42.42.42.42", "13.38.70.00"},
			err:     nil,
		},

		{
			name: "import two file",
			list: List{
				IP:    []string{},
				Files: []string{"tests/test-ipfile.txt", "tests/test-ipfile.txt"},
			},
			strWant: []string{"192.168.0.0", "255.0.0.0", "42.42.42.42", "13.38.70.00", "192.168.0.0", "255.0.0.0", "42.42.42.42", "13.38.70.00"},
			err:     nil,
		},

		{
			name: "import only ip",
			list: List{
				IP:    []string{"192.168.0.0", "0.0.0.0", "255.255.255.255"},
				Files: []string{},
			},
			strWant: []string{"192.168.0.0", "0.0.0.0", "255.255.255.255"},
			err:     nil,
		},

		{
			name: "import no file",
			list: List{
				IP:    []string{},
				Files: []string{"tests/idontexist.txt"},
			},
			strWant: []string{},
			err:     errors.New("error when getting file content: open tests/idontexist.txt: no such file or directory"),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, e := ImportIP(test.list)
			t.Logf("%+v", got)

			if e != nil && e.Error() != test.err.Error() {
				t.Errorf("wanted %q got %q", test.err, e)
			}

			if len(got) != len(test.strWant) {
				t.Errorf("wanted '%d' got '%d'", len(test.strWant), len(got))
			}

			for i, elt := range test.strWant {
				if got[i] != elt {
					t.Errorf("wanted %q got %q", elt, got[i])
				}
			}
		})
	}
}

func TestFail2Ban(t *testing.T) {
	t.Parallel()

	remoteAddr := testRemoteAddr
	tests := []struct {
		name         string
		url          string
		cfg          *Config
		newError     bool
		expectStatus int
	}{
		{
			name: "no bantime",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Findtime: "300s",
					Maxretry: 20,
				},
			},
			newError:     true,
			expectStatus: http.StatusOK,
		},
		{
			name: "no findtime",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Maxretry: 20,
				},
			},
			newError:     true,
			expectStatus: http.StatusOK,
		},
		{
			name: "rule enabled",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Findtime: "300s",
					Maxretry: 20,
				},
			},
			newError:     false,
			expectStatus: http.StatusOK,
		},
		{
			name: "rule not enabled beside being denylisted",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled: false,
				},
				Denylist: List{
					IP: []string{remoteAddr},
				},
			},
			newError:     false,
			expectStatus: http.StatusOK,
		},
		{
			name: "bad regexp",
			url:  "/test",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Findtime: "300s",
					Maxretry: 10,
					Urlregexps: []rules.Urlregexp{
						{
							Regexp: "/(test",
							Mode:   "allow",
						},
					},
				},
			},
			newError: true,
		},
		{
			name: "invalid Regexp mode",
			url:  "/test",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Findtime: "300s",
					Maxretry: 20,
					Urlregexps: []rules.Urlregexp{
						{
							Regexp: "/test",
							Mode:   "not-an-actual-mode",
						},
					},
				},
			},
			newError:     false,
			expectStatus: http.StatusOK, // request not denylisted
		},
		{
			name: "url allowlisted",
			url:  "/test",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Findtime: "300s",
					Maxretry: 10,
					Urlregexps: []rules.Urlregexp{
						{
							Regexp: "/test",
							Mode:   "allow",
						},
					},
				},
			},
			newError:     false,
			expectStatus: http.StatusOK,
		},
		{
			name: "url denylisted",
			url:  "/test",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Findtime: "300s",
					Maxretry: 10,
					Urlregexps: []rules.Urlregexp{
						{
							Regexp: "/test",
							Mode:   "block",
						},
					},
				},
			},
			newError:     false,
			expectStatus: http.StatusTooManyRequests,
		},
		{
			name: "allowlist",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Findtime: "300s",
					Maxretry: 20,
				},
				Allowlist: List{
					IP: []string{remoteAddr},
				},
			},
			newError:     false,
			expectStatus: http.StatusOK,
		},
		{
			name: "denylist",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Findtime: "300s",
					Maxretry: 20,
				},
				Denylist: List{
					IP: []string{remoteAddr},
				},
			},
			newError:     false,
			expectStatus: http.StatusTooManyRequests,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			nextCount := atomic.Int32{}
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				nextCount.Add(1)
			})

			handler, err := New(t.Context(), next, test.cfg, "fail2ban_test")
			if err != nil {
				if test.newError != (err != nil) {
					t.Errorf("newError: wanted '%t' got '%t'", test.newError, err != nil)
				}

				return
			}

			url := "/"
			if test.url != "" {
				url = test.url
			}

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
			req.RemoteAddr = remoteAddr + ":1234"

			for range 10 {
				rw := httptest.NewRecorder()
				handler.ServeHTTP(rw, req)
				assert.Equal(t, test.expectStatus, rw.Code)
			}
		})
	}
}

func TestAllowlistCIDRDoesNotBan(t *testing.T) {
	t.Parallel()

	const remoteIP = "192.168.10.50"

	cfg := CreateConfig()
	cfg.Rules.Bantime = "3h"
	cfg.Rules.Findtime = "30m"
	cfg.Rules.Maxretry = 4
	cfg.Rules.StatusCode = "400-499"
	cfg.Allowlist = List{
		IP: []string{"192.168.0.0/16"},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	})

	handler, err := New(t.Context(), next, cfg, "fail2ban_test")
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.RemoteAddr = remoteIP + ":1234"

	for i := range 3 {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		assert.Equal(t, http.StatusBadRequest, recorder.Code, "request %d should pass through", i+1)
	}

	finalRecorder := httptest.NewRecorder()
	handler.ServeHTTP(finalRecorder, req)

	assert.NotEqual(t, http.StatusTooManyRequests, finalRecorder.Code, "allowlisted CIDR IP must not be banned")
	assert.Equal(t, http.StatusBadRequest, finalRecorder.Code, "allowlisted CIDR IP should receive backend status")
}

// https://github.com/tomMoulard/fail2ban/issues/67
func TestDeadlockWebsocket(t *testing.T) {
	t.Parallel()

	writeChan := make(chan any)
	concurentWSCount := atomic.Int32{}
	next := websocket.Handler(func(ws *websocket.Conn) {
		concurentWSCount.Add(1)
		<-writeChan
		t.Cleanup(func() {
			concurentWSCount.Add(-1)
		})

		_, _ = io.Copy(ws, ws)
	})

	cfg := CreateConfig()
	cfg.Rules.Maxretry = 20

	handler, err := New(t.Context(), next, cfg, "fail2ban_test")
	require.NoError(t, err)

	s := httptest.NewServer(handler)
	defer s.Close()

	wsURL := "ws" + strings.TrimPrefix(s.URL, "http")
	conns := make([]*websocket.Conn, 10)

	for i := range 10 {
		ws, err := websocket.Dial(wsURL, "", "http://localhost")
		require.NoError(t, err)

		defer func() { _ = ws.Close() }()

		conns[i] = ws
	}

	close(writeChan)

	for i := range 10 {
		msg := fmt.Sprintf("hello %d", i)

		n, err := conns[i].Write([]byte(msg))
		require.NoError(t, err)

		p := make([]byte, n)

		_, err = conns[i].Read(p)
		require.NoError(t, err)

		assert.Equal(t, msg, string(p))
	}

	assert.Equal(t, 10, int(concurentWSCount.Load()))
}

func TestSourceCriterion(t *testing.T) {
	t.Parallel()

	const (
		headerName       = "Cf-Connecting-Ip"
		trustedProxyAddr = "10.0.0.1"
		realClientIP     = "203.0.113.5"
		deniedClientIP   = "203.0.113.99"
	)

	baseConfig := func() *Config {
		cfg := CreateConfig()
		cfg.Rules.Bantime = "300s"
		cfg.Rules.Findtime = "300s"
		cfg.Rules.Maxretry = 20
		cfg.SourceCriterion = SourceCriterion{RequestHeaderName: headerName}

		return cfg
	}

	t.Run("ip from header is used instead of remote addr", func(t *testing.T) {
		t.Parallel()

		cfg := baseConfig()
		cfg.Denylist = List{IP: []string{deniedClientIP}}

		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})

		handler, err := New(t.Context(), next, cfg, "fail2ban_test")
		require.NoError(t, err)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = trustedProxyAddr + ":1234"
		req.Header.Set(headerName, deniedClientIP)

		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)

		assert.Equal(t, http.StatusTooManyRequests, rw.Code)
	})

	t.Run("allowlisted ip via header is not blocked", func(t *testing.T) {
		t.Parallel()

		cfg := baseConfig()
		cfg.Denylist = List{IP: []string{trustedProxyAddr}}
		cfg.Allowlist = List{IP: []string{realClientIP}}

		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
		})

		handler, err := New(t.Context(), next, cfg, "fail2ban_test")
		require.NoError(t, err)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = trustedProxyAddr + ":1234"
		req.Header.Set(headerName, realClientIP)

		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)

		assert.Equal(t, http.StatusCreated, rw.Code)
	})

	t.Run("missing configured header falls back to remote addr", func(t *testing.T) {
		t.Parallel()

		cfg := baseConfig()
		cfg.Denylist = List{IP: []string{trustedProxyAddr}}

		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})

		handler, err := New(t.Context(), next, cfg, "fail2ban_test")
		require.NoError(t, err)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = trustedProxyAddr + ":1234"

		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)

		assert.Equal(t, http.StatusTooManyRequests, rw.Code)
	})
}

func TestFail2Ban_SuccessiveRequests(t *testing.T) {
	t.Parallel()

	remoteAddr := testRemoteAddr
	tests := []struct {
		name          string
		cfg           *Config
		handlerStatus []int // HTTP code the internal HTTP handler should return
		expectStatus  []int // HTTP code the downstream client should request after passing through fail2ban
	}{
		{
			name: "rule enabled, 200 code does not increment count or ban",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:    true,
					Bantime:    "300s",
					Findtime:   "300s",
					Maxretry:   3,
					StatusCode: "404",
				},
			},
			// multiple OKs in a row should not result in a ban
			handlerStatus: []int{http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK},
			expectStatus:  []int{http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK},
		},
		{
			name: "rule enabled, single 404 does not ban",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:    true,
					Bantime:    "300s",
					Findtime:   "300s",
					Maxretry:   3,
					StatusCode: "404",
				},
			},
			handlerStatus: []int{http.StatusNotFound, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK},
			expectStatus:  []int{http.StatusNotFound, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK},
		},
		{
			name: "rule enabled, multiple 404 causes ban",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:    true,
					Bantime:    "300s",
					Findtime:   "300s",
					Maxretry:   3,
					StatusCode: "404",
				},
			},
			// the remaining OKs will not reach the client as it is banned
			handlerStatus: []int{http.StatusNotFound, http.StatusOK, http.StatusNotFound, http.StatusNotFound, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK},
			expectStatus:  []int{http.StatusNotFound, http.StatusOK, http.StatusNotFound, http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				testno, err := strconv.Atoi(r.Header.Get("Testno"))
				assert.NoError(t, err)

				w.WriteHeader(testno)
			})

			handler, _ := New(t.Context(), next, test.cfg, "fail2ban_test")

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.RemoteAddr = remoteAddr + ":1234"

			for i := range test.handlerStatus {
				rw := httptest.NewRecorder()

				req.Header.Set("Testno", strconv.Itoa(test.handlerStatus[i])) // pass the expected value to the mock handler (fail2ban response code may differ)
				handler.ServeHTTP(rw, req)

				assert.Equal(t, test.expectStatus[i], rw.Code, "request [%d] code", i)
			}
		})
	}
}

func TestFail2Ban_SuccessiveRequests_SharedJail(t *testing.T) {
	t.Parallel()

	remoteAddr := testRemoteAddr
	tests := []struct {
		name               string
		cfg                *Config
		handlerStatus      []int // HTTP code the internal HTTP handler should return
		expectStatus       []int // HTTP code the downstream client should request after passing through fail2ban
		expectStatusSecond int
	}{
		{
			name: "shared jail enabled propagates ban",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:    true,
					Bantime:    "300s",
					Findtime:   "300s",
					Maxretry:   3,
					StatusCode: "404",
				},
				SharedJail: true,
			},
			// the remaining OKs will not reach the client as it is banned
			handlerStatus:      []int{http.StatusNotFound, http.StatusOK, http.StatusNotFound, http.StatusNotFound, http.StatusOK},
			expectStatus:       []int{http.StatusNotFound, http.StatusOK, http.StatusNotFound, http.StatusTooManyRequests, http.StatusTooManyRequests},
			expectStatusSecond: http.StatusTooManyRequests,
		},
		{
			name: "shared jail disabled does not propagate ban",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:    true,
					Bantime:    "300s",
					Findtime:   "300s",
					Maxretry:   3,
					StatusCode: "404",
				},
				SharedJail: false,
			},
			handlerStatus:      []int{http.StatusNotFound, http.StatusOK, http.StatusNotFound, http.StatusNotFound, http.StatusOK},
			expectStatus:       []int{http.StatusNotFound, http.StatusOK, http.StatusNotFound, http.StatusTooManyRequests, http.StatusTooManyRequests},
			expectStatusSecond: http.StatusOK,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			jailKey := fmt.Sprintf("%s-%x", t.Name(), sha256.Sum256([]byte(fmt.Sprintf("%v", test.cfg))))

			globalMu.Lock()
			delete(globalJails, jailKey)
			globalMu.Unlock()

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				testno, err := strconv.Atoi(r.Header.Get("Testno"))
				assert.NoError(t, err)

				w.WriteHeader(testno)
			})

			handler, err := New(t.Context(), next, test.cfg, jailKey)
			require.NoError(t, err)
			handler2, err := New(t.Context(), next, test.cfg, jailKey)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = remoteAddr + ":1234"

			for i := range test.handlerStatus {
				rw := httptest.NewRecorder()

				req.Header.Set("Testno", strconv.Itoa(test.handlerStatus[i])) // pass the expected value to the mock handler (fail2ban response code may differ)
				handler.ServeHTTP(rw, req)

				assert.Equal(t, test.expectStatus[i], rw.Code, "request [%d] code", i)
			}

			rw := httptest.NewRecorder()

			req.Header.Set("Testno", strconv.Itoa(http.StatusOK))
			handler2.ServeHTTP(rw, req)
			assert.Equal(t, test.expectStatusSecond, rw.Code, "request to handler2 code")
		})
	}
}
