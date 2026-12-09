package fail2ban

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

// https://github.com/tomMoulard/fail2ban/issues/338
func TestURLAllowWithStatusCodeDoesNotBan(t *testing.T) {
	t.Parallel()

	cfg := CreateConfig()
	cfg.Rules.Bantime = "1m"
	cfg.Rules.Findtime = "3m"
	cfg.Rules.Maxretry = 5
	cfg.Rules.StatusCode = "401"
	cfg.Rules.Urlregexps = []rules.Urlregexp{
		{Regexp: `/remote\.php/(dav|webdav)/`, Mode: "allow"},
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	handler, err := New(t.Context(), next, cfg, "fail2ban_test")
	require.NoError(t, err)

	serve := func(path string) int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.RemoteAddr = "203.0.113.225:1234"

		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)

		return recorder.Code
	}

	for i := range 10 {
		assert.Equal(t, http.StatusUnauthorized, serve("/remote.php/dav/files/franz/test.txt"),
			"request %d to an allowed URL must reach the backend", i+1)
	}

	assert.Equal(t, http.StatusUnauthorized, serve("/login"),
		"the allowed URL must not count toward maxretry")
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

func TestSourceCriterion_IPStrategy(t *testing.T) {
	t.Parallel()

	const (
		trustedProxyAddr = "10.0.0.1"
		spoofedIP        = "198.51.100.1"
		deniedClientIP   = "203.0.113.99"
	)

	tests := []struct {
		name         string
		strategy     IPStrategy
		forwardedFor string
	}{
		{
			name:         "depth picks the ip that the trusted proxy appended, not the spoofed one",
			strategy:     IPStrategy{Depth: 1},
			forwardedFor: spoofedIP + ", " + deniedClientIP,
		},
		{
			name:         "excludedIPs skip the trusted proxies",
			strategy:     IPStrategy{ExcludedIPs: []string{"10.0.0.0/8"}},
			forwardedFor: spoofedIP + ", " + deniedClientIP + ", 10.0.0.7",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := CreateConfig()
			cfg.Rules.Bantime = "300s"
			cfg.Rules.Findtime = "300s"
			cfg.Rules.Maxretry = 20
			cfg.Denylist = List{IP: []string{deniedClientIP}}
			cfg.SourceCriterion = SourceCriterion{IPStrategy: test.strategy}

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})

			handler, err := New(t.Context(), next, cfg, "fail2ban_test")
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.RemoteAddr = trustedProxyAddr + ":1234"
			req.Header.Set("X-Forwarded-For", test.forwardedFor)

			rw := httptest.NewRecorder()
			handler.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusTooManyRequests, rw.Code)
		})
	}
}

func TestSourceCriterion_InvalidIPStrategy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		strategy IPStrategy
	}{
		{name: "negative depth", strategy: IPStrategy{Depth: -1}},
		{name: "invalid excluded ip", strategy: IPStrategy{ExcludedIPs: []string{"not-an-ip"}}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := CreateConfig()
			cfg.SourceCriterion = SourceCriterion{IPStrategy: test.strategy}

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

			_, err := New(t.Context(), next, cfg, "fail2ban_test")
			require.Error(t, err)
		})
	}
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
		{
			// Without statuscode, every request counts toward maxretry (#250).
			name: "rule enabled without statuscode, maxretry requests cause ban",
			cfg: &Config{
				Rules: rules.Rules{
					Enabled:  true,
					Bantime:  "300s",
					Findtime: "300s",
					Maxretry: 3,
				},
			},
			handlerStatus: []int{http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusOK},
			expectStatus:  []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests},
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

func TestFail2Ban_Jail(t *testing.T) {
	t.Parallel()

	newConfig := func(jails []JailConfig) *Config {
		cfg := CreateConfig()
		cfg.Rules.Maxretry = 3
		cfg.Rules.StatusCode = "404"
		cfg.Jail = jails

		return cfg
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testno, err := strconv.Atoi(r.Header.Get("Testno"))
		if err != nil {
			testno = http.StatusOK
		}

		w.WriteHeader(testno)
	})

	serve := func(t *testing.T, h http.Handler, remoteIP string, status int) int {
		t.Helper()

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = remoteIP + ":1234"
		req.Header.Set("Testno", strconv.Itoa(status))

		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)

		return rw.Code
	}

	tests := []struct {
		name         string
		jails        func(t *testing.T) []JailConfig
		expectSecond int
	}{
		{
			name:         "no jail configuration keeps one jail per router",
			jails:        func(*testing.T) []JailConfig { return nil },
			expectSecond: http.StatusOK,
		},
		{
			name: "same jail path shares the jail between routers",
			jails: func(t *testing.T) []JailConfig {
				t.Helper()

				return []JailConfig{{
					Type:          JailTypeInMemory,
					Configuration: JailConfiguration{Path: filepath.Join(t.TempDir(), "jail.csv")},
				}}
			},
			expectSecond: http.StatusTooManyRequests,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			jails := test.jails(t)

			sub1, err := New(t.Context(), next, newConfig(jails), "sub1")
			require.NoError(t, err)

			sub2, err := New(t.Context(), next, newConfig(jails), "sub2")
			require.NoError(t, err)

			for range 2 {
				assert.Equal(t, http.StatusNotFound, serve(t, sub1, testRemoteAddr, http.StatusNotFound))
			}

			assert.Equal(t, http.StatusTooManyRequests, serve(t, sub1, testRemoteAddr, http.StatusNotFound))
			assert.Equal(t, test.expectSecond, serve(t, sub2, testRemoteAddr, http.StatusOK))
			assert.Equal(t, http.StatusOK, serve(t, sub2, "10.0.0.1", http.StatusOK), "other IPs stay allowed")
		})
	}
}

func TestFail2Ban_JailFile(t *testing.T) {
	t.Parallel()

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	path := filepath.Join(t.TempDir(), "jail.csv")
	require.NoError(t, os.WriteFile(path, []byte("# banned by an external tool\n10.0.0.9\n"), 0o600))

	cfg := CreateConfig()
	cfg.Rules.Maxretry = 3
	cfg.Rules.Urlregexps = []rules.Urlregexp{{Regexp: "/admin", Mode: "block"}}
	cfg.Jail = []JailConfig{{Type: JailTypeInMemory, Configuration: JailConfiguration{Path: path}}}

	h, err := New(t.Context(), next, cfg, "fail2ban")
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.9:1234"
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	assert.Equal(t, http.StatusTooManyRequests, rw.Code, "IP from the jail file is banned")

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/admin", nil)
	req.RemoteAddr = "10.0.0.10:1234"
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	assert.Equal(t, http.StatusTooManyRequests, rw.Code)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		content, err := os.ReadFile(filepath.Clean(path))
		require.NoError(c, err)
		assert.Contains(c, string(content), "\n10.0.0.10,")
	}, 5*time.Second, 10*time.Millisecond, "the new ban is written to the jail file")
}

func TestFail2Ban_JailConfigErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		jails  []JailConfig
		errMsg string
	}{
		{
			name:   "unknown type",
			jails:  []JailConfig{{Type: "redis"}},
			errMsg: `unknown jail type "redis"`,
		},
		{
			name:   "more than one jail",
			jails:  []JailConfig{{Type: JailTypeInMemory}, {Type: JailTypeInMemory}},
			errMsg: "only one jail is supported",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := CreateConfig()
			cfg.Jail = test.jails

			_, err := New(t.Context(), http.NotFoundHandler(), cfg, "fail2ban")
			require.ErrorContains(t, err, test.errMsg)
		})
	}
}

// TestNotificationsWebhook checks that the webhook gets a request when the
// middleware bans an IP, and another one when the bantime ends (#174, #238).
func TestNotificationsWebhook(t *testing.T) {
	t.Parallel()

	bodies := make(chan string, 10)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)

		bodies <- r.Method + " " + string(body)

		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(webhook.Close)

	cfg := CreateConfig()
	cfg.Rules.Bantime = "100ms"
	cfg.Rules.Maxretry = 2
	cfg.Rules.StatusCode = "401"
	cfg.Notifications.AllowedTypes = []string{"ban", "unban"}
	cfg.Notifications.Webhook.Enabled = true
	cfg.Notifications.Webhook.URL = webhook.URL
	cfg.Notifications.Webhook.Method = http.MethodPut
	cfg.Notifications.Webhook.Templates.Ban = "{{.Type}} {{.IP}} {{.Duration}}"
	cfg.Notifications.Webhook.Templates.Unban = "{{.Type}} {{.IP}}"

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	handler, err := New(t.Context(), next, cfg, "fail2ban_test")
	require.NoError(t, err)

	serve := func() int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = "192.0.2.7:1234"
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)

		return rw.Code
	}

	assert.Equal(t, http.StatusUnauthorized, serve())
	assert.Equal(t, http.StatusTooManyRequests, serve(), "maxretry reached")
	assert.Equal(t, http.StatusTooManyRequests, serve(), "still banned")

	receive := func() string {
		t.Helper()

		select {
		case body := <-bodies:
			return body
		case <-time.After(5 * time.Second):
			t.Fatal("the webhook got no request")

			return ""
		}
	}

	assert.Equal(t, "PUT ban 192.0.2.7 100ms", receive())
	assert.Equal(t, "PUT unban 192.0.2.7", receive())

	select {
	case body := <-bodies:
		t.Fatalf("unexpected webhook request: %q", body)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestNewUnknownLogLevel checks that an unknown logLevel does not stop the
// middleware: before #246, the plugin ignored logLevel, so old
// configurations can hold any value.
func TestNewUnknownLogLevel(t *testing.T) {
	t.Parallel()

	cfg := CreateConfig()
	cfg.LogLevel = "TRACE"

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler, err := New(t.Context(), next, cfg, "fail2ban_test")
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.8:1234"
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, req)

	assert.Equal(t, http.StatusOK, rw.Code)
}
