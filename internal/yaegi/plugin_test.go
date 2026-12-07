// Package yaegi_test loads the plugin with the Yaegi interpreter, as Traefik
// does, to catch Go code that compiles but that Yaegi cannot interpret.
package yaegi_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/yaegi/interp"
	"github.com/traefik/yaegi/stdlib"
)

const pluginImport = "github.com/tomMoulard/fail2ban"

// TestPluginLoadsInYaegi reproduces issue #329: Traefik failed to load the
// plugin with "undefined type for K" because of a call to maps.Copy.
func TestPluginLoadsInYaegi(t *testing.T) {
	t.Parallel()

	goPath := t.TempDir()
	copyPluginSource(t, filepath.Join("..", ".."), filepath.Join(goPath, "src", pluginImport))

	// Same options as Traefik, see pkg/plugins/middlewareyaegi.go in Traefik.
	i := interp.New(interp.Options{GoPath: goPath, Env: os.Environ()})
	require.NoError(t, i.Use(stdlib.Symbols))

	_, err := i.Eval(`import "` + pluginImport + `"`)
	require.NoError(t, err)

	fnCreateConfig, err := i.Eval("fail2ban.CreateConfig")
	require.NoError(t, err)

	fnNew, err := i.Eval("fail2ban.New")
	require.NoError(t, err)

	cfg := fnCreateConfig.Call(nil)[0]
	rules := cfg.Elem().FieldByName("Rules")
	rules.FieldByName("Maxretry").SetInt(10)
	rules.FieldByName("StatusCode").SetString("401")

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(http.StatusUnauthorized)
	})

	results := fnNew.Call([]reflect.Value{
		reflect.ValueOf(t.Context()),
		reflect.ValueOf(next),
		cfg,
		reflect.ValueOf("fail2ban"),
	})
	require.Len(t, results, 2)
	require.Nil(t, results[1].Interface())

	handler, ok := reflect.TypeAssert[http.Handler](results[0])
	require.True(t, ok)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, req)

	assert.Equal(t, http.StatusUnauthorized, rw.Code)
	assert.Equal(t, []string{"a=1", "b=2"}, rw.Header().Values("Set-Cookie"))
}

// TestPluginJailInYaegi checks that two middlewares with the same jail path
// share their bans when Yaegi runs the plugin, and that the ban reaches the
// jail file.
func TestPluginJailInYaegi(t *testing.T) {
	t.Parallel()

	goPath := t.TempDir()
	copyPluginSource(t, filepath.Join("..", ".."), filepath.Join(goPath, "src", pluginImport))

	i := interp.New(interp.Options{GoPath: goPath, Env: os.Environ()})
	require.NoError(t, i.Use(stdlib.Symbols))

	_, err := i.Eval(`import "` + pluginImport + `"`)
	require.NoError(t, err)

	fnCreateConfig, err := i.Eval("fail2ban.CreateConfig")
	require.NoError(t, err)

	fnNew, err := i.Eval("fail2ban.New")
	require.NoError(t, err)

	jailPath := filepath.Join(t.TempDir(), "jail.csv")

	newHandler := func(name string, code int) http.Handler {
		t.Helper()

		next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
		})

		// Fill the configuration with reflection, as Traefik does.
		cfg := fnCreateConfig.Call(nil)[0]
		rules := cfg.Elem().FieldByName("Rules")
		rules.FieldByName("Maxretry").SetInt(2)
		rules.FieldByName("StatusCode").SetString("401")

		jails := cfg.Elem().FieldByName("Jail")
		jails.Set(reflect.MakeSlice(jails.Type(), 1, 1))
		jails.Index(0).FieldByName("Type").SetString("inMemory")
		jails.Index(0).FieldByName("Configuration").FieldByName("Path").SetString(jailPath)

		results := fnNew.Call([]reflect.Value{
			reflect.ValueOf(t.Context()),
			reflect.ValueOf(next),
			cfg,
			reflect.ValueOf(name),
		})
		require.Len(t, results, 2)
		require.Nil(t, results[1].Interface())

		handler, ok := reflect.TypeAssert[http.Handler](results[0])
		require.True(t, ok)

		return handler
	}

	login := newHandler("login", http.StatusUnauthorized)
	app := newHandler("app", http.StatusOK)

	serve := func(h http.Handler) int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.1:1234"
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)

		return rw.Code
	}

	assert.Equal(t, http.StatusUnauthorized, serve(login))
	assert.Equal(t, http.StatusTooManyRequests, serve(login), "maxretry reached")
	assert.Equal(t, http.StatusTooManyRequests, serve(app), "the ban applies to the other middleware")

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		content, err := os.ReadFile(jailPath)
		require.NoError(c, err)
		assert.True(c, strings.HasPrefix(string(content), "10.0.0.1,"))
	}, 5*time.Second, 10*time.Millisecond, "the ban is written to the jail file")
}

// TestPluginNotificationsInYaegi checks that the webhook notifications work
// when Yaegi runs the plugin: one request for the ban, one for the unban.
func TestPluginNotificationsInYaegi(t *testing.T) {
	t.Parallel()

	bodies := make(chan string, 10)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)

		bodies <- string(body)
	}))
	t.Cleanup(webhook.Close)

	goPath := t.TempDir()
	copyPluginSource(t, filepath.Join("..", ".."), filepath.Join(goPath, "src", pluginImport))

	i := interp.New(interp.Options{GoPath: goPath, Env: os.Environ()})
	require.NoError(t, i.Use(stdlib.Symbols))

	_, err := i.Eval(`import "` + pluginImport + `"`)
	require.NoError(t, err)

	fnCreateConfig, err := i.Eval("fail2ban.CreateConfig")
	require.NoError(t, err)

	fnNew, err := i.Eval("fail2ban.New")
	require.NoError(t, err)

	// Fill the configuration with reflection, as Traefik does.
	cfg := fnCreateConfig.Call(nil)[0]
	rules := cfg.Elem().FieldByName("Rules")
	rules.FieldByName("Maxretry").SetInt(2)
	rules.FieldByName("Bantime").SetString("100ms")
	rules.FieldByName("StatusCode").SetString("401")

	wh := cfg.Elem().FieldByName("Notifications").FieldByName("Webhook")
	wh.FieldByName("Enabled").SetBool(true)
	wh.FieldByName("URL").SetString(webhook.URL)
	wh.FieldByName("Templates").FieldByName("Ban").SetString("ban {{.IP}}")
	wh.FieldByName("Templates").FieldByName("Unban").SetString("unban {{.IP}}")

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	results := fnNew.Call([]reflect.Value{
		reflect.ValueOf(t.Context()),
		reflect.ValueOf(next),
		cfg,
		reflect.ValueOf("fail2ban"),
	})
	require.Len(t, results, 2)
	require.Nil(t, results[1].Interface())

	handler, ok := reflect.TypeAssert[http.Handler](results[0])
	require.True(t, ok)

	for range 2 {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.1:1234"
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	for _, want := range []string{"ban 10.0.0.1", "unban 10.0.0.1"} {
		select {
		case body := <-bodies:
			assert.Equal(t, want, body)
		case <-time.After(5 * time.Second):
			t.Fatalf("the webhook did not get %q", want)
		}
	}
}

// lockedBuffer is a bytes.Buffer that the plugin goroutines can write to while
// the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// TestPluginLogLevelInYaegi checks where the plugin writes its logs when Yaegi
// runs it with the same outputs as Traefik: Traefik logs the plugin stdout at
// its DEBUG level and the plugin stderr at its ERROR level (#246).
func TestPluginLogLevelInYaegi(t *testing.T) {
	t.Parallel()

	tests := []struct {
		logLevel       string
		wantBanStderr  bool
		wantBlockedOut bool
	}{
		{logLevel: "", wantBanStderr: false, wantBlockedOut: true},
		{logLevel: "INFO", wantBanStderr: true, wantBlockedOut: true},
	}

	for _, test := range tests {
		t.Run("logLevel="+test.logLevel, func(t *testing.T) {
			t.Parallel()

			goPath := t.TempDir()
			copyPluginSource(t, filepath.Join("..", ".."), filepath.Join(goPath, "src", pluginImport))

			// Traefik binds these outputs to its DEBUG and ERROR levels.
			var traefikDebug, traefikError lockedBuffer

			i := interp.New(interp.Options{GoPath: goPath, Env: os.Environ(), Stdout: &traefikDebug, Stderr: &traefikError})
			require.NoError(t, i.Use(stdlib.Symbols))

			_, err := i.Eval(`import "` + pluginImport + `"`)
			require.NoError(t, err)

			fnCreateConfig, err := i.Eval("fail2ban.CreateConfig")
			require.NoError(t, err)

			fnNew, err := i.Eval("fail2ban.New")
			require.NoError(t, err)

			// Fill the configuration with reflection, as Traefik does.
			cfg := fnCreateConfig.Call(nil)[0]
			if test.logLevel != "" {
				cfg.Elem().FieldByName("LogLevel").SetString(test.logLevel)
			}

			rules := cfg.Elem().FieldByName("Rules")
			rules.FieldByName("Maxretry").SetInt(2)
			rules.FieldByName("Bantime").SetString("100ms")
			rules.FieldByName("StatusCode").SetString("401")

			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			})

			results := fnNew.Call([]reflect.Value{
				reflect.ValueOf(t.Context()),
				reflect.ValueOf(next),
				cfg,
				reflect.ValueOf("fail2ban"),
			})
			require.Len(t, results, 2)
			require.Nil(t, results[1].Interface())

			handler, ok := reflect.TypeAssert[http.Handler](results[0])
			require.True(t, ok)

			for range 3 {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.RemoteAddr = "10.0.0.1:1234"
				handler.ServeHTTP(httptest.NewRecorder(), req)
			}

			banned := traefikDebug.String()
			if test.wantBanStderr {
				banned = traefikError.String()
			}

			assert.Contains(t, banned, `"msg":"Plugin: FailToBan: IP banned","ip":"10.0.0.1"`)
			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				out := traefikDebug.String()
				if test.wantBanStderr {
					out = traefikError.String()
				}

				assert.Contains(c, out, `"msg":"Plugin: FailToBan: IP unbanned","ip":"10.0.0.1"`)
			}, 5*time.Second, 10*time.Millisecond)

			assert.NotContains(t, traefikError.String(), "IP blocked", "the per-request line is a debug line")
			assert.Contains(t, traefikDebug.String(), "IP blocked")

			if !test.wantBanStderr {
				assert.Empty(t, traefikError.String())
			}
		})
	}
}

// copyPluginSource copies the Go files that Traefik loads (no test files) to a
// GOPATH layout, the same layout as the Traefik plugin storage.
func copyPluginSource(t *testing.T, src, dst string) {
	t.Helper()

	require.NoError(t, os.MkdirAll(dst, 0o750))

	dstRoot, err := os.OpenRoot(dst)
	require.NoError(t, err)

	t.Cleanup(func() { assert.NoError(t, dstRoot.Close()) })

	srcFS := os.DirFS(src)

	err = fs.WalkDir(srcFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if path != "." && path != "pkg" && !strings.HasPrefix(path, "pkg/") {
				return fs.SkipDir
			}

			return nil
		}

		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		content, err := fs.ReadFile(srcFS, path)
		if err != nil {
			return fmt.Errorf("failed to read %q: %w", path, err)
		}

		err = dstRoot.MkdirAll(filepath.Dir(path), 0o750)
		if err != nil {
			return fmt.Errorf("failed to create the directory of %q: %w", path, err)
		}

		err = dstRoot.WriteFile(path, content, 0o600)
		if err != nil {
			return fmt.Errorf("failed to write %q: %w", path, err)
		}

		return nil
	})
	require.NoError(t, err)
}

// TestPluginIPStrategyInYaegi checks that the sourceCriterion ipStrategy
// selects the client IP from X-Forwarded-For when Yaegi runs the plugin.
func TestPluginIPStrategyInYaegi(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		configure func(strategy reflect.Value)
	}{
		{
			name: "depth",
			configure: func(strategy reflect.Value) {
				strategy.FieldByName("Depth").SetInt(1)
			},
		},
		{
			name: "excludedIPs",
			configure: func(strategy reflect.Value) {
				strategy.FieldByName("ExcludedIPs").Set(reflect.ValueOf([]string{"10.0.0.0/8"}))
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Each subtest has its own interpreter: one interpreter is not
			// safe for concurrent calls while it builds its types.
			goPath := t.TempDir()
			copyPluginSource(t, filepath.Join("..", ".."), filepath.Join(goPath, "src", pluginImport))

			i := interp.New(interp.Options{GoPath: goPath, Env: os.Environ()})
			require.NoError(t, i.Use(stdlib.Symbols))

			_, err := i.Eval(`import "` + pluginImport + `"`)
			require.NoError(t, err)

			fnCreateConfig, err := i.Eval("fail2ban.CreateConfig")
			require.NoError(t, err)

			fnNew, err := i.Eval("fail2ban.New")
			require.NoError(t, err)

			// Fill the configuration with reflection, as Traefik does.
			cfg := fnCreateConfig.Call(nil)[0]
			denyIPs := cfg.Elem().FieldByName("Denylist").FieldByName("IP")
			denyIPs.Set(reflect.ValueOf([]string{"203.0.113.99"}))
			test.configure(cfg.Elem().FieldByName("SourceCriterion").FieldByName("IPStrategy"))

			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})

			results := fnNew.Call([]reflect.Value{
				reflect.ValueOf(t.Context()),
				reflect.ValueOf(next),
				cfg,
				reflect.ValueOf("fail2ban"),
			})
			require.Len(t, results, 2)
			require.Nil(t, results[1].Interface())

			handler, ok := reflect.TypeAssert[http.Handler](results[0])
			require.True(t, ok)

			serve := func(forwardedFor string) int {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.RemoteAddr = "10.0.0.1:1234"
				req.Header.Set("X-Forwarded-For", forwardedFor)
				rw := httptest.NewRecorder()
				handler.ServeHTTP(rw, req)

				return rw.Code
			}

			assert.Equal(t, http.StatusOK, serve("203.0.113.99, 198.51.100.1"), "the spoofed leftmost IP is ignored")
			assert.Equal(t, http.StatusTooManyRequests, serve("198.51.100.1, 203.0.113.99"), "the selected IP is denied")
		})
	}
}

// TestPluginStreamsSSEInYaegi reproduces issue #336: with a statuscode rule,
// Yaegi gives the compiled reverse proxy a response writer without the Flush
// method of the plugin, so a Server-Sent Events stream stayed buffered until
// the backend closed it.
func TestPluginStreamsSSEInYaegi(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)

		_, err := io.WriteString(w, "data: first\n\n")
		assert.NoError(t, err)
		assert.NoError(t, http.NewResponseController(w).Flush())

		// Keep the stream open, as an SSE backend does.
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(backend.Close)
	// Registered after backend.Close, so it runs before it.
	t.Cleanup(func() { close(release) })

	backendURL, err := url.Parse(backend.URL)
	require.NoError(t, err)

	goPath := t.TempDir()
	copyPluginSource(t, filepath.Join("..", ".."), filepath.Join(goPath, "src", pluginImport))

	i := interp.New(interp.Options{GoPath: goPath, Env: os.Environ()})
	require.NoError(t, i.Use(stdlib.Symbols))

	_, err = i.Eval(`import "` + pluginImport + `"`)
	require.NoError(t, err)

	fnCreateConfig, err := i.Eval("fail2ban.CreateConfig")
	require.NoError(t, err)

	fnNew, err := i.Eval("fail2ban.New")
	require.NoError(t, err)

	// Fill the configuration with reflection, as Traefik does.
	cfg := fnCreateConfig.Call(nil)[0]
	rules := cfg.Elem().FieldByName("Rules")
	rules.FieldByName("Maxretry").SetInt(20)
	rules.FieldByName("StatusCode").SetString("400,401,403-499")

	// Traefik forwards the request with a compiled httputil.ReverseProxy.
	results := fnNew.Call([]reflect.Value{
		reflect.ValueOf(t.Context()),
		reflect.ValueOf(httputil.NewSingleHostReverseProxy(backendURL)),
		cfg,
		reflect.ValueOf("fail2ban"),
	})
	require.Len(t, results, 2)
	require.Nil(t, results[1].Interface())

	handler, ok := reflect.TypeAssert[http.Handler](results[0])
	require.True(t, ok)

	front := httptest.NewServer(handler)
	t.Cleanup(front.Close)

	firstLine := make(chan string, 1)

	go func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, front.URL, nil)
		if !assert.NoError(t, err) {
			return
		}

		resp, err := front.Client().Do(req)
		if err != nil {
			return // The test ended before the headers arrived.
		}
		defer resp.Body.Close()

		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		if err != nil {
			return
		}

		firstLine <- line
	}()

	select {
	case line := <-firstLine:
		assert.Equal(t, "data: first\n", line)
	case <-time.After(5 * time.Second):
		t.Fatal("the first event did not reach the client while the stream is open")
	}
}
