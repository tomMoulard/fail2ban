// Package yaegi_test loads the plugin with the Yaegi interpreter, as Traefik
// does, to catch Go code that compiles but that Yaegi cannot interpret.
package yaegi_test

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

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
