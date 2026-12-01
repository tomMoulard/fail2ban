package deny

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	gotime "time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tomMoulard/fail2ban/pkg/chain"
	"github.com/tomMoulard/fail2ban/pkg/data"
	"github.com/tomMoulard/fail2ban/pkg/fail2ban"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
	"github.com/tomMoulard/fail2ban/pkg/logger"
	"github.com/tomMoulard/fail2ban/pkg/rules"
	"github.com/tomMoulard/fail2ban/pkg/utils/time"
)

func TestDeny(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		regs             []*regexp.Regexp
		expectedStatus   *chain.Status
		expectedIPViewed map[string]ipchecking.IPViewed
	}{
		{
			name: "denied",
			regs: []*regexp.Regexp{regexp.MustCompile(`^https://example.com/foo$`)},
			expectedStatus: &chain.Status{
				Return: true,
			},
			expectedIPViewed: map[string]ipchecking.IPViewed{
				"192.0.2.1": {
					Viewed: time.Now(),
					Count:  1,
					Denied: true,
				},
			},
		},
		{
			name:             "not denied",
			expectedIPViewed: map[string]ipchecking.IPViewed{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			f2b := fail2ban.New(rules.RulesTransformed{}, nil)
			d := New(test.regs, f2b, 0, true, nil)

			recorder := &httptest.ResponseRecorder{}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/foo", nil)
			req, err := data.ServeHTTP(recorder, req, data.Source{}, nil)
			require.NoError(t, err)

			got, err := d.ServeHTTP(recorder, req)
			require.NoError(t, err)
			assert.Equal(t, test.expectedStatus, got)
			require.Len(t, f2b.IPs, len(test.expectedIPViewed))

			// workaround for time.Now() not matching between expected and actual
			for k, v := range test.expectedIPViewed {
				assert.Contains(t, f2b.IPs, k)

				// copy timestamp, as it will not match otherwise. Then compare
				v.Viewed = f2b.IPs[k].Viewed
				assert.Equal(t, v, f2b.IPs[k])
			}
		})
	}
}

// TestDenyLogsBan checks that a URL rule logs the ban of an IP once, and not
// again while the ban runs (#246).
func TestDenyLogsBan(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	log := logger.NewWithWriters(logger.LevelInfo, &stdout, &stderr)
	f2b := fail2ban.New(rules.RulesTransformed{}, nil)
	d := New([]*regexp.Regexp{regexp.MustCompile(`/wp-admin`)}, f2b, gotime.Hour, true, log)

	for range 2 {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/wp-admin", nil)
		req, err := data.ServeHTTP(httptest.NewRecorder(), req, data.Source{}, nil)
		require.NoError(t, err)

		got, err := d.ServeHTTP(httptest.NewRecorder(), req)
		require.NoError(t, err)
		assert.Equal(t, &chain.Status{Return: true}, got)
	}

	assert.Equal(t, 1, strings.Count(stderr.String(), "IP banned"), stderr.String())
	assert.Contains(t, stderr.String(), `"reason":"url rule: /wp-admin"`)
	assert.Contains(t, stderr.String(), `"bantime":"1h0m0s"`)
	assert.NotContains(t, stderr.String(), "IP blocked", "the per-request line is a debug line")
	assert.Equal(t, 2, strings.Count(stdout.String(), "IP blocked"), stdout.String())
}
