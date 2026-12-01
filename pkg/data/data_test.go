package data

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		requestHeaderName string
		headerValue       string
		expectedData      *Data
		expectError       bool
	}{
		{
			name:         "remote addr used when no header name configured",
			expectedData: &Data{RemoteIP: "192.0.2.1"},
		},
		{
			name:              "ip read from custom header",
			requestHeaderName: "Cf-Connecting-Ip",
			headerValue:       "1.2.3.4",
			expectedData:      &Data{RemoteIP: "1.2.3.4"},
		},
		{
			name:              "first ip taken from comma-separated header value",
			requestHeaderName: "X-Forwarded-For",
			headerValue:       "1.2.3.4, 5.6.7.8, 9.10.11.12",
			expectedData:      &Data{RemoteIP: "1.2.3.4"},
		},
		{
			name:              "falls back to RemoteAddr when configured header is missing",
			requestHeaderName: "Cf-Connecting-Ip",
			expectedData:      &Data{RemoteIP: "192.0.2.1"},
		},
		{
			name:        "returns error when RemoteAddr is malformed and no header configured",
			expectError: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			recorder := &httptest.ResponseRecorder{}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/foo", nil)

			if test.headerValue != "" {
				req.Header.Set(test.requestHeaderName, test.headerValue)
			}

			if test.expectError {
				req.RemoteAddr = "bad-addr-no-port"
			}

			req, err := ServeHTTP(recorder, req, Source{HeaderName: test.requestHeaderName}, nil)
			if test.expectError {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)

			got := GetData(req)
			assert.Equal(t, test.expectedData, got)
		})
	}
}

func TestGetData_InvalidData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		req          func(*testing.T) *http.Request
		expectedData *Data
	}{
		{
			name: "data",
			req: func(t *testing.T) *http.Request {
				t.Helper()

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/foo", nil)
				req, err := ServeHTTP(nil, req, Source{}, nil)
				require.NoError(t, err)

				return req
			},
			expectedData: &Data{
				RemoteIP: "192.0.2.1",
			},
		},
		{
			name: "no data",
			req: func(t *testing.T) *http.Request {
				t.Helper()

				return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/foo", nil)
			},
		},
		{
			name: "invalid data",
			req: func(t *testing.T) *http.Request {
				t.Helper()

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/foo", nil)

				return req.WithContext(context.WithValue(req.Context(), contextDataKey, true))
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			data := GetData(test.req(t))
			assert.Equal(t, test.expectedData, data)
		})
	}
}

func TestServeHTTP_IPStrategyDepth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		headerName   string
		depth        int
		headerValue  string
		expectedData *Data
	}{
		{
			name:         "depth 1 picks the rightmost ip",
			headerName:   "X-Forwarded-For",
			depth:        1,
			headerValue:  "1.1.1.1, 2.2.2.2, 3.3.3.3",
			expectedData: &Data{RemoteIP: "3.3.3.3"},
		},
		{
			name:         "depth 2 picks the second ip from the right",
			headerName:   "X-Forwarded-For",
			depth:        2,
			headerValue:  "1.1.1.1, 2.2.2.2, 3.3.3.3",
			expectedData: &Data{RemoteIP: "2.2.2.2"},
		},
		{
			name:         "depth equal to the ip count picks the leftmost ip",
			headerName:   "X-Forwarded-For",
			depth:        3,
			headerValue:  "1.1.1.1, 2.2.2.2, 3.3.3.3",
			expectedData: &Data{RemoteIP: "1.1.1.1"},
		},
		{
			name:         "depth larger than the ip count falls back to RemoteAddr",
			headerName:   "X-Forwarded-For",
			depth:        4,
			headerValue:  "1.1.1.1, 2.2.2.2, 3.3.3.3",
			expectedData: &Data{RemoteIP: "192.0.2.1"},
		},
		{
			name:         "invalid ip at the depth falls back to RemoteAddr",
			headerName:   "X-Forwarded-For",
			depth:        1,
			headerValue:  "1.1.1.1, not-an-ip",
			expectedData: &Data{RemoteIP: "192.0.2.1"},
		},
		{
			name:         "depth reads X-Forwarded-For when no header name is set",
			depth:        1,
			headerValue:  "1.1.1.1, 2.2.2.2",
			expectedData: &Data{RemoteIP: "2.2.2.2"},
		},
		{
			name:         "depth applies to the configured header",
			headerName:   "X-Custom-Forwarded",
			depth:        2,
			headerValue:  "1.1.1.1, 2.2.2.2",
			expectedData: &Data{RemoteIP: "1.1.1.1"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			src, err := NewSource(test.headerName, test.depth, nil)
			require.NoError(t, err)

			headerName := test.headerName
			if headerName == "" {
				headerName = "X-Forwarded-For"
			}

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/foo", nil)
			req.Header.Set(headerName, test.headerValue)

			req, err = ServeHTTP(nil, req, src, nil)
			require.NoError(t, err)

			assert.Equal(t, test.expectedData, GetData(req))
		})
	}
}

func TestNewSource_RejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		depth       int
		excludedIPs []string
	}{
		{name: "negative depth", depth: -1},
		{name: "invalid excluded ip", excludedIPs: []string{"not-an-ip"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewSource("X-Forwarded-For", test.depth, test.excludedIPs)
			require.Error(t, err)
		})
	}
}

func TestServeHTTP_IPStrategyExcludedIPs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		headerName   string
		depth        int
		excludedIPs  []string
		headerValue  string
		expectedData *Data
	}{
		{
			name:         "picks the rightmost ip that is not excluded",
			headerName:   "X-Forwarded-For",
			excludedIPs:  []string{"10.0.0.0/8"},
			headerValue:  "1.1.1.1, 2.2.2.2, 10.0.0.1, 10.0.0.2",
			expectedData: &Data{RemoteIP: "2.2.2.2"},
		},
		{
			name:         "matches single excluded ips",
			headerName:   "X-Forwarded-For",
			excludedIPs:  []string{"3.3.3.3"},
			headerValue:  "1.1.1.1, 2.2.2.2, 3.3.3.3",
			expectedData: &Data{RemoteIP: "2.2.2.2"},
		},
		{
			name:         "skips empty values",
			headerName:   "X-Forwarded-For",
			excludedIPs:  []string{"10.0.0.0/8"},
			headerValue:  "1.1.1.1, 2.2.2.2, , 10.0.0.1",
			expectedData: &Data{RemoteIP: "2.2.2.2"},
		},
		{
			name:         "skips several excluded ips and networks",
			headerName:   "X-Forwarded-For",
			excludedIPs:  []string{"10.0.0.0/8", "2.2.2.2"},
			headerValue:  "1.1.1.1, 2.2.2.2, 10.0.0.1",
			expectedData: &Data{RemoteIP: "1.1.1.1"},
		},
		{
			name:         "falls back to RemoteAddr when every ip is excluded",
			headerName:   "X-Forwarded-For",
			excludedIPs:  []string{"10.0.0.0/8"},
			headerValue:  "10.0.0.1, 10.0.0.2",
			expectedData: &Data{RemoteIP: "192.0.2.1"},
		},
		{
			name:         "excludedIPs reads X-Forwarded-For when no header name is set",
			excludedIPs:  []string{"10.0.0.0/8"},
			headerValue:  "1.1.1.1, 2.2.2.2, 10.0.0.1",
			expectedData: &Data{RemoteIP: "2.2.2.2"},
		},
		{
			name:         "depth takes precedence over excludedIPs",
			headerName:   "X-Forwarded-For",
			depth:        1,
			excludedIPs:  []string{"10.0.0.0/8"},
			headerValue:  "1.1.1.1, 2.2.2.2, 10.0.0.1",
			expectedData: &Data{RemoteIP: "10.0.0.1"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			src, err := NewSource(test.headerName, test.depth, test.excludedIPs)
			require.NoError(t, err)

			headerName := test.headerName
			if headerName == "" {
				headerName = "X-Forwarded-For"
			}

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/foo", nil)
			req.Header.Set(headerName, test.headerValue)

			req, err = ServeHTTP(nil, req, src, nil)
			require.NoError(t, err)

			assert.Equal(t, test.expectedData, GetData(req))
		})
	}
}

func TestServeHTTP_IPStrategyRepeatedHeaderLines(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		depth        int
		excludedIPs  []string
		headerLines  []string
		expectedData *Data
	}{
		{
			name:         "depth reads the ip of the last header line",
			depth:        1,
			headerLines:  []string{"198.51.100.1", "203.0.113.99"},
			expectedData: &Data{RemoteIP: "203.0.113.99"},
		},
		{
			name:         "depth counts the ips across the header lines",
			depth:        2,
			headerLines:  []string{"198.51.100.1, 203.0.113.99", "10.0.0.1"},
			expectedData: &Data{RemoteIP: "203.0.113.99"},
		},
		{
			name:         "excludedIPs reads the ips of every header line",
			excludedIPs:  []string{"10.0.0.0/8"},
			headerLines:  []string{"198.51.100.1", "203.0.113.99, 10.0.0.1"},
			expectedData: &Data{RemoteIP: "203.0.113.99"},
		},
		{
			name:         "without ipStrategy the leftmost ip of the first line is used",
			headerLines:  []string{"198.51.100.1, 10.0.0.2", "203.0.113.99"},
			expectedData: &Data{RemoteIP: "198.51.100.1"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			src, err := NewSource("X-Forwarded-For", test.depth, test.excludedIPs)
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/foo", nil)
			for _, line := range test.headerLines {
				req.Header.Add("X-Forwarded-For", line)
			}

			req, err = ServeHTTP(nil, req, src, nil)
			require.NoError(t, err)

			assert.Equal(t, test.expectedData, GetData(req))
		})
	}
}
