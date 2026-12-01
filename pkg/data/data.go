// Package data provides a way to store data in the request context.
package data

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
	"github.com/tomMoulard/fail2ban/pkg/logger"
)

type key string

const contextDataKey key = "data"

// xForwardedFor is the header that an IP strategy reads when no header name
// is set, as in Traefik.
const xForwardedFor = "X-Forwarded-For"

type Data struct {
	RemoteIP string
}

// Source tells ServeHTTP where to read the client IP.
type Source struct {
	// HeaderName is the request header that holds the client IP. When empty,
	// r.RemoteAddr is used.
	HeaderName string

	// depth, when positive, selects the depth-th IP from the right of the
	// header value.
	depth int

	// excludedIPs, when depth is 0, are skipped while the header value is
	// read from the right.
	excludedIPs ipchecking.NetIPs
}

// NewSource returns the Source for the given configuration.
//
// headerName is the request header that holds the client IP. When it is
// empty and an IP strategy (depth or excludedIPs) is set, the X-Forwarded-For
// header is used. When it is empty and no IP strategy is set, r.RemoteAddr is
// used.
//
// depth, when positive, selects the depth-th IP from the right of the header
// value: 1 is the rightmost IP.
//
// excludedIPs (IPs or CIDRs) apply when depth is 0: the header value is read
// from the right, and the first IP that is not excluded is used.
//
// When depth is 0 and excludedIPs is empty, the leftmost IP is used.
func NewSource(headerName string, depth int, excludedIPs []string) (Source, error) {
	if depth < 0 {
		return Source{}, fmt.Errorf("ipStrategy.depth must be 0 or more, got %d", depth)
	}

	excluded, err := ipchecking.ParseNetIPs(excludedIPs)
	if err != nil {
		return Source{}, fmt.Errorf("failed to parse ipStrategy.excludedIPs: %w", err)
	}

	if headerName == "" && (depth > 0 || len(excluded) > 0) {
		headerName = xForwardedFor
	}

	return Source{HeaderName: headerName, depth: depth, excludedIPs: excluded}, nil
}

// ServeHTTP sets data in the request context, to be extracted with GetData.
// If src.HeaderName is non-empty, the IP is read from that request header
// (e.g. "Cf-Connecting-Ip") instead of r.RemoteAddr.
// If the header is missing, or if it holds no valid IP at the position that
// src selects, it falls back to r.RemoteAddr and writes a warning with log.
// A nil log writes with the default logger.
func ServeHTTP(w http.ResponseWriter, r *http.Request, src Source, log *logger.Logger) (*http.Request, error) {
	remoteIP, err := extractRemoteIP(r, src, log)
	if err != nil {
		return nil, err
	}

	d := &Data{RemoteIP: remoteIP}

	return r.WithContext(context.WithValue(r.Context(), contextDataKey, d)), nil
}

func extractRemoteIP(r *http.Request, src Source, log *logger.Logger) (string, error) {
	if src.HeaderName == "" {
		return remoteAddrIP(r)
	}

	// A header can come in several field lines. They are one list of
	// comma-separated values, in order (RFC 9110, section 5.3).
	headerValue := strings.Join(r.Header.Values(src.HeaderName), ",")
	if headerValue == "" {
		return fallbackToRemoteAddr(r, log, src.HeaderName, "Plugin: FailToBan: header missing, falling back to RemoteAddr")
	}

	candidate, found := src.selectIP(strings.Split(headerValue, ","))
	if !found {
		return fallbackToRemoteAddr(r, log, src.HeaderName, "Plugin: FailToBan: no IP selected in header, falling back to RemoteAddr")
	}

	if net.ParseIP(candidate) != nil {
		return candidate, nil
	}

	return fallbackToRemoteAddr(r, log, src.HeaderName, "Plugin: FailToBan: invalid IP in header, falling back to RemoteAddr")
}

// selectIP returns the IP that src selects among the comma-separated values
// of the header. It returns false when no value is selected.
func (src Source) selectIP(values []string) (string, bool) {
	if src.depth > 0 {
		if src.depth > len(values) {
			return "", false
		}

		return strings.TrimSpace(values[len(values)-src.depth]), true
	}

	if len(src.excludedIPs) > 0 {
		for i := len(values) - 1; i >= 0; i-- { //nolint:modernize // Yaegi cannot interpret slices.Backward.
			value := strings.TrimSpace(values[i])
			if value == "" {
				continue
			}

			// An invalid value is selected, so that the caller reports it.
			addr, err := netip.ParseAddr(value)
			if err != nil || !src.excludedIPs.ContainsAddr(addr) {
				return value, true
			}
		}

		return "", false
	}

	return strings.TrimSpace(values[0]), true
}

func fallbackToRemoteAddr(r *http.Request, log *logger.Logger, headerName, warnMsg string) (string, error) {
	ip, err := remoteAddrIP(r)
	if err != nil {
		return "", err
	}

	log.Warn(warnMsg,
		logger.WithHeader(headerName),
		logger.WithFallbackIP(ip),
	)

	return ip, nil
}

func remoteAddrIP(r *http.Request) (string, error) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "", fmt.Errorf("failed to split remote address %q: %w", r.RemoteAddr, err)
	}

	return ip, nil
}

// GetData returns the data stored in the request context.
func GetData(req *http.Request) *Data {
	if data, ok := req.Context().Value(contextDataKey).(*Data); ok {
		return data
	}

	return nil
}
