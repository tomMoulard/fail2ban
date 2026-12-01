// Package data provides a way to store data in the request context.
package data

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/tomMoulard/fail2ban/pkg/logger"
)

type key string

const contextDataKey key = "data"

const headerSplitLimit = 2

type Data struct {
	RemoteIP string
}

// Source tells ServeHTTP where to read the client IP.
type Source struct {
	// HeaderName is the request header that holds the client IP. When empty,
	// r.RemoteAddr is used.
	HeaderName string
}

// ServeHTTP sets data in the request context, to be extracted with GetData.
// If src.HeaderName is non-empty, the IP is read from that request header
// (e.g. "Cf-Connecting-Ip") instead of r.RemoteAddr.
// If the header is configured but missing, it falls back to r.RemoteAddr and
// writes a warning with log. A nil log writes with the default logger.
func ServeHTTP(w http.ResponseWriter, r *http.Request, src Source, log *logger.Logger) (*http.Request, error) {
	remoteIP, err := extractRemoteIP(r, src.HeaderName, log)
	if err != nil {
		return nil, err
	}

	d := &Data{RemoteIP: remoteIP}

	return r.WithContext(context.WithValue(r.Context(), contextDataKey, d)), nil
}

func extractRemoteIP(r *http.Request, requestHeaderName string, log *logger.Logger) (string, error) {
	if requestHeaderName == "" {
		return remoteAddrIP(r)
	}

	headerValue := r.Header.Get(requestHeaderName)
	if headerValue == "" {
		return fallbackToRemoteAddr(r, log, requestHeaderName, "Plugin: FailToBan: header missing, falling back to RemoteAddr")
	}

	candidate := strings.TrimSpace(strings.SplitN(headerValue, ",", headerSplitLimit)[0])
	if net.ParseIP(candidate) != nil {
		return candidate, nil
	}

	return fallbackToRemoteAddr(r, log, requestHeaderName, "Plugin: FailToBan: invalid IP in header, falling back to RemoteAddr")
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
