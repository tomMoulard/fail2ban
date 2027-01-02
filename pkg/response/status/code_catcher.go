package status

import (
	"bufio"
	"fmt"
	"mime"
	"net"
	"net/http"
)

// Source: https://github.com/traefik/traefik/blob/05d2c86074a21d482945b9994d85e3b66de0480d/pkg/middlewares/customerrors/custom_errors.go

// codeCatcher is a response writer that detects as soon as possible whether
// the response is a code within the ranges of codes it watches for.
// If it is, it simply drops the data from the response.
// Otherwise, it forwards the data directly to the original client.
// If the backend does not call WriteHeader, we consider it's a 200.
type codeCatcher struct {
	headerMap          http.Header
	code               int
	httpCodeRanges     HTTPCodeRanges
	caughtFilteredCode bool
	responseWriter     http.ResponseWriter
	headersSent        bool

	// bytes is used to store the response body in case of a filtered code that
	// is allowed.
	bytes []byte
	// allowedRequest is there in case of flush when the caughtFilteredCode is
	// set, but the request should be forwarded.
	allowedRequest bool
	// streaming is true when the forwarded response is a stream, see
	// isStream. The catcher then flushes after each write.
	streaming bool
	// hijacked is set when the connection is handed over to the backend.
	// The wrapped ResponseWriter must not be used afterwards.
	hijacked bool
}

func newCodeCatcher(rw http.ResponseWriter, httpCodeRanges HTTPCodeRanges) *codeCatcher {
	return &codeCatcher{
		headerMap:      make(http.Header),
		code:           http.StatusOK,
		responseWriter: rw,
		httpCodeRanges: httpCodeRanges,
	}
}

func (cc *codeCatcher) Header() http.Header {
	if cc.headersSent {
		return cc.responseWriter.Header()
	}

	if cc.headerMap == nil {
		cc.headerMap = make(http.Header)
	}

	return cc.headerMap
}

func (cc *codeCatcher) Write(buf []byte) (int, error) {
	// If WriteHeader was already called from the caller, this is a NOOP.
	// Otherwise, cc.code is actually a 200 here.
	cc.WriteHeader(cc.code)

	if cc.caughtFilteredCode {
		// We don't care about the contents of the response,
		// since we want to serve the forbidden page,
		// so we just save them for later if needed.
		cc.bytes = append(cc.bytes, buf...)

		return len(buf), nil
	}

	i, err := cc.responseWriter.Write(buf)
	if err != nil {
		return i, fmt.Errorf("failed to write to response: %w", err)
	}

	if cc.streaming {
		cc.flushResponseWriter()
	}

	return i, nil
}

// WriteHeader is, in the specific case of 1xx status codes, a direct call to
// the wrapped ResponseWriter, without marking headers as sent, allowing so
// further calls.
func (cc *codeCatcher) WriteHeader(code int) {
	if cc.hijacked || cc.headersSent || cc.caughtFilteredCode {
		return
	}

	// Handling informational headers.
	if code >= 100 && code <= 199 {
		// Multiple informational status codes can be used,
		// so here the copy is not appending the values to not repeat them.
		copyHeader(cc.responseWriter.Header(), cc.Header())

		cc.responseWriter.WriteHeader(code)

		return
	}

	cc.code = code
	for _, block := range cc.httpCodeRanges {
		if cc.code >= block[0] && cc.code <= block[1] {
			cc.caughtFilteredCode = true
			// it will be up to the caller to send the headers,
			// so it is out of our hands now.
			return
		}
	}

	// The copy is not appending the values,
	// to not repeat them in case any informational status code has been written.
	copyHeader(cc.responseWriter.Header(), cc.Header())

	cc.responseWriter.WriteHeader(cc.code)
	cc.headersSent = true

	// Under Yaegi, the compiled code after this middleware (for example the
	// Traefik reverse proxy) gets a wrapper of the catcher without the Flush
	// method. So the catcher flushes a stream itself (issue #336).
	cc.streaming = isStream(cc.responseWriter.Header())

	// Without a Content-Type, net/http sets it from the first body bytes, so
	// the headers wait for the first write. A key with a nil value also stops
	// this detection.
	_, hasContentType := cc.responseWriter.Header()["Content-Type"]
	if cc.streaming && hasContentType {
		cc.flushResponseWriter()
	}
}

// Hijack hijacks the connection.
func (cc *codeCatcher) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := cc.responseWriter.(http.Hijacker); ok {
		conn, rw, err := hj.Hijack()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to hijack connection: %w", err)
		}

		cc.hijacked = true

		return conn, rw, nil
	}

	return nil, nil, fmt.Errorf("%T is not a http.Hijacker", cc.responseWriter)
}

// Flush sends any buffered data to the client.
func (cc *codeCatcher) Flush() {
	// If WriteHeader was already called from the caller, this is a NOOP.
	// Otherwise, cc.code is actually a 200 here.
	cc.WriteHeader(cc.code)

	// We don't care about the contents of the response,
	// since we want to serve the forbidden page,
	// so we just don't flush.
	// (e.g., To prevent superfluous WriteHeader on request with a
	// `Transfert-Encoding: chunked` header).
	if cc.caughtFilteredCode && !cc.allowedRequest {
		return
	}

	cc.flushResponseWriter()
}

// flushResponseWriter flushes the wrapped ResponseWriter, if it can flush.
func (cc *codeCatcher) flushResponseWriter() {
	if cc.hijacked {
		return
	}
	if flusher, ok := cc.responseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// isStream returns whether a response with this header is a stream that the
// client must get as soon as the backend writes it. It is the rule of
// httputil.ReverseProxy: a Server-Sent Events response, or a response with
// no Content-Length.
func isStream(header http.Header) bool {
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err == nil && mediaType == "text/event-stream" {
		return true
	}

	return header.Get("Content-Length") == ""
}

func (cc *codeCatcher) getCode() int {
	return cc.code
}

// isFilteredCode returns whether the codeCatcher received a response code
// among the ones it is watching, and for which the response should be deferred
// to the fail2ban handler.
func (cc *codeCatcher) isFilteredCode() bool {
	return cc.caughtFilteredCode
}

// copyHeader sets every field of src on dst and keeps each value slice as is,
// so a multi-value field such as Set-Cookie stays several fields.
//
// Do not replace the loop with maps.Copy: Traefik runs plugins in Yaegi, which
// cannot interpret the generic functions of the maps package (issue #329).
func copyHeader(dst, src http.Header) {
	for k, v := range src {
		dst[k] = v //nolint:modernize // Yaegi cannot interpret maps.Copy.
	}
}
