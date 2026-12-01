// Package status is a middleware that denies requests from the status of the answer
package status

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/tomMoulard/fail2ban/pkg/data"
	"github.com/tomMoulard/fail2ban/pkg/fail2ban"
	"github.com/tomMoulard/fail2ban/pkg/logger"
)

type status struct {
	next            http.Handler
	codeRanges      HTTPCodeRanges
	f2b             *fail2ban.Fail2Ban
	enableBlockLogs bool
	log             *logger.Logger
}

func New(next http.Handler, statusCode string, f2b *fail2ban.Fail2Ban, enableBlockLogs bool, log *logger.Logger) (*status, error) {
	codeRanges, err := NewHTTPCodeRanges(strings.Split(statusCode, ","))
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP code ranges: %w", err)
	}

	return &status{
		next:            next,
		codeRanges:      codeRanges,
		f2b:             f2b,
		enableBlockLogs: enableBlockLogs,
		log:             log,
	}, nil
}

func (s *status) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data := data.GetData(r)
	if data == nil {
		return
	}

	catcher := newCodeCatcher(w, s.codeRanges)
	s.next.ServeHTTP(catcher, r)

	if !catcher.isFilteredCode() {
		// The catcher already forwarded the headers and the status code if the
		// backend wrote anything. Otherwise, this sends them now. Never fold the
		// header values: Set-Cookie must stay one field per cookie (RFC 6265).
		catcher.WriteHeader(catcher.getCode())

		return
	}

	catcher.allowedRequest = s.f2b.ShouldAllow(data.RemoteIP)
	if !catcher.allowedRequest {
		if s.enableBlockLogs {
			s.log.Debug("Plugin: FailToBan: IP blocked",
				logger.WithIP(data.RemoteIP),
				logger.WithReason("status code ban"),
				logger.WithStatusCode(catcher.getCode()),
				logger.WithMethod(r.Method),
				logger.WithPath(r.URL.Path),
				logger.WithUA(r.UserAgent()),
			)
		}

		w.WriteHeader(http.StatusTooManyRequests)

		return
	}

	copyHeader(w.Header(), catcher.Header())

	w.WriteHeader(catcher.getCode())

	_, err := w.Write(catcher.bytes)
	if err != nil {
		s.log.Error("Plugin: FailToBan: failed to write response",
			logger.WithErr(err.Error()),
		)
	}
}
