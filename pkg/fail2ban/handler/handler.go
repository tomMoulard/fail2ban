// Package handler provides a fail2ban middleware.
package handler

import (
	"errors"
	"net/http"

	"github.com/tomMoulard/fail2ban/pkg/chain"
	"github.com/tomMoulard/fail2ban/pkg/data"
	"github.com/tomMoulard/fail2ban/pkg/fail2ban"
	"github.com/tomMoulard/fail2ban/pkg/logger"
)

type handler struct {
	f2b               *fail2ban.Fail2Ban
	countEveryRequest bool
	enableBlockLogs   bool
	log               *logger.Logger
}

// New creates the fail2ban handler. If countEveryRequest is true, each
// request counts toward maxretry. Use it when no statuscode is set: the status
// handler then never runs, and nothing else counts the requests.
func New(f2b *fail2ban.Fail2Ban, countEveryRequest, enableBlockLogs bool, log *logger.Logger) *handler {
	return &handler{f2b: f2b, countEveryRequest: countEveryRequest, enableBlockLogs: enableBlockLogs, log: log}
}

// ServeHTTP iterates over every headers to match the ones specified in the
// configuration and return nothing if regexp failed.
func (h *handler) ServeHTTP(rw http.ResponseWriter, req *http.Request) (*chain.Status, error) {
	reqData := data.GetData(req)
	if reqData == nil {
		return nil, errors.New("failed to get data from request context")
	}

	if !h.allow(reqData.RemoteIP) {
		if h.enableBlockLogs {
			h.log.Debug("Plugin: FailToBan: IP blocked",
				logger.WithIP(reqData.RemoteIP),
				logger.WithReason("banned"),
				logger.WithStatusCode(http.StatusTooManyRequests),
				logger.WithMethod(req.Method),
				logger.WithPath(req.URL.Path),
				logger.WithUA(req.UserAgent()),
			)
		}

		return &chain.Status{Return: true}, nil
	}

	return nil, nil
}

// allow reports whether the request from remoteIP can go on.
func (h *handler) allow(remoteIP string) bool {
	if h.countEveryRequest {
		return h.f2b.ShouldAllow(remoteIP)
	}

	// The status handler counts the failed requests.
	return h.f2b.IsNotBanned(remoteIP)
}
