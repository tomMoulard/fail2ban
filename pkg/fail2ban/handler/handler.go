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
	f2b             *fail2ban.Fail2Ban
	enableBlockLogs bool
	log             *logger.Logger
}

func New(f2b *fail2ban.Fail2Ban, enableBlockLogs bool, log *logger.Logger) *handler {
	return &handler{f2b: f2b, enableBlockLogs: enableBlockLogs, log: log}
}

// ServeHTTP iterates over every headers to match the ones specified in the
// configuration and return nothing if regexp failed.
func (h *handler) ServeHTTP(rw http.ResponseWriter, req *http.Request) (*chain.Status, error) {
	reqData := data.GetData(req)
	if reqData == nil {
		return nil, errors.New("failed to get data from request context")
	}

	if !h.f2b.IsNotBanned(reqData.RemoteIP) {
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
