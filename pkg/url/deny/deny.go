// Package deny is a middleware that force denies requests from a list of IP addresses.
package deny

import (
	"errors"
	"net/http"
	"regexp"
	gotime "time"

	"github.com/tomMoulard/fail2ban/pkg/chain"
	"github.com/tomMoulard/fail2ban/pkg/data"
	"github.com/tomMoulard/fail2ban/pkg/fail2ban"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
	"github.com/tomMoulard/fail2ban/pkg/logger"
	"github.com/tomMoulard/fail2ban/pkg/utils/time"
)

type deny struct {
	regs            []*regexp.Regexp
	f2b             *fail2ban.Fail2Ban
	bantime         gotime.Duration
	enableBlockLogs bool
	log             *logger.Logger
}

// New returns a handler that bans the IPs that request a URL matched by regs.
// It logs each ban with log, and uses bantime to tell a new ban from a ban
// that is still running.
func New(regs []*regexp.Regexp, f2b *fail2ban.Fail2Ban, bantime gotime.Duration, enableBlockLogs bool, log *logger.Logger) *deny {
	return &deny{
		regs:            regs,
		f2b:             f2b,
		bantime:         bantime,
		enableBlockLogs: enableBlockLogs,
		log:             log,
	}
}

func (d *deny) ServeHTTP(w http.ResponseWriter, r *http.Request) (*chain.Status, error) {
	reqData := data.GetData(r)
	if reqData == nil {
		return nil, errors.New("failed to get data from request context")
	}

	d.f2b.MuIP.Lock()
	defer d.f2b.MuIP.Unlock()

	ip := d.f2b.IPs[reqData.RemoteIP]

	for _, reg := range d.regs {
		if reg.MatchString(r.URL.String()) {
			now := time.Now()
			wasBanned := ip.Denied && now.Before(ip.Viewed.Add(d.bantime))
			d.f2b.IPs[reqData.RemoteIP] = ipchecking.IPViewed{
				Viewed: now,
				Count:  ip.Count + 1,
				Denied: true,
			}
			d.f2b.NotifyBan(reqData.RemoteIP, now)

			if !wasBanned {
				d.log.Ban(reqData.RemoteIP, "url rule: "+reg.String(), d.bantime)
			}

			if d.enableBlockLogs {
				d.log.Debug("Plugin: FailToBan: IP blocked",
					logger.WithIP(reqData.RemoteIP),
					logger.WithReason("url rule: "+reg.String()),
					logger.WithStatusCode(http.StatusTooManyRequests),
					logger.WithMethod(r.Method),
					logger.WithPath(r.URL.Path),
					logger.WithUA(r.UserAgent()),
				)
			}

			return &chain.Status{Return: true}, nil
		}
	}

	return nil, nil
}
