// Package fail2ban provides a fail2ban implementation.
package fail2ban

import (
	"fmt"
	"sync"
	"time"

	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
	"github.com/tomMoulard/fail2ban/pkg/rules"
	utime "github.com/tomMoulard/fail2ban/pkg/utils/time"
)

// Jail holds what Fail2Ban knows about each IP. Several Fail2Ban instances
// can share one Jail, so a ban on one router applies to all of them.
type Jail struct {
	// OnBan, when set, is called each time an IP goes to jail, with MuIP
	// held. It must return fast and must not take MuIP.
	OnBan func(remoteIP string, bannedAt time.Time)

	IPs  map[string]ipchecking.IPViewed
	MuIP sync.Mutex
}

// NewJail creates an empty Jail.
func NewJail() *Jail {
	return &Jail{IPs: make(map[string]ipchecking.IPViewed)}
}

// NotifyBan calls OnBan, if set. Call it with MuIP held, after the IP is
// marked as denied.
func (j *Jail) NotifyBan(remoteIP string, bannedAt time.Time) {
	if j.OnBan != nil {
		j.OnBan(remoteIP, bannedAt)
	}
}

// Apply puts remoteIP in jail from bannedAt on, unless the jail already holds
// a ban for it that started at bannedAt or later. It does not call OnBan.
func (j *Jail) Apply(remoteIP string, bannedAt time.Time) bool {
	j.MuIP.Lock()
	defer j.MuIP.Unlock()

	ip, found := j.IPs[remoteIP]
	if found && ip.Denied && !ip.Viewed.Before(bannedAt) {
		return false
	}

	j.IPs[remoteIP] = ipchecking.IPViewed{
		Viewed: bannedAt,
		Count:  ip.Count,
		Denied: true,
	}

	return true
}

// BanNotifier receives each ban that a Fail2Ban decides. Fail2Ban calls it
// with MuIP held, so it must return fast and must not take MuIP.
type BanNotifier func(remoteIP, reason string, bantime time.Duration)

// Fail2Ban is a fail2ban implementation.
type Fail2Ban struct {
	*Jail

	rules       rules.RulesTransformed
	allowList   ipchecking.NetIPs
	banNotifier BanNotifier
}

// New creates a new Fail2Ban with its own Jail.
func New(rules rules.RulesTransformed, allowList ipchecking.NetIPs) *Fail2Ban {
	return NewWithJail(rules, allowList, NewJail())
}

// NewWithJail creates a new Fail2Ban that keeps its state in jail. Each
// Fail2Ban applies its own rules to the shared state.
func NewWithJail(rules rules.RulesTransformed, allowList ipchecking.NetIPs, jail *Jail) *Fail2Ban {
	return &Fail2Ban{
		Jail:      jail,
		rules:     rules,
		allowList: allowList,
	}
}

// SetBanNotifier sets the function that receives the bans of this Fail2Ban.
// A ban that another Fail2Ban of a shared jail decides does not call it.
// Call it before the first request.
func (u *Fail2Ban) SetBanNotifier(n BanNotifier) {
	u.banNotifier = n
}

// ShouldAllow check if the request should be allowed.
// Called when a request was DENIED - increments the denied counter.
func (u *Fail2Ban) ShouldAllow(remoteIP string) bool {
	if u.allowList != nil && u.allowList.Contains(remoteIP) {
		return true
	}

	u.MuIP.Lock()
	defer u.MuIP.Unlock()

	ip, foundIP := u.IPs[remoteIP]

	if !foundIP {
		u.IPs[remoteIP] = ipchecking.IPViewed{
			Viewed: utime.Now(),
			Count:  1,
		}

		return true
	}

	if ip.Denied {
		if utime.Now().Before(ip.Viewed.Add(u.rules.Bantime)) {
			u.IPs[remoteIP] = ipchecking.IPViewed{
				Viewed: ip.Viewed,
				Count:  ip.Count + 1,
				Denied: true,
			}

			return false
		}

		u.IPs[remoteIP] = ipchecking.IPViewed{
			Viewed: utime.Now(),
			Count:  1,
			Denied: false,
		}

		return true
	}

	if utime.Now().Before(ip.Viewed.Add(u.rules.Findtime)) {
		if ip.Count+1 >= u.rules.MaxRetry {
			now := utime.Now()
			u.IPs[remoteIP] = ipchecking.IPViewed{
				Viewed: now,
				Count:  ip.Count + 1,
				Denied: true,
			}
			u.NotifyBan(remoteIP, now)

			if u.banNotifier != nil {
				u.banNotifier(remoteIP,
					fmt.Sprintf("%d requests in %s, maxretry is %d", ip.Count+1, u.rules.Findtime, u.rules.MaxRetry),
					u.rules.Bantime)
			}

			return false
		}

		u.IPs[remoteIP] = ipchecking.IPViewed{
			Viewed: ip.Viewed,
			Count:  ip.Count + 1,
			Denied: false,
		}

		return true
	}

	u.IPs[remoteIP] = ipchecking.IPViewed{
		Viewed: utime.Now(),
		Count:  1,
		Denied: false,
	}

	return true
}

// IsNotBanned Non-incrementing check to see if an IP is already banned.
func (u *Fail2Ban) IsNotBanned(remoteIP string) bool {
	if u.allowList != nil && u.allowList.Contains(remoteIP) {
		return true
	}

	u.MuIP.Lock()
	defer u.MuIP.Unlock()

	ip, foundIP := u.IPs[remoteIP]

	if !foundIP {
		u.IPs[remoteIP] = ipchecking.IPViewed{
			Viewed: utime.Now(),
			Count:  0,
		}

		return true
	}

	if ip.Denied {
		if utime.Now().Before(ip.Viewed.Add(u.rules.Bantime)) {
			u.IPs[remoteIP] = ipchecking.IPViewed{
				Viewed: ip.Viewed,
				Count:  ip.Count + 1,
				Denied: true,
			}

			return false
		}

		u.IPs[remoteIP] = ipchecking.IPViewed{
			Viewed: utime.Now(),
			Count:  1,
			Denied: false,
		}

		return true
	}

	return true
}
