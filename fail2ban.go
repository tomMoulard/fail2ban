// Package fail2ban contains the Fail2ban mechanism for the plugin.
package fail2ban

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/tomMoulard/fail2ban/pkg/chain"
	"github.com/tomMoulard/fail2ban/pkg/data"
	"github.com/tomMoulard/fail2ban/pkg/fail2ban"
	f2bHandler "github.com/tomMoulard/fail2ban/pkg/fail2ban/handler"
	"github.com/tomMoulard/fail2ban/pkg/ipchecking"
	"github.com/tomMoulard/fail2ban/pkg/jail"
	lAllow "github.com/tomMoulard/fail2ban/pkg/list/allow"
	lDeny "github.com/tomMoulard/fail2ban/pkg/list/deny"
	"github.com/tomMoulard/fail2ban/pkg/logger"
	"github.com/tomMoulard/fail2ban/pkg/notifications"
	"github.com/tomMoulard/fail2ban/pkg/response/status"
	"github.com/tomMoulard/fail2ban/pkg/rules"
	uAllow "github.com/tomMoulard/fail2ban/pkg/url/allow"
	uDeny "github.com/tomMoulard/fail2ban/pkg/url/deny"
)

// List struct.
type List struct {
	IP    []string
	Files []string
}

// SourceCriterion defines how to determine the client IP for fail2ban evaluation.
type SourceCriterion struct {
	// RequestHeaderName is the HTTP header from which to read the client IP.
	// Useful when running behind a proxy/CDN (e.g. "Cf-Connecting-Ip" for Cloudflare).
	// When empty, r.RemoteAddr is used.
	RequestHeaderName string `yaml:"requestHeaderName"`

	// IPStrategy selects the client IP among the IPs of the header, as the
	// Traefik ipStrategy does. When RequestHeaderName is empty, and Depth is
	// positive or ExcludedIPs is not empty, it reads the X-Forwarded-For
	// header.
	IPStrategy IPStrategy `yaml:"ipStrategy"`
}

// IPStrategy selects the client IP among the comma-separated IPs of a header.
type IPStrategy struct {
	// Depth, when positive, selects the Depth-th IP from the right: 1 is the
	// rightmost IP. When Depth is set, ExcludedIPs is ignored.
	Depth int `yaml:"depth"`

	// ExcludedIPs (IPs or CIDRs) are skipped while the IPs are read from the
	// right. The first IP that is not excluded is the client IP.
	ExcludedIPs []string `yaml:"excludedIPs"`
}

// JailTypeInMemory is the jail type that keeps the jail in the memory of the
// Traefik process.
const JailTypeInMemory = "inMemory"

// JailConfiguration holds the settings of a jail. Each jail type reads the
// fields it needs.
type JailConfiguration struct {
	// Path identifies the jail: the middlewares with the same path share the
	// same jail. For the inMemory type, it is also the jail file: the jail
	// loads the bans from it, appends the new bans to it, and reads the
	// lines that other tools append to it. When empty, the jail is shared in
	// memory only.
	Path string `yaml:"path"`
}

// JailConfig selects where a middleware keeps its jail.
type JailConfig struct {
	Type          string            `yaml:"type"`
	Configuration JailConfiguration `yaml:"configuration"`
}

// Config struct.
type Config struct {
	Denylist        List                 `yaml:"denylist"`
	Allowlist       List                 `yaml:"allowlist"`
	Rules           rules.Rules          `yaml:"port"`
	SourceCriterion SourceCriterion      `yaml:"sourceCriterion"`
	EnableBlockLogs bool                 `yaml:"enableBlockLogs"`
	Jail            []JailConfig         `yaml:"jail"`
	Notifications   notifications.Config `yaml:"notifications"`

	// LogLevel is the lowest level of the plugin logs that Traefik shows at
	// its ERROR level. Traefik shows the other plugin logs at its DEBUG
	// level only. One of DEBUG, INFO, WARN, ERROR.
	LogLevel string `yaml:"logLevel"`

	// deprecated
	Blacklist List `yaml:"blacklist"`
	// deprecated
	Whitelist List `yaml:"whitelist"`
}

// CreateConfig populates the Config data object.
func CreateConfig() *Config {
	return &Config{
		Rules: rules.Rules{
			Bantime:  "300s",
			Findtime: "120s",
			Enabled:  true,
		},
		EnableBlockLogs: true,
		LogLevel:        "ERROR",
	}
}

// newFail2Ban creates the Fail2Ban of a middleware. Without a jail
// configuration, the middleware has its own jail.
func newFail2Ban(jails []JailConfig, r rules.RulesTransformed, allowNetIPs ipchecking.NetIPs) (*fail2ban.Fail2Ban, error) {
	if len(jails) == 0 {
		return fail2ban.New(r, allowNetIPs), nil
	}

	if len(jails) > 1 {
		return nil, fmt.Errorf("only one jail is supported, got %d", len(jails))
	}

	if jails[0].Type != JailTypeInMemory {
		return nil, fmt.Errorf("unknown jail type %q, the supported type is %q", jails[0].Type, JailTypeInMemory)
	}

	j, err := jail.Get(jails[0].Configuration.Path)
	if err != nil {
		return nil, fmt.Errorf("failed to create the jail: %w", err)
	}

	return fail2ban.NewWithJail(r, allowNetIPs, j), nil
}

// ImportIP extract all ip from config sources.
func ImportIP(list List) ([]string, error) {
	var rlist []string

	for _, ip := range list.Files {
		content, err := os.ReadFile(ip)
		if err != nil {
			return nil, fmt.Errorf("error when getting file content: %w", err)
		}

		rlist = append(rlist, strings.Split(string(content), "\n")...)
		if len(rlist) > 1 {
			rlist = rlist[:len(rlist)-1]
		}
	}

	rlist = append(rlist, list.IP...)

	return rlist, nil
}

// New instantiates and returns the required components used to handle a HTTP
// request.
func New(ctx context.Context, next http.Handler, config *Config, _ string) (http.Handler, error) {
	log := newLogger(config.LogLevel)

	if !config.Rules.Enabled {
		log.Info("Plugin: FailToBan is disabled")

		return next, nil
	}

	allowIPs, err := ImportIP(config.Allowlist)
	if err != nil {
		return nil, fmt.Errorf("failed to parse allowlist IPs: %w", err)
	}

	if len(config.Whitelist.IP) > 0 || len(config.Whitelist.Files) > 0 {
		log.Warn("Plugin: FailToBan: 'whitelist' is deprecated, please use 'allowlist' instead")

		whiteips, err := ImportIP(config.Whitelist)
		if err != nil {
			return nil, fmt.Errorf("failed to parse whitelist IPs: %w", err)
		}

		allowIPs = append(allowIPs, whiteips...)
	}

	allowNetIPs, err := ipchecking.ParseNetIPs(allowIPs)
	if err != nil {
		return nil, fmt.Errorf("failed to parse allowlist IPs: %w", err)
	}

	allowHandler, err := lAllow.New(allowIPs)
	if err != nil {
		return nil, fmt.Errorf("failed to parse allowlist IPs: %w", err)
	}

	denyIPs, err := ImportIP(config.Denylist)
	if err != nil {
		return nil, fmt.Errorf("failed to parse denylist IPs: %w", err)
	}

	if len(config.Blacklist.IP) > 0 || len(config.Blacklist.Files) > 0 {
		log.Warn("Plugin: FailToBan: 'blacklist' is deprecated, please use 'denylist' instead")

		blackips, err := ImportIP(config.Blacklist)
		if err != nil {
			return nil, fmt.Errorf("failed to parse blacklist IPs: %w", err)
		}

		denyIPs = append(denyIPs, blackips...)
	}

	denyHandler, err := lDeny.New(denyIPs, config.EnableBlockLogs, log)
	if err != nil {
		return nil, fmt.Errorf("failed to parse denylist IPs: %w", err)
	}

	rules, err := rules.TransformRule(config.Rules)
	if err != nil {
		return nil, fmt.Errorf("error when Transforming rules: %w", err)
	}

	source, err := data.NewSource(
		config.SourceCriterion.RequestHeaderName,
		config.SourceCriterion.IPStrategy.Depth,
		config.SourceCriterion.IPStrategy.ExcludedIPs,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to parse sourceCriterion: %w", err)
	}

	f2b, err := newFail2Ban(config.Jail, rules, allowNetIPs)
	if err != nil {
		return nil, err
	}

	notifier, err := notifications.NewService(config.Notifications)
	if err != nil {
		return nil, fmt.Errorf("failed to create the notifications: %w", err)
	}

	if notifier != nil {
		go notifier.Run(ctx)
	}

	f2b.SetBanNotifier(func(remoteIP, reason string, bantime time.Duration) {
		log.Ban(remoteIP, reason, bantime)

		if notifier != nil {
			notifier.Ban(remoteIP, reason, bantime)
		}
	})

	c := chain.New(
		next,
		source,
		denyHandler,
		allowHandler,
		uDeny.New(rules.URLRegexpBan, f2b, rules.Bantime, config.EnableBlockLogs, log),
		uAllow.New(rules.URLRegexpAllow),
		f2bHandler.New(f2b, rules.StatusCode == "", config.EnableBlockLogs, log),
	)
	c.WithLogger(log)

	if rules.StatusCode != "" {
		statusCodeHandler, err := status.New(next, rules.StatusCode, f2b, config.EnableBlockLogs, log)
		if err != nil {
			return nil, fmt.Errorf("failed to create status handler: %w", err)
		}

		c.WithStatus(statusCodeHandler)
	}

	return c, nil
}

// newLogger returns the logger of a middleware. An unknown level does not
// stop the middleware: the logger uses the default level and says so.
func newLogger(logLevel string) *logger.Logger {
	level, err := logger.ParseLevel(logLevel)
	log := logger.New(level)

	if err != nil {
		log.Error("Plugin: FailToBan: invalid logLevel, ERROR is used",
			logger.WithErr(err.Error()),
		)
	}

	return log
}
