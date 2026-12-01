// Package notifications package provides a way to send notifications to different services.
package notifications

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/tomMoulard/fail2ban/pkg/logger"
)

const (
	// channelSize is the number of events that wait for the notifiers. It
	// absorbs a burst of bans, and it bounds the memory if a notifier is slow.
	channelSize = 1000

	defaultHTTPTimeout = 10 * time.Second

	// drainInterval is how often Run checks, after ctx is done, whether an
	// unban is still pending.
	drainInterval = time.Second
)

type notifier interface {
	Send(ctx context.Context, event Event) error
}

// Service sends the events to the notifiers in the background, one event at
// a time.
type Service struct {
	allowedTypes map[EventType]bool
	notifiers    []notifier
	ch           chan Event

	// pending counts the unbans that wait for the end of their bantime.
	pending atomic.Int64
}

// NewService creates the notification service from cfg. It returns nil when
// no notifier is enabled. Without allowed types, the service notifies the
// bans and the unbans.
func NewService(cfg Config) (*Service, error) {
	if !cfg.Telegram.Enabled && !cfg.Email.Enabled && !cfg.Webhook.Enabled && !cfg.Discord.Enabled {
		return nil, nil
	}

	allowedTypes, err := parseAllowedTypes(cfg.AllowedTypes)
	if err != nil {
		return nil, err
	}

	service := &Service{
		notifiers:    make([]notifier, 0),
		allowedTypes: allowedTypes,
		ch:           make(chan Event, channelSize),
	}

	httpCli := &http.Client{Timeout: defaultHTTPTimeout}

	if cfg.Telegram.Enabled {
		tmpl := NewTemplateHandler(cfg.Telegram.Templates)
		service.addNotifier(NewTelegramNotifier(cfg.Telegram, tmpl, httpCli))
	}

	if cfg.Email.Enabled {
		tmpl := NewTemplateHandler(cfg.Email.Templates)
		service.addNotifier(NewEmailNotifier(cfg.Email, tmpl))
	}

	if cfg.Webhook.Enabled {
		if cfg.Webhook.URL == "" {
			return nil, errors.New("notifications: the webhook url is empty")
		}

		tmpl := NewTemplateHandler(cfg.Webhook.Templates)
		service.addNotifier(NewWebhookNotifier(cfg.Webhook, tmpl, httpCli))
	}

	if cfg.Discord.Enabled {
		if cfg.Discord.WebhookURL == "" {
			return nil, errors.New("notifications: the discord webhookUrl is empty")
		}

		service.addNotifier(NewDiscordNotifier(cfg.Discord, httpCli))
	}

	return service, nil
}

// Notify queues the event if its type is allowed. It never blocks: if the
// queue is full, it drops the event and logs an error.
func (s *Service) Notify(event Event) {
	if !s.allowedTypes[event.Type] {
		return
	}

	select {
	case s.ch <- event:
	default:
		logger.Error("Plugin: FailToBan: notification queue is full, event dropped",
			logger.WithIP(event.IP), logger.WithReason(string(event.Type)))
	}
}

// Ban notifies the ban of remoteIP. It also notifies the unban of remoteIP
// when bantime ends. It never blocks, so the jail can call it with its lock
// held.
func (s *Service) Ban(remoteIP, reason string, bantime time.Duration) {
	s.Notify(BanEvent(remoteIP, reason, bantime))

	if !s.allowedTypes[EventTypeUnban] {
		return
	}

	s.pending.Add(1)
	time.AfterFunc(bantime, func() {
		defer s.pending.Add(-1)

		s.Notify(UnbanEvent(remoteIP, "bantime ended"))
	})
}

// Run sends the queued events to the notifiers. Traefik cancels ctx when it
// reloads its configuration and replaces the middleware. Run then still sends
// the pending unbans, so that a firewall that receives the bans also receives
// their end. Run returns when ctx is done, no unban is pending, and the queue
// is empty.
func (s *Service) Run(ctx context.Context) {
	// The requests must not stop when Traefik reloads; the HTTP client
	// timeout bounds them.
	sendCtx := context.WithoutCancel(ctx)

	for {
		select {
		case event := <-s.ch:
			s.send(sendCtx, event)
		case <-ctx.Done():
			s.drain(sendCtx)

			return
		}
	}
}

// drain sends the events until no unban is pending and the queue is empty.
func (s *Service) drain(ctx context.Context) {
	ticker := time.NewTicker(drainInterval)
	defer ticker.Stop()

	for {
		select {
		case event := <-s.ch:
			s.send(ctx, event)
		case <-ticker.C:
			if s.pending.Load() == 0 && len(s.ch) == 0 {
				return
			}
		}
	}
}

func (s *Service) addNotifier(n notifier) {
	s.notifiers = append(s.notifiers, n)
}

func (s *Service) send(ctx context.Context, event Event) {
	for _, n := range s.notifiers {
		err := n.Send(ctx, event)
		if err != nil {
			logger.Error("Plugin: FailToBan: failed to send notification",
				logger.WithIP(event.IP), logger.WithReason(string(event.Type)), logger.WithErr(err.Error()))
		}
	}
}

func parseAllowedTypes(types []string) (map[EventType]bool, error) {
	if len(types) == 0 {
		return map[EventType]bool{EventTypeBan: true, EventTypeUnban: true}, nil
	}

	allowed := make(map[EventType]bool, len(types))

	for _, t := range types {
		et := EventType(t)
		if et != EventTypeBan && et != EventTypeUnban {
			return nil, fmt.Errorf("notifications: unknown event type %q in allowedTypes, use %q or %q", t, EventTypeBan, EventTypeUnban)
		}

		allowed[et] = true
	}

	return allowed, nil
}
