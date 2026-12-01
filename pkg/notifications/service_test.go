package notifications

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewService(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		cfg            Config
		expectNil      bool
		expectErr      bool
		expectNotifier int
		expectTypes    map[EventType]bool
	}{
		{
			name: "all disabled",
			cfg: Config{
				AllowedTypes: []string{"ban", "unban"},
			},
			expectNil: true,
		},
		{
			name: "no types notifies bans and unbans",
			cfg: Config{
				Telegram: TelegramConfig{Enabled: true},
			},
			expectNotifier: 1,
			expectTypes:    map[EventType]bool{EventTypeBan: true, EventTypeUnban: true},
		},
		{
			name: "telegram enabled",
			cfg: Config{
				AllowedTypes: []string{"ban"},
				Telegram: TelegramConfig{
					Enabled:  true,
					BotToken: "test-token",
					ChatID:   "test-chat",
				},
			},
			expectNotifier: 1,
			expectTypes:    map[EventType]bool{EventTypeBan: true},
		},
		{
			name: "all enabled",
			cfg: Config{
				AllowedTypes: []string{"ban", "unban"},
				Telegram: TelegramConfig{
					Enabled:  true,
					BotToken: "test-token",
					ChatID:   "test-chat",
				},
				Discord: DiscordConfig{
					Enabled:    true,
					WebhookURL: "https://discord.webhook",
				},
				Email: EmailConfig{
					Enabled:  true,
					Server:   "smtp.test.com:587",
					Username: "test",
					Password: "test",
					From:     "from@test.com",
					To:       "to@test.com",
				},
				Webhook: WebhookConfig{
					Enabled: true,
					URL:     "https://webhook.test",
					Method:  "POST",
				},
			},
			expectNotifier: 4,
			expectTypes:    map[EventType]bool{EventTypeBan: true, EventTypeUnban: true},
		},
		{
			name: "invalid event type",
			cfg: Config{
				AllowedTypes: []string{"invalid"},
				Telegram:     TelegramConfig{Enabled: true},
			},
			expectErr: true,
		},
		{
			name: "webhook without url",
			cfg: Config{
				Webhook: WebhookConfig{Enabled: true},
			},
			expectErr: true,
		},
		{
			name: "discord without webhook url",
			cfg: Config{
				Discord: DiscordConfig{Enabled: true},
			},
			expectErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			svc, err := NewService(test.cfg)
			if test.expectErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)

			if test.expectNil {
				assert.Nil(t, svc)

				return
			}

			require.NotNil(t, svc)
			assert.Len(t, svc.notifiers, test.expectNotifier)
			assert.Equal(t, test.expectTypes, svc.allowedTypes)
		})
	}
}

func newTestService(allowedTypes map[EventType]bool, n notifier) *Service {
	return &Service{
		allowedTypes: allowedTypes,
		notifiers:    []notifier{n},
		ch:           make(chan Event, 10),
	}
}

func TestServiceNotify(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		allowedTypes map[EventType]bool
		event        Event
		shouldNotify bool
	}{
		{
			name:         "allowed type",
			allowedTypes: map[EventType]bool{EventTypeBan: true, EventTypeUnban: true},
			event:        BanEvent("192.0.2.1", "test ban", time.Hour),
			shouldNotify: true,
		},
		{
			name:         "disallowed type",
			allowedTypes: map[EventType]bool{EventTypeUnban: true},
			event:        BanEvent("192.0.2.1", "test ban", time.Hour),
			shouldNotify: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			events := make(chan Event, 1)
			svc := newTestService(test.allowedTypes, &mockNotifier{fn: func(event Event) error {
				events <- event

				return nil
			}})

			go svc.Run(t.Context())

			svc.Notify(test.event)

			select {
			case event := <-events:
				assert.True(t, test.shouldNotify, "received unexpected notification")
				assert.Equal(t, test.event, event)
			case <-time.After(100 * time.Millisecond):
				assert.False(t, test.shouldNotify, "notification timed out")
			}
		})
	}
}

func TestServiceNotifyDoesNotBlockWhenFull(t *testing.T) {
	t.Parallel()

	svc := &Service{
		allowedTypes: map[EventType]bool{EventTypeBan: true},
		ch:           make(chan Event, 1),
	}

	done := make(chan struct{})

	go func() {
		defer close(done)

		// Run is not started: the second event does not fit in the queue.
		svc.Notify(BanEvent("192.0.2.1", "", time.Hour))
		svc.Notify(BanEvent("192.0.2.2", "", time.Hour))
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Notify blocked on a full queue")
	}

	assert.Len(t, svc.ch, 1)
}

// TestServiceBanSendsUnbanAfterReload checks that the unban still goes out
// when Traefik cancels the context of the middleware before the bantime ends.
func TestServiceBanSendsUnbanAfterReload(t *testing.T) {
	t.Parallel()

	events := make(chan Event, 2)
	svc := newTestService(map[EventType]bool{EventTypeBan: true, EventTypeUnban: true}, &mockNotifier{fn: func(event Event) error {
		events <- event

		return nil
	}})

	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})

	go func() {
		defer close(stopped)

		svc.Run(ctx)
	}()

	svc.Ban("192.0.2.1", "test", 100*time.Millisecond)

	ban := <-events
	assert.Equal(t, EventTypeBan, ban.Type)
	assert.Equal(t, 100*time.Millisecond, ban.Duration)

	cancel()

	select {
	case unban := <-events:
		assert.Equal(t, EventTypeUnban, unban.Type)
		assert.Equal(t, "192.0.2.1", unban.IP)
	case <-time.After(5 * time.Second):
		t.Fatal("the unban was not sent after the reload")
	}

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the last unban")
	}
}

func TestServiceBanWithoutUnban(t *testing.T) {
	t.Parallel()

	svc := newTestService(map[EventType]bool{EventTypeBan: true}, &mockNotifier{fn: func(Event) error { return nil }})

	svc.Ban("192.0.2.1", "test", time.Hour)

	assert.Zero(t, svc.pending.Load(), "no unban is scheduled when unban is not allowed")
}

type mockNotifier struct {
	fn func(event Event) error
}

func (m *mockNotifier) Send(_ context.Context, event Event) error {
	return m.fn(event)
}
