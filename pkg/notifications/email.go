package notifications

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"strconv"
	"sync"
	"time"
)

const (
	// dialerTimeout defines the timeout for establishing SMTP connections.
	dialerTimeout = 5 * time.Second
)

type mailer interface {
	Mail(from string) error
	Rcpt(to string) error
	Data() (io.WriteCloser, error)
	Noop() error
	Close() error
}

type EmailNotifier struct {
	server   string
	port     int
	username string
	password string
	from     string
	to       string
	subject  string

	client    mailer
	clientMux sync.Mutex
	templates *TemplateHandler
}

func NewEmailNotifier(cfg EmailConfig, templates *TemplateHandler) *EmailNotifier {
	n := &EmailNotifier{
		server:    cfg.Server,
		port:      cfg.Port,
		username:  cfg.Username,
		password:  cfg.Password,
		from:      cfg.From,
		to:        cfg.To,
		subject:   cfg.Subject,
		templates: templates,
	}

	return n
}

func (e *EmailNotifier) Send(ctx context.Context, event Event) error {
	// Ensure we have a valid connection
	err := e.ensureConnected(ctx)
	if err != nil {
		return fmt.Errorf("failed to ensure SMTP connection: %w", err)
	}

	tmpl, err := e.templates.RenderTemplate(event)
	if err != nil {
		return fmt.Errorf("failed to render email template: %w", err)
	}

	message := []byte(fmt.Sprintf("To: %s\r\n"+
		"From: %s\r\n"+
		"Subject: Fail2Ban Alert: %s\r\n"+
		"MIME-Version: 1.0\r\n"+
		"Content-Type: text/html; charset=UTF-8\r\n"+
		"\r\n"+
		"%s\r\n", e.to, e.from, e.subject, tmpl))

	e.clientMux.Lock()
	defer e.clientMux.Unlock()

	err = e.client.Mail(e.from)
	if err != nil {
		return fmt.Errorf("failed to set sender: %w", err)
	}

	err = e.client.Rcpt(e.to)
	if err != nil {
		return fmt.Errorf("failed to set recipient: %w", err)
	}

	w, err := e.client.Data()
	if err != nil {
		return fmt.Errorf("failed to create data writer: %w", err)
	}

	_, err = w.Write(message)
	if err != nil {
		return fmt.Errorf("failed to write message: %w", err)
	}

	err = w.Close()
	if err != nil {
		return fmt.Errorf("failed to close data writer: %w", err)
	}

	return nil
}

func (e *EmailNotifier) ensureConnected(ctx context.Context) error {
	e.clientMux.Lock()
	defer e.clientMux.Unlock()

	// Try to send a NOOP command to check if connection is still alive
	if e.client != nil {
		err := e.client.Noop()
		if err == nil {
			return nil
		}
		// Connection is dead, close it
		_ = e.client.Close()
	}

	client, err := createSMTPClient(ctx, e.server, e.port, e.username, e.password)
	if err != nil {
		return fmt.Errorf("failed to reconnect SMTP client: %w", err)
	}

	e.client = client

	return nil
}

func createSMTPClient(ctx context.Context, host string, port int, username, password string) (*smtp.Client, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	dialer := &net.Dialer{
		Timeout: dialerTimeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial SMTP server: %w", err)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf("create SMTP client: %w", err)
	}

	tlsConfig := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	err = client.StartTLS(tlsConfig)
	if err != nil {
		_ = client.Close()

		return nil, fmt.Errorf("failed to start TLS: %w", err)
	}

	auth := smtp.PlainAuth("", username, password, host)

	err = client.Auth(auth)
	if err != nil {
		_ = client.Close()

		return nil, fmt.Errorf("failed to authenticate: %w", err)
	}

	return client, nil
}
