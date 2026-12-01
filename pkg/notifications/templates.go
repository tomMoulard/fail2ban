package notifications

import (
	"bytes"
	"fmt"
	"text/template"

	"github.com/tomMoulard/fail2ban/pkg/logger"
)

const (
	DefaultBanTemplate = `🚫 IP Ban Alert
IP: {{.IP}}
Reason: {{.Message}}
Time: {{.Timestamp.Format "2006-01-02 15:04:05"}}
Duration: {{.Duration}}`

	DefaultUnbanTemplate = `✅ IP Unban Alert
IP: {{.IP}}
Reason: {{.Message}}
Time: {{.Timestamp.Format "2006-01-02 15:04:05"}}`

	DefaultNoticeTemplate = `ℹ️ Notice
IP: {{.IP}}
Message: {{.Message}}
Time: {{.Timestamp.Format "2006-01-02 15:04:05"}}`
)

var defaultTemplatesMapping = map[EventType]string{
	EventTypeBan:    DefaultBanTemplate,
	EventTypeUnban:  DefaultUnbanTemplate,
	EventTypeNotice: DefaultNoticeTemplate,
}

type TemplateHandler struct {
	templates map[EventType]*template.Template
}

func NewTemplateHandler(cfg TemplateConfig) *TemplateHandler {
	templates := make(map[EventType]*template.Template)

	templates[EventTypeBan] = makeTmplOrDefault(EventTypeBan, cfg.Ban)
	templates[EventTypeUnban] = makeTmplOrDefault(EventTypeUnban, cfg.Unban)
	templates[EventTypeNotice] = makeTmplOrDefault(EventTypeNotice, cfg.Notice)

	return &TemplateHandler{
		templates: templates,
	}
}

func makeTmplOrDefault(tp EventType, tmpl string) *template.Template {
	if tmpl == "" {
		tmpl = defaultTemplatesMapping[tp]
	}

	t, err := template.New(string(tp)).Parse(tmpl)
	if err == nil {
		return t
	}

	logger.Error("Plugin: FailToBan: failed to parse the notification template, the default template is used",
		logger.WithReason(string(tp)), logger.WithErr(err.Error()))

	// The default templates are constants that parse.
	return template.Must(template.New(string(tp)).Parse(defaultTemplatesMapping[tp]))
}

func (th *TemplateHandler) RenderTemplate(event Event) (string, error) {
	tmpl, ok := th.templates[event.Type]
	if !ok || tmpl == nil {
		return "", fmt.Errorf("no template found for %s", event.Type)
	}

	var buf bytes.Buffer

	err := tmpl.Execute(&buf, event)
	if err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}

	return buf.String(), nil
}
