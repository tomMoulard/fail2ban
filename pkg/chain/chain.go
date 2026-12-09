// Package chain provides a way to chain multiple http.Handler together.
package chain

import (
	"net/http"

	"github.com/tomMoulard/fail2ban/pkg/data"
	"github.com/tomMoulard/fail2ban/pkg/logger"
)

// Status is a status that can be returned by a handler.
type Status struct {
	// Return is a flag that tells the chain to return. If Return is true, the
	// chain will return a 403 (e.g., the ip is in the denylist)
	Return bool
	// Break is a flag that tells the chain to break. If Break is true, the chain
	// stops and calls the final handler without the status handler, so the
	// request never counts toward a ban (e.g., the ip or the url is in the
	// allowlist).
	Break bool
}

// ChainHandler is a handler that can be chained.
type ChainHandler interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request) (*Status, error)
}

// Chain is a chain of handlers.
type Chain interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
	WithStatus(status http.Handler)
	WithLogger(log *logger.Logger)
}

type chain struct {
	handlers []ChainHandler
	final    http.Handler
	status   *http.Handler
	source   data.Source
	log      *logger.Logger
}

// New creates a new chain. source tells the chain where to read the client
// IP of each request.
func New(final http.Handler, source data.Source, handlers ...ChainHandler) Chain {
	return &chain{
		handlers: handlers,
		final:    final,
		source:   source,
	}
}

// WithStatus sets the status handler.
func (c *chain) WithStatus(status http.Handler) {
	c.status = &status
}

// WithLogger sets the logger of the chain. Without it, the chain writes with
// the default logger.
func (c *chain) WithLogger(log *logger.Logger) {
	c.log = log
}

// ServeHTTP chains the handlers together, and calls the final handler at the end.
func (c *chain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	newReq, err := data.ServeHTTP(w, r, c.source, c.log)
	if err != nil {
		c.log.Error("Plugin: FailToBan: failed to extract IP, passing through",
			logger.WithHeader(c.source.HeaderName),
			logger.WithErr(err.Error()),
		)
		// Fail-open: on IP extraction failure we pass the original request through
		// rather than blocking, prioritizing availability over strict enforcement.
		c.final.ServeHTTP(w, r)

		return
	}

	r = newReq

	for _, handler := range c.handlers {
		s, err := handler.ServeHTTP(w, r)
		if err != nil {
			c.log.Error("Plugin: FailToBan: handler error",
				logger.WithErr(err.Error()),
			)

			// Fail-open: handler errors are logged and the chain proceeds to the
			// final handler rather than propagating the error, prioritizing
			// availability over strict enforcement.
			break
		}

		if s == nil {
			continue
		}

		if s.Return {
			w.WriteHeader(http.StatusTooManyRequests)

			return
		}

		if s.Break {
			c.final.ServeHTTP(w, r)

			return
		}
	}

	if c.status != nil {
		(*c.status).ServeHTTP(w, r)

		return
	}

	c.final.ServeHTTP(w, r)
}
