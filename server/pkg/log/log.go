package log

import (
	"context"
	"log/slog"
	"os"
	"regexp"
	"strings"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key)\s*[:=]\s*\S+`),
	regexp.MustCompile(`(?i)(Authorization|Bearer)\s*[: ]\s*[^\s]+(?:\s+[^\s]+)?`),
	regexp.MustCompile(`(?i)(master[_-]?password|credential)\s*[:=]\s*\S+`),
}

// Redact removes sensitive values from log messages.
func Redact(msg string) string {
	out := msg
	for _, re := range secretPatterns {
		out = re.ReplaceAllStringFunc(out, func(match string) string {
			parts := strings.SplitN(match, ":", 2)
			if len(parts) == 2 {
				return parts[0] + ": [REDACTED]"
			}
			parts = strings.SplitN(match, "=", 2)
			if len(parts) == 2 {
				return parts[0] + "=[REDACTED]"
			}
			return "[REDACTED]"
		})
	}
	return out
}

type redactingHandler struct {
	inner slog.Handler
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	r.Message = Redact(r.Message)
	return h.inner.Handle(ctx, r)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	safe := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		if isSensitiveKey(a.Key) {
			safe[i] = slog.String(a.Key, "[REDACTED]")
		} else if a.Value.Kind() == slog.KindString {
			safe[i] = slog.String(a.Key, Redact(a.Value.String()))
		} else {
			safe[i] = a
		}
	}
	return &redactingHandler{inner: h.inner.WithAttrs(safe)}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	return &redactingHandler{inner: h.inner.WithGroup(name)}
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(key)
	return strings.Contains(k, "password") ||
		strings.Contains(k, "secret") ||
		strings.Contains(k, "token") ||
		strings.Contains(k, "authorization")
}

// New creates a redacting slog logger.
func New() *slog.Logger {
	base := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	return slog.New(&redactingHandler{inner: base})
}
