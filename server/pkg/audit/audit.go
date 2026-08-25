package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/store"
)

type Logger struct {
	store store.Store
}

func NewLogger(st store.Store) *Logger {
	return &Logger{store: st}
}

func (l *Logger) Log(ctx context.Context, actorID, action, target, details, deviceID string) error {
	prev, err := l.store.LastAuditHash(ctx)
	if err != nil {
		return err
	}
	details = RedactSecrets(details)
	event := &models.AuditEvent{
		ID:       uuid.NewString(),
		ActorID:  actorID,
		Action:   action,
		Target:   target,
		Details:  details,
		DeviceID: deviceID,
		PrevHash: prev,
	}
	event.Hash = HashEvent(event)
	return l.store.AppendAudit(ctx, event)
}

func HashEvent(e *models.AuditEvent) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s|%s",
		e.PrevHash, e.ActorID, e.Action, e.Target, e.Details, e.DeviceID, e.Timestamp.UTC().Format("2006-01-02T15:04:05Z"))
	return hex.EncodeToString(h.Sum(nil))
}

var secretPatterns = []string{"password", "secret", "token", "pass:"}

func RedactSecrets(s string) string {
	lower := strings.ToLower(s)
	for _, p := range secretPatterns {
		if strings.Contains(lower, p) {
			return "[REDACTED]"
		}
	}
	return s
}
