package connect

import (
	"context"
	"errors"
	"strings"
)

type promptKey struct{}

// Prompt is a one-shot username/password from the connect dialog.
type Prompt struct {
	Username string
	Password string
}

func WithPrompt(ctx context.Context, p Prompt) context.Context {
	return context.WithValue(ctx, promptKey{}, p)
}

func PromptFrom(ctx context.Context) Prompt {
	p, _ := ctx.Value(promptKey{}).(Prompt)
	return p
}

// NeedCredentialsError tells the UI to ask for username/password.
type NeedCredentialsError struct {
	ItemID   string `json:"itemId"`
	Kind     string `json:"kind"`
	Host     string `json:"host"`
	Username string `json:"username"`
}

func (e *NeedCredentialsError) Error() string {
	return "credentials required"
}

func AsNeedCredentials(err error) *NeedCredentialsError {
	var n *NeedCredentialsError
	if errors.As(err, &n) {
		return n
	}
	return nil
}

func MergeLogin(storedUser, storedPass, promptUser, promptPass string) (user, pass string) {
	user = strings.TrimSpace(storedUser)
	pass = storedPass
	if u := strings.TrimSpace(promptUser); u != "" {
		user = u
	}
	if promptPass != "" {
		pass = promptPass
	}
	return user, pass
}

func PasswordLoginMissing(user, pass string) bool {
	return strings.TrimSpace(user) == "" || pass == ""
}
