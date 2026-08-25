package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"

	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/store"
)

var ErrInvalidCredentials = errors.New("invalid credentials")
var ErrTOTPRequired = errors.New("totp required")
var ErrInvalidTOTP = errors.New("invalid totp code")

type Claims struct {
	UserID   string `json:"uid"`
	Email    string `json:"email"`
	IsAdmin  bool   `json:"admin"`
	jwt.RegisteredClaims
}

type Service struct {
	store     store.Store
	jwtSecret []byte
	issuer    string
}

func NewService(st store.Store) *Service {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		secret = "dev-insecure-change-me"
	}
	return &Service{
		store:     st,
		jwtSecret: []byte(secret),
		issuer:    "remotely",
	}
}

func (s *Service) HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(b), err
}

func (s *Service) Login(ctx context.Context, email, password, totpCode string) (string, *models.User, error) {
	user, err := s.store.GetUserByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		return "", nil, ErrInvalidCredentials
	}
	if user.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
		return "", nil, ErrInvalidCredentials
	}
	if user.IsAdmin && user.TOTPEnabled {
		if totpCode == "" {
			return "", nil, ErrTOTPRequired
		}
		if !totp.Validate(totpCode, user.TOTPSecret) {
			return "", nil, ErrInvalidTOTP
		}
	}
	token, err := s.issueToken(user)
	return token, user, err
}

func (s *Service) issueToken(user *models.User) (string, error) {
	claims := Claims{
		UserID:  user.ID,
		Email:   user.Email,
		IsAdmin: user.IsAdmin,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    s.issuer,
			Subject:   user.ID,
		},
	}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return t.SignedString(s.jwtSecret)
}

func (s *Service) ParseToken(tokenStr string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return s.jwtSecret, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}

func (s *Service) SetupTOTP(ctx context.Context, userID string) (secret, uri string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Remotely",
		AccountName: userID,
	})
	if err != nil {
		return "", "", err
	}
	if err := s.store.UpdateUserTOTP(ctx, userID, key.Secret(), false); err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

func (s *Service) EnableTOTP(ctx context.Context, userID, code string) error {
	user, err := s.store.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if !totp.Validate(code, user.TOTPSecret) {
		return ErrInvalidTOTP
	}
	return s.store.UpdateUserTOTP(ctx, userID, user.TOTPSecret, true)
}

func Redact(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "****"
	}
	return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
}
