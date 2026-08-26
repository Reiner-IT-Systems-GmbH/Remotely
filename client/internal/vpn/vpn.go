package vpn

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"
)

type Config struct {
	Provider      string // wireguard | openvpn
	ConfigPath    string
	ConfigText    string // full WireGuard / OpenVPN paste from the catalog
	Name          string
	PrivateKey    string
	PeerPublicKey string
	PresharedKey  string
	Addresses     []string
	DNS           []string
	AllowedIPs    []string
	Endpoint      string
	Keepalive     int
	confFile      string
	ephemeral     bool
}

type Controller interface {
	Up(ctx context.Context, cfg *Config) error
	Down(ctx context.Context, cfg Config) error
	Status(ctx context.Context, cfg Config) (bool, error)
}

var active Config

func Connect(ctx context.Context, cfg Config) error {
	if active.Name != "" && active.Name == cfg.Name {
		return nil
	}
	if active.Name != "" {
		_ = Disconnect(ctx)
	}
	if err := platformController().Up(ctx, &cfg); err != nil {
		return err
	}
	active = cfg
	return nil
}

func Disconnect(ctx context.Context) error {
	if active.Name == "" {
		return nil
	}
	cfg := active
	err := platformController().Down(ctx, cfg)
	if cfg.ephemeral && cfg.confFile != "" {
		_ = os.Remove(cfg.confFile)
	}
	active = Config{}
	return err
}

func ActiveName() string { return active.Name }

func HealthCheck(host string, port int, timeout time.Duration) error {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp", fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		return err
	}
	return conn.Close()
}

func platformController() Controller {
	return newPlatformController()
}
