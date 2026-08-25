//go:build windows

package vpn

import (
	"context"
	"fmt"
	"os/exec"
)

type windowsController struct{}

func newPlatformController() Controller { return &windowsController{} }

func (c *windowsController) Up(ctx context.Context, cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("vpn config required")
	}
	switch cfg.Provider {
	case "wireguard", "":
		cmd := exec.CommandContext(ctx, "wireguard.exe", "/installtunnelservice", cfg.ConfigPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("wireguard: %w: %s", err, out)
		}
		return nil
	case "openvpn":
		cmd := exec.CommandContext(ctx, "openvpn.exe", "--config", cfg.ConfigPath, "--service", cfg.Name)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("openvpn: %w: %s", err, out)
		}
		return nil
	default:
		return fmt.Errorf("unsupported provider %s", cfg.Provider)
	}
}

func (c *windowsController) Down(ctx context.Context, cfg Config) error {
	switch cfg.Provider {
	case "wireguard", "":
		cmd := exec.CommandContext(ctx, "wireguard.exe", "/uninstalltunnelservice", cfg.Name)
		return cmd.Run()
	case "openvpn":
		cmd := exec.CommandContext(ctx, "taskkill", "/IM", "openvpn.exe", "/F")
		return cmd.Run()
	default:
		return fmt.Errorf("unsupported provider %s", cfg.Provider)
	}
}

func (c *windowsController) Status(ctx context.Context, cfg Config) (bool, error) {
	cmd := exec.CommandContext(ctx, "sc", "query", cfg.Name)
	return cmd.Run() == nil, nil
}
