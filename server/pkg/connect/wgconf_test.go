package connect

import (
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

const sampleWG = `[Interface]
PrivateKey = privtest
Address = 10.0.0.2/32
DNS = 10.0.0.1, 1.1.1.1

[Peer]
PublicKey = pubkeytest
PresharedKey = psk
AllowedIPs = 192.168.0.0/16, 10.0.0.0/8
Endpoint = vpn.example:51820
PersistentKeepalive = 25
`

func TestParseWireGuardConf(t *testing.T) {
	s, err := ParseWireGuardConf(sampleWG)
	if err != nil {
		t.Fatal(err)
	}
	if s.PrivateKey != "privtest" || s.PeerPublicKey != "pubkeytest" || s.PresharedKey != "psk" {
		t.Fatalf("keys %+v", s)
	}
	if s.Endpoint != "vpn.example:51820" || s.Keepalive != 25 {
		t.Fatalf("peer %+v", s)
	}
	if len(s.Addresses) != 1 || s.Addresses[0] != "10.0.0.2/32" {
		t.Fatalf("addr %+v", s.Addresses)
	}
	if len(s.DNS) != 2 || len(s.AllowedIPs) != 2 {
		t.Fatalf("lists dns=%v ips=%v", s.DNS, s.AllowedIPs)
	}
}

func TestParseWireGuardConfRejectsEmpty(t *testing.T) {
	if _, err := ParseWireGuardConf("hello"); err == nil {
		t.Fatal("expected error")
	}
}

func TestFormatRoundTrip(t *testing.T) {
	s, err := ParseWireGuardConf(sampleWG)
	if err != nil {
		t.Fatal(err)
	}
	s.ConfigText = ""
	out := FormatWireGuardConf(s)
	again, err := ParseWireGuardConf(out)
	if err != nil {
		t.Fatal(err)
	}
	if again.PrivateKey != s.PrivateKey || again.Endpoint != s.Endpoint || again.Keepalive != s.Keepalive {
		t.Fatalf("round trip %+v vs %+v", again, s)
	}
}

func TestParseVPNFormPaste(t *testing.T) {
	got := ParseVPNForm("wireguard", "", sampleWG, models.VPNSettings{})
	if got.PrivateKey != "privtest" || got.Endpoint != "vpn.example:51820" {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(got.ConfigText, "PrivateKey") {
		t.Fatalf("keep paste: %q", got.ConfigText)
	}
}

func TestParseVPNFormKeepsExistingOnEmptyPaste(t *testing.T) {
	old := models.VPNSettings{Provider: "wireguard", PrivateKey: "keep", Endpoint: "old:1", ConfigName: "AVB"}
	got := ParseVPNForm("wireguard", "", "  ", old)
	if got.PrivateKey != "keep" || got.Endpoint != "old:1" || got.ConfigName != "AVB" {
		t.Fatalf("should keep existing %+v", got)
	}
}

func TestParseVPNFormGenericTunnelName(t *testing.T) {
	conf := "# Name: Devolutions\n" + sampleWG
	got := ParseVPNForm("wireguard", "", conf, models.VPNSettings{})
	if got.ConfigName != "VPN" {
		t.Fatalf("config name %q", got.ConfigName)
	}
}
