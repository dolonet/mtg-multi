package config_test

import (
	"os"
	"strings"
	"testing"

	"github.com/dolonet/mtg-multi/internal/config"
)

func TestCheckConfiguration(t *testing.T) {
	for _, file := range []string{"minimal.toml", "multi_bind.toml", "domain_fronting_ip.toml", "web.toml", "pending_handshakes.toml", "dc_pool.toml", "secured.toml"} {
		data, err := os.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if err := config.Check(data); err != nil {
			t.Errorf("%s: check failed", file)
		}
	}
}

func TestCheckUnknownOptions(t *testing.T) {
	data, err := os.ReadFile("testdata/minimal.toml")
	if err != nil {
		t.Fatal(err)
	}
	const misplaced = "proxies = [\"socks5://127.0.0.1:1080\"]\n"
	raw := append([]byte(misplaced), data...)
	conf, err := config.Parse(raw)
	if err != nil || conf.Validate() != nil || len(conf.Network.Proxies) != 0 {
		t.Fatal("ordinary configuration parsing should still ignore unknown fields")
	}
	if err := config.Check(raw); err == nil || !strings.Contains(err.Error(), "[network]") {
		t.Error("missing hint for a misplaced proxies field")
	}
	valid := append(data, []byte("\n[network]\n"+misplaced)...)
	if err := config.Check(valid); err != nil {
		t.Fatal("rejected proxies in [network]")
	}
}

func TestCheckDoesNotQuoteInput(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"# header\n  private_name = 1", "line 2, column 3"},
		{"[private_name]\nx = 1", "line 1, column 2"},
		{"[network]\nprivate_name = 2", "line 2, column 1"},
		{"debug = \"private_value\"", "line 1"},
		{"secret = \"private_value", "line 1"},
		{"bind-to = \"127.0.0.1:443\"\n[secrets]\nprivate_name = \"private_value\"", "invalid"},
		{"bind-to = \"127.0.0.1:443\"\n[network]\nproxies = [\"socks5://private_value@localhost:bad\"]", "invalid"},
		{"bind-to = \"127.0.0.1:443\"", "invalid"},
		{"bind-to = nan", "invalid"},
	} {
		err := config.Check([]byte(tc.input))
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private_") {
			t.Errorf("expected a safe diagnostic containing %q", tc.want)
		}
	}
}
