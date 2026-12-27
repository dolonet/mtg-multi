package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dolonet/mtg-multi/mtglib"
)

func TestDoctorConfigOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.toml")
	d := Doctor{ConfigPath: path, ConfigOnly: true}
	if d.Run(nil, "test") == nil {
		t.Fatal("accepted a missing file")
	}
	raw := "bind-to = \"127.0.0.1:443\"\n[secrets]\n\"user.one\" = \"" + mtglib.GenerateSecret("example.test").Hex() + "\"\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Run(nil, "test"); err != nil {
		t.Fatal("rejected named secret")
	}
	if err := os.WriteFile(path, []byte("proxies = []\n"+raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Run(nil, "test"); err == nil || !strings.Contains(err.Error(), "[network]") {
		t.Error("missing hint for proxies outside [network]")
	}
}
