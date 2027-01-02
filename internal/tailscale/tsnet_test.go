package tailscale

import (
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

func TestTakeAuthKeyHidesEnvironmentFromTSNet(t *testing.T) {
	for _, test := range []struct{ configured, want string }{{"", "from-env"}, {"from-config", "from-config"}} {
		t.Setenv("TS_AUTHKEY", "from-env")
		t.Setenv("TS_AUTH_KEY", "legacy-env")
		if got := takeAuthKey(test.configured); got != test.want {
			t.Fatalf("takeAuthKey(%q) = %q, want %q", test.configured, got, test.want)
		}
		if os.Getenv("TS_AUTHKEY") != "" || os.Getenv("TS_AUTH_KEY") != "" {
			t.Fatal("auth key remains visible to tsnet")
		}
	}
}

func TestHasPersistedLogin(t *testing.T) {
	for _, test := range []struct {
		name  string
		prefs *ipn.Prefs
		want  bool
	}{
		{"no state", nil, false},
		{"no node key", &ipn.Prefs{Persist: &persist.Persist{}}, false},
		{"logged out", &ipn.Prefs{LoggedOut: true, Persist: &persist.Persist{PrivateNodeKey: key.NewNode()}}, false},
		{"logged in", &ipn.Prefs{Persist: &persist.Persist{PrivateNodeKey: key.NewNode()}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if test.prefs != nil {
				state, err := store.NewFileStore(t.Logf, filepath.Join(dir, "tailscaled.state"))
				if err != nil {
					t.Fatal(err)
				}
				if err := state.WriteState(ipn.CurrentProfileStateKey, []byte("profile-test")); err != nil {
					t.Fatal(err)
				}
				if err := state.WriteState("profile-test", test.prefs.ToBytes()); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := hasPersistedLogin(dir); err != nil || got != test.want {
				t.Fatalf("hasPersistedLogin = %v, %v; want %v", got, err, test.want)
			}
		})
	}
}

func TestNewTSNetUsesNestedConfiguration(t *testing.T) {
	dir := t.TempDir()
	server, err := newTSNet(TSNetOptions{
		Dir:        dir,
		Hostname:   "domain-dns",
		AuthKey:    "tskey-auth-test",
		ControlURL: "https://headscale.example.test",
		Tags:       []string{"tag:dns"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if server.Dir != dir || server.Hostname != "domain-dns" || server.AuthKey != "tskey-auth-test" || server.ControlURL != "https://headscale.example.test" || server.AdvertiseTags != nil {
		t.Fatalf("server = %+v", server)
	}
}

func TestAuthKeyDoesNotAdvertiseTags(t *testing.T) {
	server, err := newTSNet(TSNetOptions{Dir: t.TempDir(), AuthKey: "tskey-auth-test", Tags: []string{"tag:dns"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(server.AdvertiseTags) != 0 {
		t.Fatalf("auth-key node must not request tags: %v", server.AdvertiseTags)
	}
}
