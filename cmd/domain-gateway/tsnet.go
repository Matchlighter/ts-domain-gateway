package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
	"tailscale.com/tsnet"
)

// openTSNet starts the embedded node and waits until it is running. tsnet sends
// any auth key it knows with every registration, and control may reject a stale
// key even for a registered node. A persisted login is therefore tried without
// the key, which is used only once control asks for a login.
func openTSNet(ctx context.Context, c config) (*tsnet.Server, error) {
	c.TSNet.AuthKey = takeAuthKey(c.TSNet.AuthKey)
	server, err := newTSNet(c)
	if err != nil {
		return nil, err
	}
	if c.TSNet.AuthKey != "" {
		persisted, err := hasPersistedLogin(c.TSNet.Dir)
		if err != nil {
			return nil, err
		}
		if persisted {
			server.AuthKey = ""
			loginRequired, err := waitForLogin(ctx, server)
			if err != nil {
				return nil, errors.Join(err, server.Close())
			}
			if loginRequired {
				log.Print("domain-gateway: persisted tsnet login was not accepted; retrying with the auth key")
				if err := server.Close(); err != nil {
					return nil, fmt.Errorf("closing tsnet before login: %w", err)
				}
				if server, err = newTSNet(c); err != nil {
					return nil, err
				}
			}
		}
	}
	if _, err := server.Up(ctx); err != nil {
		return nil, errors.Join(err, server.Close())
	}
	return server, nil
}

// takeAuthKey resolves the configured or environment auth key and removes it
// from the environment, where tsnet would otherwise find it by itself.
func takeAuthKey(configured string) string {
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY"} {
		if configured == "" {
			configured = os.Getenv(name)
		}
		os.Unsetenv(name)
	}
	return configured
}

func newTSNet(c config) (*tsnet.Server, error) {
	if c.TSNet.Dir == "" {
		return nil, fmt.Errorf("tsnet.dir is required for userspace mode")
	}
	advertiseTags := c.TSNet.Tags
	if c.TSNet.AuthKey != "" {
		// Headscale (correctly) takes tags from a tagged preauth key and
		// rejects a duplicate client-side request. This also prevents a local
		// process setting tags beyond those granted by its enrollment key.
		advertiseTags = nil
	}
	return &tsnet.Server{Dir: c.TSNet.Dir, Hostname: c.TSNet.Hostname, AuthKey: c.TSNet.AuthKey, ControlURL: c.TSNet.ControlURL, AdvertiseTags: advertiseTags}, nil
}

// hasPersistedLogin reports whether tsnet's state in dir holds a node key.
func hasPersistedLogin(dir string) (bool, error) {
	path := filepath.Join(dir, "tailscaled.state")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	state, err := store.NewFileStore(log.Printf, path)
	if err != nil {
		return false, fmt.Errorf("reading tsnet state: %w", err)
	}
	profile, err := state.ReadState(ipn.CurrentProfileStateKey)
	if errors.Is(err, ipn.ErrStateNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("reading tsnet profile: %w", err)
	}
	data, err := state.ReadState(ipn.StateKey(profile))
	if errors.Is(err, ipn.ErrStateNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("reading tsnet profile: %w", err)
	}
	prefs := ipn.NewPrefs()
	if err := ipn.PrefsFromBytes(data, prefs); err != nil {
		return false, fmt.Errorf("decoding tsnet profile: %w", err)
	}
	return !prefs.LoggedOut && prefs.Persist != nil && !prefs.Persist.PrivateNodeKey.IsZero(), nil
}

// waitForLogin starts server and reports whether control demands a login. It
// waits for the login URL because NeedsLogin also appears transiently while a
// valid login is being restored.
func waitForLogin(ctx context.Context, server *tsnet.Server) (bool, error) {
	client, err := server.LocalClient()
	if err != nil {
		return false, err
	}
	watcher, err := client.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return false, err
	}
	defer watcher.Close()
	for {
		notify, err := watcher.Next()
		if err != nil {
			return false, err
		}
		if notify.ErrMessage != nil {
			return false, fmt.Errorf("tsnet backend: %s", *notify.ErrMessage)
		}
		if notify.BrowseToURL != nil && *notify.BrowseToURL != "" {
			return true, nil
		}
		if notify.State != nil && *notify.State == ipn.Running {
			return false, nil
		}
	}
}
