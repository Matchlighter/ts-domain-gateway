package main

import (
	"context"
	"testing"
)

func TestOpenPlatformKeepsSelectedTailscaledAdapter(t *testing.T) {
	overlay, err := openPlatform(context.Background(), config{TailscaledSocket: t.TempDir() + "/missing.sock"}, "tailscaled", "egress")
	if err != nil {
		t.Fatal(err)
	}
	if overlay.Net.Userspace() {
		t.Fatal("tailscaled selection constructed a tsnet fallback")
	}
	if overlay.NodeConfigErr == nil {
		t.Fatal("tailscaled selection unexpectedly reached a missing daemon")
	}
}
