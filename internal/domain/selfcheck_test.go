package domain

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestSelfCheckWithdrawsAndRestoresWithHysteresis(t *testing.T) {
	var healthy bool
	var withdrawals, restores int
	check := &SelfCheck{
		Check: func(context.Context) error {
			if healthy {
				return nil
			}
			return errors.New("down")
		},
		Withdraw:     func(context.Context) error { withdrawals++; return nil },
		Restore:      func(context.Context) error { restores++; return nil },
		FailAfter:    3,
		RecoverAfter: 2,
		Logf:         func(string, ...any) {},
	}
	steps := []struct {
		healthy, withdrawn bool
	}{
		{false, false}, {false, false}, {false, true}, // withdrawn on the third failure
		{false, true},
		{true, true}, {true, false}, // restored on the second success
		{false, false}, {true, false}, {false, false}, {false, false}, // a success resets the count
		{false, true},
	}
	for i, step := range steps {
		healthy = step.healthy
		if got := check.Step(context.Background()); got != step.withdrawn {
			t.Fatalf("step %d: withdrawn = %v, want %v", i, got, step.withdrawn)
		}
	}
	if withdrawals != 2 || restores != 1 {
		t.Fatalf("withdrawals = %d, restores = %d", withdrawals, restores)
	}
}

func TestSelfCheckKeepsTryingWhenWithdrawFails(t *testing.T) {
	attempts := 0
	check := &SelfCheck{
		Check:     func(context.Context) error { return errors.New("down") },
		Withdraw:  func(context.Context) error { attempts++; return errors.New("control unreachable") },
		Restore:   func(context.Context) error { return nil },
		FailAfter: 1,
		Logf:      func(string, ...any) {},
	}
	for i := 0; i < 3; i++ {
		if check.Step(context.Background()) {
			t.Fatal("reported withdrawn although withdrawing failed")
		}
	}
	if attempts != 3 {
		t.Fatalf("withdraw attempts = %d", attempts)
	}
}

func TestResolverCheck(t *testing.T) {
	healthy := newFakeDNS(t, answer("", 0))         // NXDOMAIN counts as working
	failing := newFakeDNS(t, answer("servfail", 0)) // SERVFAIL does not
	silentServer := newFakeDNS(t, silent)
	for _, test := range []struct {
		server *fakeDNS
		ok     bool
	}{{healthy, true}, {failing, false}, {silentServer, false}} {
		address := test.server.addr()
		check := ResolverCheck(func(context.Context) (string, error) { return address, nil }, nil, ".")
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		err := check(ctx)
		cancel()
		if (err == nil) != test.ok {
			t.Fatalf("resolver check against %s: %v, want ok = %v", address, err, test.ok)
		}
	}
}

func TestDialBackendTriesEveryAddress(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			conn.Close()
		}
	}()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	var tried []string
	dialer := net.Dialer{}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		tried = append(tried, address)
		if len(tried) == 1 {
			return nil, errors.New("connection refused")
		}
		return dialer.DialContext(ctx, network, address)
	}
	conn, err := dialBackend(context.Background(), []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.1")}, port, dial)
	if err != nil {
		t.Fatalf("second address not tried: %v (tried %v)", err, tried)
	}
	conn.Close()
	if len(tried) != 2 {
		t.Fatalf("tried %v", tried)
	}
	if _, err := dialBackend(context.Background(), []netip.Addr{netip.MustParseAddr("192.0.2.1")}, port, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("refused")
	}); err == nil {
		t.Fatal("all addresses failing gave no error")
	}
}
