package domain

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// SelfCheck watches whether this egress can serve, and withdraws its
// advertised routes on sustained failure so the control plane fails over to
// another egress. The check covers backend DNS, not the DNS nodes: if every
// DNS node were down, every egress would fail such a check and withdraw.
//
// Hysteresis: routes are withdrawn after FailAfter consecutive failures and
// restored after RecoverAfter consecutive successes.
type SelfCheck struct {
	Check        func(context.Context) error
	Withdraw     func(context.Context) error
	Restore      func(context.Context) error
	Interval     time.Duration // default 10s
	FailAfter    int           // default 3
	RecoverAfter int           // default 6
	Logf         func(string, ...any)

	failures, successes int
	withdrawn           bool
}

func (c *SelfCheck) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// Run checks every Interval until ctx ends.
func (c *SelfCheck) Run(ctx context.Context) {
	ticker := time.NewTicker(durationOr(c.Interval, 10*time.Second))
	defer ticker.Stop()
	for {
		c.Step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Step runs one check and withdraws or restores routes as needed. It reports
// whether routes are currently withdrawn.
func (c *SelfCheck) Step(ctx context.Context) bool {
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := c.Check(checkCtx)
	cancel()
	failAfter, recoverAfter := c.FailAfter, c.RecoverAfter
	if failAfter <= 0 {
		failAfter = 3
	}
	if recoverAfter <= 0 {
		recoverAfter = 6
	}
	if err != nil {
		c.failures++
		c.successes = 0
		if !c.withdrawn && c.failures >= failAfter {
			if werr := c.Withdraw(ctx); werr != nil {
				c.logf("domain-gateway: self-check failing (%v) but withdrawing routes failed: %v", err, werr)
				return false
			}
			c.withdrawn = true
			c.logf("domain-gateway: self-check failed %d times (%v); withdrew advertised routes", c.failures, err)
		}
		return c.withdrawn
	}
	c.successes++
	c.failures = 0
	if c.withdrawn && c.successes >= recoverAfter {
		if rerr := c.Restore(ctx); rerr != nil {
			c.logf("domain-gateway: self-check passing but restoring routes failed: %v", rerr)
			return true
		}
		c.withdrawn = false
		c.logf("domain-gateway: self-check passed %d times; restored advertised routes", c.successes)
	}
	return c.withdrawn
}

// ResolverCheck asks resolver for name's NS records. Any NOERROR or NXDOMAIN
// reply means it can resolve; no reply, SERVFAIL or REFUSED is a failure.
func ResolverCheck(resolver func(context.Context) (string, error), dial ResolverDial, name string) func(context.Context) error {
	if name == "" {
		name = "."
	}
	if dial == nil {
		dialer := net.Dialer{}
		dial = dialer.DialContext
	}
	return func(ctx context.Context) error {
		address, err := resolver(ctx)
		if err != nil {
			return err
		}
		qname, err := dnsmessage.NewName(dnsName(name))
		if err != nil {
			return err
		}
		var idBytes [2]byte
		_, _ = rand.Read(idBytes[:])
		id := binary.BigEndian.Uint16(idBytes[:])
		query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: qname, Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}}}).Pack()
		if err != nil {
			return err
		}
		conn, err := dial(ctx, "udp", address)
		if err != nil {
			return err
		}
		defer conn.Close()
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		if _, err := conn.Write(query); err != nil {
			return err
		}
		buffer := make([]byte, 1500)
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				return fmt.Errorf("backend resolver %s: %w", address, err)
			}
			var parser dnsmessage.Parser
			header, err := parser.Start(buffer[:n])
			if err != nil || header.ID != id || !header.Response {
				continue
			}
			switch header.RCode {
			case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
				return nil
			}
			return errors.New("backend resolver " + address + " answered " + header.RCode.String())
		}
	}
}

func dnsName(name string) string {
	if name == "." || len(name) > 0 && name[len(name)-1] == '.' {
		return name
	}
	return name + "."
}
