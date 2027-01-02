package dnsudp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"golang.org/x/net/dns/dnsmessage"
)

func TestRespondOutcomes(t *testing.T) {
	server := Server{Decide: func(_ context.Context, _ netip.Addr, question Question) Decision {
		switch question.Name {
		case "synth.example":
			return Decision{Outcome: Address, Address: netip.MustParseAddr("10.254.0.1")}
		case "ptr.example":
			return Decision{Outcome: PTR, PTRName: "app.example.com"}
		case "tag.example":
			return Decision{Outcome: Address, Address: netip.MustParseAddr("100.64.0.1")}
		case "ordinary.example":
			return Decision{Outcome: Passthrough}
		case "nodata.example":
			return Decision{Outcome: NoData}
		default:
			return Decision{Outcome: Unavailable}
		}
	}}
	source := &net.UDPAddr{IP: net.ParseIP("100.64.0.2"), Port: 53}
	for _, test := range []struct {
		name       string
		question   string
		typeCode   uint16
		answers    uint16
		serverFail bool
		forward    bool
		contains   string
	}{
		{name: "synthesized A", question: "synth.example", typeCode: TypeA, answers: 1},
		{name: "synthesized AAAA is NODATA", question: "synth.example", typeCode: TypeAAAA, answers: 0},
		{name: "PTR", question: "ptr.example", typeCode: TypePTR, answers: 1, contains: "app"},
		{name: "tag", question: "tag.example", typeCode: TypeA, answers: 1},
		{name: "passthrough", question: "ordinary.example", typeCode: TypeA, forward: true},
		{name: "unavailable", question: "down.example", typeCode: TypeA, serverFail: true},
		{name: "no data for AAAA", question: "nodata.example", typeCode: TypeAAAA, answers: 0},
		{name: "no data for MX", question: "nodata.example", typeCode: 15, answers: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			response, forward := server.Respond(context.Background(), query(test.question, test.typeCode), source)
			if forward != test.forward {
				t.Fatalf("forward = %v, want %v", forward, test.forward)
			}
			if test.forward {
				if response != nil {
					t.Fatalf("passthrough response = %x, want nil", response)
				}
				return
			}
			if got := binary.BigEndian.Uint16(response[6:8]); got != test.answers {
				t.Fatalf("answers = %d, want %d", got, test.answers)
			}
			if got := binary.BigEndian.Uint16(response[2:4])&0xf == 2; got != test.serverFail {
				t.Fatalf("SERVFAIL = %v, want %v", got, test.serverFail)
			}
			if test.contains != "" && !contains(response, []byte(test.contains)) {
				t.Fatalf("response %x does not contain %q", response, test.contains)
			}
		})
	}
}

func TestReverseIPv4(t *testing.T) {
	got, ok := ReverseIPv4("1.0.254.10.in-addr.arpa")
	if !ok || got != netip.MustParseAddr("10.254.0.1") {
		t.Fatalf("ReverseIPv4 = %v, %v", got, ok)
	}
}

func query(name string, typeCode uint16) []byte {
	request := make([]byte, 12)
	binary.BigEndian.PutUint16(request[:2], 123)
	binary.BigEndian.PutUint16(request[4:6], 1)
	for _, label := range split(name) {
		request = append(request, byte(len(label)))
		request = append(request, label...)
	}
	request = append(request, 0, 0, byte(typeCode), 0, 1)
	return request
}

func split(name string) [][]byte {
	var labels [][]byte
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			labels = append(labels, []byte(name[start:i]))
			start = i + 1
		}
	}
	return labels
}

func contains(haystack, needle []byte) bool {
	for i := range haystack {
		if len(haystack)-i >= len(needle) && string(haystack[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}

func TestRespondToEDNSQueryIsWellFormed(t *testing.T) {
	source := &net.UDPAddr{IP: net.ParseIP("100.64.0.2"), Port: 53}
	for _, test := range []struct {
		name     string
		decision Decision
		typeCode dnsmessage.Type
		answers  int
	}{
		{"address", Decision{Outcome: Address, Address: netip.MustParseAddr("10.254.0.1")}, dnsmessage.TypeA, 1},
		{"NODATA", Decision{Outcome: Address}, dnsmessage.TypeAAAA, 0},
		{"PTR", Decision{Outcome: PTR, PTRName: "app.example.com"}, dnsmessage.TypePTR, 1},
		{"SERVFAIL", Decision{Outcome: Unavailable}, dnsmessage.TypeA, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := Server{Decide: func(context.Context, netip.Addr, Question) Decision { return test.decision }}
			response, _ := server.Respond(context.Background(), ednsQuery(t, test.typeCode), source)
			var message dnsmessage.Message
			if err := message.Unpack(response); err != nil {
				t.Fatalf("malformed response %x: %v", response, err)
			}
			if len(message.Answers) != test.answers || len(message.Additionals) != 0 {
				t.Fatalf("answers/additionals = %d/%d", len(message.Answers), len(message.Additionals))
			}
		})
	}
}

func TestPassthroughClientIdentity(t *testing.T) {
	for _, proxied := range []bool{false, true} {
		upstream, listener, client := listenUDP(t), listenUDP(t), listenUDP(t)
		server := Server{
			Decide:        func(context.Context, netip.Addr, Question) Decision { return Decision{Outcome: Passthrough} },
			Upstream:      upstream.LocalAddr().(*net.UDPAddr),
			ProxyProtocol: proxied,
		}
		go server.Serve(context.Background(), listener)
		request := ednsQuery(t, dnsmessage.TypeA)
		if _, err := client.WriteTo(request, listener.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		n, gateway, err := upstream.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		var want []byte
		if proxied {
			if want, err = proxyproto.HeaderProxyFromAddrs(2, client.LocalAddr(), listener.LocalAddr()).Format(); err != nil {
				t.Fatal(err)
			}
		}
		if want = append(want, request...); string(buf[:n]) != string(want) {
			t.Fatalf("proxied=%v: upstream received %x, want %x", proxied, buf[:n], want)
		}
		if _, err := upstream.WriteTo([]byte("reply"), gateway); err != nil {
			t.Fatal(err)
		}
		if n, _, err = client.ReadFrom(buf); err != nil || string(buf[:n]) != "reply" {
			t.Fatalf("client received %q, %v", buf[:n], err)
		}
	}
}

func TestProxyHeaderKeepsClientOnWildcardListener(t *testing.T) {
	encoded, err := proxyHeader(&net.UDPAddr{IP: net.ParseIP("100.64.1.2"), Port: 4242}, &net.UDPAddr{IP: net.IPv6unspecified, Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	header, err := proxyproto.Read(bufio.NewReader(bytes.NewReader(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	if got := header.SourceAddr.String(); !header.Command.IsProxy() || got != "100.64.1.2:4242" {
		t.Fatalf("command/source = %v/%s", header.Command, got)
	}
}

func listenUDP(t *testing.T) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	return conn
}

func ednsQuery(t *testing.T, typeCode dnsmessage.Type) []byte {
	t.Helper()
	var option dnsmessage.ResourceHeader
	if err := option.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		t.Fatal(err)
	}
	message := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName("app.example.com."), Type: typeCode, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: option, Body: &dnsmessage.OPTResource{}}},
	}
	packed, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

func TestSyntheticAnswersUseShortTTL(t *testing.T) {
	server := Server{Decide: func(_ context.Context, _ netip.Addr, question Question) Decision {
		if question.Type == TypePTR {
			return Decision{Outcome: PTR, PTRName: "app.example.com"}
		}
		return Decision{Outcome: Address, Address: netip.MustParseAddr("198.18.0.7")}
	}}
	source := &net.UDPAddr{IP: net.ParseIP("100.64.0.2"), Port: 53}
	for _, typeCode := range []uint16{TypeA, TypePTR} {
		response, _ := server.Respond(context.Background(), query("x.example", typeCode), source)
		var message dnsmessage.Message
		if err := message.Unpack(response); err != nil || len(message.Answers) != 1 {
			t.Fatalf("type %d: %v, %d answers", typeCode, err, len(message.Answers))
		}
		if ttl := message.Answers[0].Header.TTL; ttl != 60 {
			t.Fatalf("type %d TTL = %d, want 60", typeCode, ttl)
		}
	}
}

func TestQuestionCarriesClientSubnet(t *testing.T) {
	name := dnsmessage.MustNewName("7.0.18.198.in-addr.arpa.")
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		t.Fatal(err)
	}
	data := []byte{0, 1, 32, 0, 100, 64, 0, 2}
	message := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 8, Data: data}}}}}}
	packed, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	question, _, ok := parseQuestion(packed)
	if !ok || question.ClientSubnet.String() != "100.64.0.2/32" {
		t.Fatalf("question = %+v, %v", question, ok)
	}
	plain, _, _ := parseQuestion(query("x.example", TypeA))
	if plain.ClientSubnet.IsValid() {
		t.Fatal("a plain query reported a client subnet")
	}
}
