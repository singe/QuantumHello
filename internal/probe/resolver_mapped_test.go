package probe

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestBlockedAddrIPv4Mapped covers QH-001: IPv4-mapped IPv6 forms of blocked
// IPv4 addresses must be classified exactly like the IPv4 address itself.
func TestBlockedAddrIPv4Mapped(t *testing.T) {
	for _, c := range []string{"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:172.16.0.1", "::ffff:192.168.1.1", "::ffff:169.254.1.1", "::ffff:169.254.169.254", "::ffff:100.64.0.1", "::ffff:0.0.0.0", "::ffff:224.0.0.1"} {
		addr := netip.MustParseAddr(c)
		if !isBlockedAddr(addr) {
			t.Errorf("%s should be blocked", c)
		}
	}
	// A 16-byte slice is what net.Resolver returns for IPv4 literals.
	addr, _ := netip.AddrFromSlice(net.ParseIP("127.0.0.1"))
	if !isBlockedAddr(addr) {
		t.Errorf("16-byte form of 127.0.0.1 (%s) should be blocked", addr)
	}
}

// TestResolvePublicIPsRejectsMappedAAAA drives ResolvePublicIPs through a
// loopback DNS stub whose AAAA answer is ::ffff:127.0.0.1. Nothing is dialled;
// the stub is the only peer and only the classification is asserted.
func TestResolvePublicIPsRejectsMappedAAAA(t *testing.T) {
	stubLoopbackDNS(t, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, warnings, err := ResolvePublicIPs(ctx, "mapped-target.invalid", 4)
	if err == nil || !strings.Contains(err.Error(), "all resolved addresses were blocked") {
		t.Fatalf("expected every address to be blocked, got ips=%v warnings=%v err=%v", ips, warnings, err)
	}
	if len(ips) != 0 {
		t.Fatalf("expected no usable addresses, got %v", ips)
	}
}

// TestResolvePublicIPsUnmapsAnswers checks that an allowed IPv4 address
// returned in mapped form is handed on as a plain IPv4 address, so the probe
// reports and dials the right address family. 11.0.0.1 is a synthetic value
// that is never dialled.
func TestResolvePublicIPsUnmapsAnswers(t *testing.T) {
	stubLoopbackDNS(t, nil, []netip.Addr{netip.MustParseAddr("::ffff:11.0.0.1")})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, _, err := ResolvePublicIPs(ctx, "mapped-public.invalid", 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || !ips[0].Is4() || ips[0].String() != "11.0.0.1" {
		t.Fatalf("expected unmapped IPv4 address, got %v", ips)
	}
}

// stubLoopbackDNS starts a UDP DNS responder on 127.0.0.1 that answers every
// A/AAAA question with the supplied synthetic records and points
// net.DefaultResolver at it for the duration of the test. It never forwards.
func stubLoopbackDNS(t *testing.T, a, aaaa []netip.Addr) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionAvailable: true})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
			switch q.Type {
			case dnsmessage.TypeA:
				for _, ip := range a {
					_ = b.AResource(rh, dnsmessage.AResource{A: ip.As4()})
				}
			case dnsmessage.TypeAAAA:
				for _, ip := range aaaa {
					_ = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: ip.As16()})
				}
			}
			out, err := b.Finish()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(out, from)
		}
	}()
	stubAddr := pc.LocalAddr().String()
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Second}
			return d.DialContext(ctx, "udp", stubAddr)
		},
	}
	t.Cleanup(func() {
		net.DefaultResolver = previous
		_ = pc.Close()
	})
}
