package probe

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

func NormalizeInput(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, errors.New("empty input")
	}

	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, fmt.Errorf("parse url: %w", err)
	}
	if u.Scheme != "https" {
		return Target{}, errors.New("only https URLs are allowed")
	}
	if u.User != nil {
		return Target{}, errors.New("userinfo is not allowed")
	}
	if u.Fragment != "" {
		return Target{}, errors.New("fragments are not allowed")
	}
	if u.Host == "" {
		return Target{}, errors.New("missing host")
	}

	host := u.Hostname()
	if host == "" {
		return Target{}, errors.New("missing host")
	}

	if ip := net.ParseIP(host); ip != nil {
		return Target{}, errors.New("please enter a hostname rather than an IP address")
	}

	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return Target{}, fmt.Errorf("convert host to ASCII: %w", err)
	}
	ascii = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ascii)), ".")
	if ascii == "" {
		return Target{}, errors.New("missing host")
	}
	// Re-check after IDNA mapping and trailing-dot removal: "127.0.0.1." or
	// full-width digits pass the first net.ParseIP check but normalize to an
	// address literal, which the resolver then returns without a DNS query.
	if looksLikeIPAddress(ascii) {
		return Target{}, errors.New("please enter a hostname rather than an IP address")
	}
	if isDangerousHostname(ascii) {
		return Target{}, errors.New("host is blocked by safety policy")
	}
	if !strings.Contains(ascii, ".") {
		return Target{}, errors.New("host must be a public domain name")
	}

	port := u.Port()
	if port == "" {
		port = "443"
	}
	if _, err := strconv.Atoi(port); err != nil {
		return Target{}, errors.New("invalid port")
	}
	if port != "443" {
		return Target{}, errors.New("only port 443 is allowed")
	}

	normalized := "https://" + net.JoinHostPort(ascii, port)
	return Target{
		Normalized: normalized,
		Host:       ascii,
		Port:       port,
		SNI:        ascii,
	}, nil
}

// looksLikeIPAddress reports whether a normalized ASCII host is an IP address
// literal, or a name whose top-level label is all digits. This checker accepts
// public-domain hostnames only, so it rejects numeric top-level labels; RFC
// 3696 section 2 recommends checking that such labels are not all-numeric.
// This also avoids resolver-dependent handling of shorthand forms such as
// "127.1".
func looksLikeIPAddress(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if net.ParseIP(host) != nil {
		return true
	}
	last := host[strings.LastIndex(host, ".")+1:]
	if last == "" {
		return false
	}
	for _, r := range last {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isDangerousHostname(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || host == "localhost.localdomain" {
		return true
	}
	return strings.HasSuffix(host, ".localhost")
}
