package probe

import "testing"

// TestNormalizeInputRejectsDisguisedIPLiterals covers QH-002: address
// literals that only become recognisable after IDNA mapping or trailing-dot
// removal must be rejected like plain literals. NormalizeInput is pure and
// performs no DNS lookups.
func TestNormalizeInputRejectsDisguisedIPLiterals(t *testing.T) {
	for _, in := range []string{
		"127.0.0.1.",
		"https://127.0.0.1.:443/",
		"10.0.0.1.",
		"169.254.169.254.",
		"0.0.0.0.",
		"127。0。0。1", // U+3002 ideographic full stop maps to "."
		"\uff11\uff12\uff17.\uff10.\uff10.\uff11", // full-width digits map to ASCII digits
		"127.1",       // numeric final label; may be treated as IPv4 shorthand
		"2130706433",  // rejected as a single-label host
		"0x7f000001",  // rejected as a single-label host, not parsed as an IP
		"0x7f.0.0.1",  // rejected by numeric-TLD policy, not parsed as an IP
		"example.123", // rejected by numeric-TLD policy
	} {
		if got, err := NormalizeInput(in); err == nil {
			t.Errorf("NormalizeInput(%q) accepted host %q; want rejection", in, got.Host)
		}
	}
	for _, in := range []string{"example.com", "example.com.", "ｅxample.com", "example.com\u3002", "a1.example.net", "123.example.org"} {
		if _, err := NormalizeInput(in); err != nil {
			t.Errorf("NormalizeInput(%q) rejected a valid hostname: %v", in, err)
		}
	}
}
