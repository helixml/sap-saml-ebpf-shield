package shield

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

var (
	explicitHTTPMethods = []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS "}
	expandHTTPMethods   = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
)

// ParseHTTPRuleSpec parses a CLI --rule expression of the form:
//   - "8000:POST /sap/saml2/sp/acs/001" (explicit port + method + path)
//   - "8000:/sap/saml2/"                (explicit port + method-agnostic path)
//   - "0:POST /sap/saml2/sp/acs/001"    (wildcard port 0 + method + path)
//   - "POST /sap/saml2/sp/acs/001"      (wildcard port 0 + method + path)
//   - "/sap/saml2/"                     (wildcard port 0 + method-agnostic path)
//
// Method-agnostic paths expand across GET, POST, PUT, PATCH, and DELETE.
// Port 22 is always rejected to protect SSH management access.
func ParseHTTPRuleSpec(raw string) ([]HTTPKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty rule")
	}

	var port uint16
	rest := s

	// Optional leading "<PORT>:" prefix when everything before ':' is numeric.
	if colon := strings.IndexByte(s, ':'); colon > 0 {
		prefix := s[:colon]
		allDigits := true
		for i := 0; i < len(prefix); i++ {
			if prefix[i] < '0' || prefix[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			n, err := strconv.Atoi(prefix)
			if err != nil || n < 0 || n > 65535 {
				return nil, fmt.Errorf("invalid port %q in rule %q (must be 0..65535)", prefix, raw)
			}
			if n == 22 {
				return nil, fmt.Errorf("rule %q rejected: TCP port 22 (SSH) is protected by anti-lockout invariant", raw)
			}
			port = uint16(n)
			rest = strings.TrimSpace(s[colon+1:])
		}
	}

	if rest == "" {
		return nil, fmt.Errorf("rule %q missing HTTP method/path", raw)
	}

	var prefixes []string
	matchedMethod := false
	for _, m := range explicitHTTPMethods {
		if strings.HasPrefix(rest, m) {
			pathPart := strings.TrimSpace(strings.TrimPrefix(rest, m))
			if !strings.HasPrefix(pathPart, "/") {
				return nil, fmt.Errorf("rule %q: path %q must start with '/'", raw, pathPart)
			}
			prefixes = append(prefixes, m+pathPart)
			matchedMethod = true
			break
		}
	}

	if !matchedMethod {
		if !strings.HasPrefix(rest, "/") {
			return nil, fmt.Errorf("rule %q: must start with an HTTP method or '/'", raw)
		}
		for _, m := range expandHTTPMethods {
			prefixes = append(prefixes, m+" "+rest)
		}
	}

	keys := make([]HTTPKey, 0, len(prefixes))
	seen := make(map[string]bool, len(prefixes))
	for _, p := range prefixes {
		if len(p) > HTTPMaxPrefixBytes {
			return nil, fmt.Errorf("rule %q: prefix %q is %d bytes, max is %d", raw, p, len(p), HTTPMaxPrefixBytes)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		keys = append(keys, HTTPKey{Port: port, Prefix: p})
	}
	return keys, nil
}

// ParseDenyCIDR parses an IPv4 CIDR (or single IPv4 address, treated as /32).
func ParseDenyCIDR(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("empty CIDR")
	}
	if !strings.Contains(s, "/") {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid IPv4 address %q: %w", raw, err)
		}
		if !addr.Is4() {
			return netip.Prefix{}, fmt.Errorf("only IPv4 CIDRs are supported in cgroup/connect4: %q", raw)
		}
		return netip.PrefixFrom(addr, 32), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	if !p.Addr().Unmap().Is4() {
		return netip.Prefix{}, fmt.Errorf("only IPv4 CIDRs are supported in cgroup/connect4: %q", raw)
	}
	return p.Masked(), nil
}
