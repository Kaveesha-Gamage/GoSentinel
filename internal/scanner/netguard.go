package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// ErrBlockedAddress is returned when a target or redirect resolves to a
// private, loopback, link-local, or otherwise restricted IP address while
// AllowPrivate is false.
var ErrBlockedAddress = errors.New("address blocked by private-network safety policy")

// restrictedPrefixes holds IP ranges that GoSentinel refuses to connect to by
// default to protect against unintended access to internal or local services.
var restrictedPrefixes = mustParsePrefixes(
	"0.0.0.0/8",      // "This host on this network" (RFC 1122)
	"10.0.0.0/8",     // Private-Use (RFC 1918)
	"100.64.0.0/10",  // Shared Address Space / CGNAT (RFC 6598)
	"127.0.0.0/8",    // Loopback (RFC 1122)
	"169.254.0.0/16", // Link-Local / Cloud metadata (RFC 3927)
	"172.16.0.0/12",  // Private-Use (RFC 1918)
	"192.0.0.0/24",   // IETF Protocol Assignments
	"192.168.0.0/16", // Private-Use (RFC 1918)
	"198.18.0.0/15",  // Benchmarking (RFC 2544)
	"224.0.0.0/4",    // Multicast
	"240.0.0.0/4",    // Reserved
	"255.255.255.255/32",
	"::/128",    // Unspecified
	"::1/128",   // IPv6 Loopback
	"fc00::/7",  // IPv6 Unique Local (RFC 4193)
	"fe80::/10", // IPv6 Link-Local
	"ff00::/8",  // IPv6 Multicast
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(c))
	}
	return prefixes
}

// IsBlockedIP reports whether ip belongs to a loopback, private, link-local,
// multicast, unspecified, or reserved range.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	// Unmap converts IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) back to
	// plain IPv4 so they cannot bypass IPv4 block rules.
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, prefix := range restrictedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ResolveAndCheck resolves host (or parses it directly if it is an IP literal)
// and rejects restricted IP addresses when allowPrivate is false.
func ResolveAndCheck(ctx context.Context, host string, allowPrivate bool) ([]net.IP, error) {
	if host == "" {
		return nil, errors.New("empty host")
	}

	if ip := net.ParseIP(host); ip != nil {
		if !allowPrivate && IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: %s (pass --allow-private for authorized local/lab targets)", ErrBlockedAddress, ip.String())
		}
		return []net.IP{ip}, nil
	}

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("DNS lookup failed for %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses found for %q", host)
	}

	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if !allowPrivate && IsBlockedIP(a.IP) {
			return nil, fmt.Errorf("%w: %q resolved to %s (pass --allow-private for authorized local/lab targets)", ErrBlockedAddress, host, a.IP.String())
		}
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// SafeDialContext returns a dial function that validates the resolved IP at
// connection time (mitigating DNS rebinding) before opening the TCP socket.
func SafeDialContext(timeout time.Duration, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}

		ips, err := ResolveAndCheck(ctx, host, allowPrivate)
		if err != nil {
			return nil, err
		}

		// Dial the already-validated IP directly so the OS does not re-resolve
		// DNS to a different address between validation and connect.
		var lastErr error
		for _, ip := range ips {
			target := net.JoinHostPort(ip.String(), port)
			conn, err := dialer.DialContext(ctx, network, target)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("could not connect to %s", addr)
		}
		return nil, lastErr
	}
}
