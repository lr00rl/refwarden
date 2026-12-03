package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrBlockedScheme is returned when an outbound URL uses an unsupported scheme.
	ErrBlockedScheme = errors.New("outbound URL must use https")
	// ErrBlockedAddress is returned when an outbound target resolves to a non-public address.
	ErrBlockedAddress = errors.New("outbound target resolves to blocked non-public address")
)

var extraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
	netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local / cloud metadata
	netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
	netip.MustParsePrefix("fc00::/7"),        // IPv6 unique local
	netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation
}

// IsPublicIP reports whether ip is a globally routable unicast address.
func IsPublicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range extraBlockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// ValidateURL parses raw and checks its scheme and literal IP host.
// When allowPrivate is false, only https URLs pointing to public hosts are allowed.
func ValidateURL(raw string, allowPrivate bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if !allowPrivate && scheme != "https" {
		return nil, fmt.Errorf("%w: got %q", ErrBlockedScheme, u.Scheme)
	}
	if allowPrivate && scheme != "https" && scheme != "http" {
		return nil, fmt.Errorf("%w: got %q", ErrBlockedScheme, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("URL has no host")
	}
	if !allowPrivate {
		lower := strings.ToLower(host)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
			return nil, fmt.Errorf("%w: host %q", ErrBlockedAddress, host)
		}
		if ip := net.ParseIP(host); ip != nil && !IsPublicIP(ip) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, ip.String())
		}
	}
	return u, nil
}

// ValidateHost resolves host and verifies every returned IP is public when allowPrivate is false.
func ValidateHost(ctx context.Context, host string, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if !IsPublicIP(ip) {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, ip.String())
		}
		return nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return fmt.Errorf("resolve host %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("resolve host %q: no addresses", host)
	}
	for _, a := range addrs {
		if !IsPublicIP(a.IP) {
			return fmt.Errorf("%w: %s -> %s", ErrBlockedAddress, host, a.IP.String())
		}
	}
	return nil
}

// SafeDialContext resolves the host, rejects any non-public IP when allowPrivate is false,
// and dials the validated IP directly to prevent DNS rebinding.
func SafeDialContext(allowPrivate bool, dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if allowPrivate {
			return dialer.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("split host port %q: %w", addr, err)
		}
		if ip := net.ParseIP(host); ip != nil {
			if !IsPublicIP(ip) {
				return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, ip.String())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve %q: no addresses", host)
		}
		for _, ip := range ips {
			if !IsPublicIP(ip.IP) {
				return nil, fmt.Errorf("%w: %s -> %s", ErrBlockedAddress, host, ip.IP.String())
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// NewHTTPClient returns an HTTP client that enforces outbound URL and IP guards on initial and redirected requests.
func NewHTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = SafeDialContext(allowPrivate, &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	})
	tr.TLSHandshakeTimeout = 10 * time.Second
	tr.ResponseHeaderTimeout = timeout
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			if _, err := ValidateURL(req.URL.String(), allowPrivate); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}
}

// SanitizeURL removes userinfo (credentials) from raw if it parses as a URL.
func SanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = nil
	return u.String()
}
