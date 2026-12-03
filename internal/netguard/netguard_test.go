package netguard

import (
	"errors"
	"net"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", false},
		{"::1", false},
		{"10.0.0.1", false},
		{"172.16.5.1", false},
		{"192.168.1.10", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"fe80::1", false},
		{"fc00::1", false},
		{"0.0.0.0", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:169.254.169.254", false},
		{"140.82.114.4", true},
		{"2606:4700:4700::1111", true},
		{"1.1.1.1", true},
	}
	for _, tc := range cases {
		got := IsPublicIP(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("IsPublicIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestValidateURL(t *testing.T) {
	if _, err := ValidateURL("https://github.com/lr00rl/refwarden.git", false); err != nil {
		t.Fatalf("expected valid https URL, got %v", err)
	}
	if _, err := ValidateURL("http://github.com/lr00rl/refwarden.git", false); !errors.Is(err, ErrBlockedScheme) {
		t.Fatalf("expected ErrBlockedScheme, got %v", err)
	}
	if _, err := ValidateURL("https://169.254.169.254/latest/meta-data", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for metadata IP, got %v", err)
	}
	if _, err := ValidateURL("https://localhost/foo", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for localhost, got %v", err)
	}
	if _, err := ValidateURL("http://127.0.0.1:3000/repo.git", true); err != nil {
		t.Fatalf("expected allowPrivate to permit loopback http, got %v", err)
	}
}

func TestSanitizeURL(t *testing.T) {
	got := SanitizeURL("https://oauth2:ghp_secret123@github.com/org/repo.git")
	want := "https://github.com/org/repo.git"
	if got != want {
		t.Fatalf("SanitizeURL = %q, want %q", got, want)
	}
}
