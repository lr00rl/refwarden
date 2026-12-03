package sources

import "testing"

func TestParseInput(t *testing.T) {
	cases := []struct {
		in      string
		kind    Kind
		owner   string
		repo    string
		wantErr bool
	}{
		{"https://github.com/QuantumNous/new-api", KindGitHubRepo, "QuantumNous", "new-api", false},
		{"https://github.com/QuantumNous/new-api.git", KindGitHubRepo, "QuantumNous", "new-api", false},
		{"QuantumNous/new-api", KindGitHubRepo, "QuantumNous", "new-api", false},
		{"github:LatticeNet", KindGitHubOrg, "LatticeNet", "", false},
		{"https://github.com/LatticeNet", KindGitHubOrg, "LatticeNet", "", false},
		{"https://github.com/orgs/LatticeNet/repositories", KindGitHubOrg, "LatticeNet", "", false},
		{"https://codeberg.org/forgejo/forgejo.git", KindGenericGit, "forgejo", "forgejo", false},
		{"http://169.254.169.254/foo.git", "", "", "", true},
		{"https://127.0.0.1/a/b.git", "", "", "", true},
	}
	for _, tc := range cases {
		got, err := ParseInput(tc.in, false)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseInput(%q): expected error, got %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseInput(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got.Kind != tc.kind || got.Owner != tc.owner || got.Repo != tc.repo {
			t.Errorf("ParseInput(%q) = (%s, %s, %s), want (%s, %s, %s)", tc.in, got.Kind, got.Owner, got.Repo, tc.kind, tc.owner, tc.repo)
		}
	}
}
