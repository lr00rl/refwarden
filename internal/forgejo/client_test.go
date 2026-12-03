package forgejo

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEnsureOwnerAndListOwnerReposHandlesPersonalUser(t *testing.T) {
	createdOrg := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/lr00rl":
			_ = json.NewEncoder(w).Encode(User{ID: 1, Login: "lr00rl", IsAdmin: true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/orgs/lr00rl/repos":
			http.NotFound(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/lr00rl/repos":
			_ = json.NewEncoder(w).Encode([]Repository{{ID: 10, Name: "refwarden", FullName: "lr00rl/refwarden", Private: true}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/new-org":
			http.NotFound(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/orgs/new-org":
			http.NotFound(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/orgs":
			createdOrg = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(Organization{ID: 2, Username: "new-org"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "tok")
	ctx := context.Background()

	if err := c.EnsureOwner(ctx, "lr00rl", "desc", "lr00rl"); err != nil {
		t.Fatalf("EnsureOwner for existing personal user: %v", err)
	}
	if createdOrg {
		t.Fatal("EnsureOwner should not create an org for an existing personal user")
	}

	repos, err := c.ListOwnerRepos(ctx, "lr00rl")
	if err != nil {
		t.Fatalf("ListOwnerRepos for personal user: %v", err)
	}
	if len(repos) != 1 || repos[0].FullName != "lr00rl/refwarden" {
		t.Fatalf("unexpected repos: %+v", repos)
	}

	if err := c.EnsureOwner(ctx, "new-org", "desc", "lr00rl"); err != nil {
		t.Fatalf("EnsureOwner for new org: %v", err)
	}
	if !createdOrg {
		t.Fatal("expected EnsureOwner to create missing org")
	}
}
