package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")

	st, genPw, err := Open(path, OpenOptions{InitAdminUsername: "admin"})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if genPw == "" {
		t.Fatal("expected auto-generated password on initial open")
	}
	if !st.VerifyAdmin("admin", genPw) {
		t.Fatal("expected generated admin password to verify")
	}
	if st.VerifyAdmin("admin", "wrong-password") {
		t.Fatal("wrong password should fail")
	}

	if err := st.ChangeAdminPassword(genPw, "NewStrongPass123!"); err != nil {
		t.Fatalf("ChangeAdminPassword failed: %v", err)
	}
	if st.VerifyAdmin("admin", genPw) {
		t.Fatal("old password should no longer verify")
	}
	if !st.VerifyAdmin("admin", "NewStrongPass123!") {
		t.Fatal("new password should verify")
	}

	// Update Gitee config; subsequent update with empty secret must preserve existing secret.
	cfg, err := st.UpdateGitee(GiteeUpdate{
		ClientID:      "cid-123",
		ClientSecret:  "sec-456",
		Scope:         "user_info projects",
		PublicBaseURL: "https://auth.example.com/",
	})
	if err != nil {
		t.Fatalf("UpdateGitee failed: %v", err)
	}
	if !cfg.IsConfigured() || cfg.PublicBaseURL != "https://auth.example.com" {
		t.Fatalf("unexpected gitee config: %+v", cfg)
	}

	cfg2, err := st.UpdateGitee(GiteeUpdate{
		ClientID:      "cid-123",
		ClientSecret:  "",
		Scope:         "user_info projects",
		PublicBaseURL: "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("UpdateGitee preserve secret failed: %v", err)
	}
	if cfg2.ClientSecret != "sec-456" {
		t.Fatalf("expected secret preserved, got %q", cfg2.ClientSecret)
	}

	// Token creation, authentication, persistence, and deletion.
	rawTok, view, err := st.CreateToken("MacBook", 30)
	if err != nil {
		t.Fatalf("CreateToken failed: %v", err)
	}
	if !strings.HasPrefix(rawTok, "dmmc_") {
		t.Fatalf("unexpected token format: %s", rawTok)
	}
	if view.Name != "MacBook" || view.ExpiresAt == nil {
		t.Fatalf("unexpected token view: %+v", view)
	}

	// Raw token must NOT appear in persisted store file (only SHA-256 hash).
	fileBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store.json: %v", err)
	}
	if strings.Contains(string(fileBytes), rawTok) {
		t.Fatal("plaintext token must never be persisted to disk")
	}

	authed, err := st.AuthenticateToken(rawTok)
	if err != nil {
		t.Fatalf("AuthenticateToken failed: %v", err)
	}
	if authed.ID != view.ID || authed.UseCount != 1 {
		t.Fatalf("unexpected auth view: %+v", authed)
	}
	if _, err := st.AuthenticateToken("dmmc_invalid"); err == nil {
		t.Fatal("expected invalid token error")
	}

	// Simulate expiry.
	st.now = func() time.Time { return time.Now().Add(31 * 24 * time.Hour) }
	if _, err := st.AuthenticateToken(rawTok); err != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	st.now = time.Now

	// Reopen from disk and verify persistence.
	if err := st.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	st2, genPw2, err := Open(path, OpenOptions{})
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	if genPw2 != "" {
		t.Fatal("reopen should not regenerate password")
	}
	if !st2.VerifyAdmin("admin", "NewStrongPass123!") {
		t.Fatal("persisted admin password failed")
	}
	if _, err := st2.AuthenticateToken(rawTok); err != nil {
		t.Fatalf("persisted token failed: %v", err)
	}

	// Delete token -> immediately revoked.
	if err := st2.DeleteToken(view.ID); err != nil {
		t.Fatalf("DeleteToken failed: %v", err)
	}
	if _, err := st2.AuthenticateToken(rawTok); err != ErrInvalidToken {
		t.Fatalf("deleted token should fail with ErrInvalidToken, got %v", err)
	}
}
