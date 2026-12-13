package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/store"
)

func TestOAuthFlowAndBurnAfterRead(t *testing.T) {
	giteeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("client_id") != "gid-1" || r.Form.Get("client_secret") != "gsec-1" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != "good-code" || r.Form.Get("redirect_uri") != "https://connect.test/oauth/gitee/callback" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
			_ = json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  "at-1",
				RefreshToken: "rt-1",
				TokenType:    "bearer",
				ExpiresIn:    86400,
				Scope:        "user_info projects",
			})
		case "refresh_token":
			if r.Form.Get("refresh_token") != "rt-1" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
			_ = json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  "at-2",
				RefreshToken: "rt-2",
				TokenType:    "bearer",
				ExpiresIn:    86400,
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer giteeSrv.Close()

	cfg := store.GiteeConfig{
		ClientID:     "gid-1",
		ClientSecret: "gsec-1",
		Scope:        "user_info projects",
	}
	mgr := NewManager()
	mgr.AuthorizeURL = "https://gitee.test/oauth/authorize"
	mgr.TokenURL = giteeSrv.URL

	start, err := mgr.Start("tok_a", "https://connect.test/oauth/gitee/callback", cfg)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	authURL, err := mgr.BuildAuthorizeURL(start.LoginID, cfg)
	if err != nil {
		t.Fatalf("BuildAuthorizeURL failed: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authorize url: %v", err)
	}
	if u.Query().Get("client_id") != "gid-1" || u.Query().Get("redirect_uri") != "https://connect.test/oauth/gitee/callback" {
		t.Fatalf("unexpected authorize url: %s", authURL)
	}
	state := u.Query().Get("state")
	if state == "" {
		t.Fatal("missing state")
	}

	// Poll while pending.
	if p := mgr.Poll("tok_a", start.PollToken); p.Status != "pending" {
		t.Fatalf("expected pending, got %+v", p)
	}

	// Callback exchanges code.
	cb := mgr.HandleCallback(context.Background(), state, "good-code", "", "", cfg)
	if !cb.OK {
		t.Fatalf("callback failed: %+v", cb)
	}

	// Replay callback must fail.
	if replay := mgr.HandleCallback(context.Background(), state, "good-code", "", "", cfg); replay.OK {
		t.Fatal("replayed callback must fail")
	}

	// Wrong owner token cannot pick up the session.
	if wrong := mgr.Poll("tok_other", start.PollToken); wrong.Status != "expired" {
		t.Fatalf("wrong owner should not access session: %+v", wrong)
	}

	// Correct owner picks up token once.
	p1 := mgr.Poll("tok_a", start.PollToken)
	if p1.Status != "ok" || p1.Token == nil || p1.Token.AccessToken != "at-1" || p1.Token.RefreshToken != "rt-1" {
		t.Fatalf("expected token pickup, got %+v", p1)
	}

	// Second poll must fail (burn after reading).
	if p2 := mgr.Poll("tok_a", start.PollToken); p2.Status != "expired" {
		t.Fatalf("second poll should be expired, got %+v", p2)
	}

	// Refresh forwards client_id + client_secret.
	status, body, err := mgr.Refresh(context.Background(), "rt-1", cfg)
	if err != nil || status != 200 || !strings.Contains(string(body), `"at-2"`) {
		t.Fatalf("refresh failed: status=%d err=%v body=%s", status, err, string(body))
	}

	// Cleanup expired session.
	now := time.Now()
	mgr.Now = func() time.Time { return now }
	_, err = mgr.Start("tok_a", "https://connect.test/oauth/gitee/callback", cfg)
	if err != nil {
		t.Fatalf("second Start failed: %v", err)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected 1 active session, got %d", mgr.ActiveCount())
	}
	mgr.Now = func() time.Time { return now.Add(DefaultSessionTTL + time.Minute) }
	if mgr.ActiveCount() != 0 {
		t.Fatalf("expected 0 active sessions after expiry, got %d", mgr.ActiveCount())
	}
}
