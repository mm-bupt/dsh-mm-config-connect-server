package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/oauth"
	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/store"
)

func TestServerEndToEnd(t *testing.T) {
	// Mock Gitee OAuth token server.
	giteeTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != "gitee-app-id" || r.Form.Get("client_secret") != "gitee-app-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		if r.Form.Get("grant_type") == "authorization_code" {
			_ = json.NewEncoder(w).Encode(oauth.TokenResponse{
				AccessToken:  "gt-access-1",
				RefreshToken: "gt-refresh-1",
				TokenType:    "bearer",
				ExpiresIn:    86400,
				Scope:        "user_info projects",
			})
			return
		}
		if r.Form.Get("grant_type") == "refresh_token" && r.Form.Get("refresh_token") == "gt-refresh-1" {
			_ = json.NewEncoder(w).Encode(oauth.TokenResponse{
				AccessToken:  "gt-access-2",
				RefreshToken: "gt-refresh-2",
				TokenType:    "bearer",
				ExpiresIn:    86400,
			})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
	}))
	defer giteeTokenSrv.Close()

	st, _, err := store.Open(filepath.Join(t.TempDir(), "store.json"), store.OpenOptions{
		InitAdminUsername: "admin",
		InitAdminPassword: "AdminPassword123!",
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	mgr := oauth.NewManager()
	mgr.AuthorizeURL = "https://gitee.mock/oauth/authorize"
	mgr.TokenURL = giteeTokenSrv.URL

	srv := New(Options{
		Store:      st,
		OAuth:      mgr,
		TrustProxy: true,
		Logger:     log.New(io.Discard, "", 0),
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar}
	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	doJSON := func(client *http.Client, method, path string, body any, headers map[string]string) (*http.Response, map[string]any) {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	// 1. Health check & unauthenticated blocks.
	resp, body := doJSON(adminClient, "GET", "/healthz", nil, nil)
	if resp.StatusCode != 200 || body["ok"] != true {
		t.Fatalf("healthz failed: %d %+v", resp.StatusCode, body)
	}
	resp, _ = doJSON(adminClient, "GET", "/api/admin/tokens", nil, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 for unauth admin tokens, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(adminClient, "POST", "/oauth/gitee/start", nil, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 for unauth client start, got %d", resp.StatusCode)
	}

	// 2. CSRF protection on login (missing X-Requested-With).
	resp, _ = doJSON(adminClient, "POST", "/api/admin/login", map[string]string{"username": "admin", "password": "AdminPassword123!"}, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 without X-Requested-With, got %d", resp.StatusCode)
	}

	// 3. Admin login.
	fetchHdr := map[string]string{"X-Requested-With": "fetch"}
	resp, body = doJSON(adminClient, "POST", "/api/admin/login", map[string]string{"username": "admin", "password": "AdminPassword123!"}, fetchHdr)
	if resp.StatusCode != 200 || body["ok"] != true {
		t.Fatalf("admin login failed: %d %+v", resp.StatusCode, body)
	}

	// 4. Configure Gitee app online; secret must never be returned.
	resp, body = doJSON(adminClient, "PUT", "/api/admin/gitee", map[string]any{
		"clientId":     "gitee-app-id",
		"clientSecret": "gitee-app-secret",
		"scope":        "user_info projects",
	}, fetchHdr)
	if resp.StatusCode != 200 || body["secretConfigured"] != true {
		t.Fatalf("put gitee failed: %d %+v", resp.StatusCode, body)
	}
	if _, hasSecret := body["clientSecret"]; hasSecret {
		t.Fatal("API response must never include clientSecret")
	}

	// 5. Create client API token.
	resp, body = doJSON(adminClient, "POST", "/api/admin/tokens", map[string]any{"name": "Dev Laptop", "expiresInDays": 30}, fetchHdr)
	if resp.StatusCode != 201 {
		t.Fatalf("create token failed: %d %+v", resp.StatusCode, body)
	}
	apiToken, _ := body["token"].(string)
	recMap, _ := body["record"].(map[string]any)
	tokenID, _ := recMap["id"].(string)
	if !strings.HasPrefix(apiToken, "dmmc_") || tokenID == "" {
		t.Fatalf("unexpected token response: %+v", body)
	}

	// 6. Client verify endpoint.
	bearerHdr := map[string]string{"Authorization": "Bearer " + apiToken}
	resp, body = doJSON(http.DefaultClient, "GET", "/api/client/verify", nil, bearerHdr)
	if resp.StatusCode != 200 || body["giteeConfigured"] != true || body["tokenName"] != "Dev Laptop" {
		t.Fatalf("verify failed: %d %+v", resp.StatusCode, body)
	}

	// 7. Full SSO redirect login flow:
	//    start (authenticated) -> authorizeUrl is our server (no client_id/secret!)
	resp, body = doJSON(http.DefaultClient, "POST", "/oauth/gitee/start", nil, bearerHdr)
	if resp.StatusCode != 200 {
		t.Fatalf("start failed: %d %+v", resp.StatusCode, body)
	}
	authURL, _ := body["authorizeUrl"].(string)
	pollToken, _ := body["pollToken"].(string)
	if !strings.HasPrefix(authURL, ts.URL+"/oauth/gitee/login?id=") {
		t.Fatalf("authorizeUrl should point to connect server login redirect, got %s", authURL)
	}
	if strings.Contains(authURL, "gitee-app-id") || strings.Contains(authURL, "gitee-app-secret") {
		t.Fatalf("authorizeUrl must not expose app credentials: %s", authURL)
	}

	// Browser follows /oauth/gitee/login -> 302 redirect to Gitee with server's client_id.
	redirResp, err := noRedirectClient.Get(authURL)
	if err != nil {
		t.Fatalf("login redirect failed: %v", err)
	}
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d", redirResp.StatusCode)
	}
	loc := redirResp.Header.Get("Location")
	giteeURL, err := url.Parse(loc)
	if err != nil || giteeURL.Host != "gitee.mock" || giteeURL.Query().Get("client_id") != "gitee-app-id" {
		t.Fatalf("unexpected redirect location: %s", loc)
	}
	state := giteeURL.Query().Get("state")

	// Gitee redirects browser back to /oauth/gitee/callback.
	cbResp, err := noRedirectClient.Get(ts.URL + "/oauth/gitee/callback?code=auth-code-99&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatalf("callback failed: %v", err)
	}
	cbBytes, _ := io.ReadAll(cbResp.Body)
	cbResp.Body.Close()
	if cbResp.StatusCode != 200 || !strings.Contains(string(cbBytes), "授权成功") {
		t.Fatalf("unexpected callback response: %d %s", cbResp.StatusCode, string(cbBytes))
	}

	// Plugin polls and receives tokens once.
	resp, body = doJSON(http.DefaultClient, "POST", "/oauth/gitee/poll", map[string]string{"pollToken": pollToken}, bearerHdr)
	if resp.StatusCode != 200 || body["status"] != "ok" || body["access_token"] != "gt-access-1" || body["refresh_token"] != "gt-refresh-1" {
		t.Fatalf("poll failed: %d %+v", resp.StatusCode, body)
	}

	// Second poll must fail (burn after reading).
	resp, body = doJSON(http.DefaultClient, "POST", "/oauth/gitee/poll", map[string]string{"pollToken": pollToken}, bearerHdr)
	if resp.StatusCode != 200 || body["status"] != "expired" {
		t.Fatalf("second poll should be expired: %d %+v", resp.StatusCode, body)
	}

	// Refresh token via connect server.
	resp, body = doJSON(http.DefaultClient, "POST", "/oauth/gitee/refresh", map[string]string{"refresh_token": "gt-refresh-1"}, bearerHdr)
	if resp.StatusCode != 200 || body["access_token"] != "gt-access-2" {
		t.Fatalf("refresh failed: %d %+v", resp.StatusCode, body)
	}

	// 8. Admin deletes token -> immediately rejected.
	resp, _ = doJSON(adminClient, "DELETE", "/api/admin/tokens/"+tokenID, nil, fetchHdr)
	if resp.StatusCode != 200 {
		t.Fatalf("delete token failed: %d", resp.StatusCode)
	}
	resp, _ = doJSON(http.DefaultClient, "POST", "/oauth/gitee/start", nil, bearerHdr)
	if resp.StatusCode != 401 {
		t.Fatalf("revoked token should return 401, got %d", resp.StatusCode)
	}
}
