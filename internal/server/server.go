package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/oauth"
	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/server/web"
	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/store"
)

const (
	adminCookieName = "dmmc_admin_session"
	adminSessionTTL = 12 * time.Hour
	maxRequestBody  = 64 << 10
	versionString   = "0.1.0"
)

type Options struct {
	Store         *store.Store
	OAuth         *oauth.Manager
	PublicBaseURL string
	TrustProxy    bool
	Logger        *log.Logger
}

type adminSession struct {
	Username  string
	ExpiresAt time.Time
}

type rateBucket struct {
	count   int
	resetAt time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
	limit   int
	window  time.Duration
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{
		buckets: make(map[string]*rateBucket),
		limit:   limit,
		window:  window,
	}
}

func (rl *rateLimiter) Allow(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b, ok := rl.buckets[key]
	if !ok || now.After(b.resetAt) {
		rl.buckets[key] = &rateBucket{count: 1, resetAt: now.Add(rl.window)}
		return true
	}
	if b.count >= rl.limit {
		return false
	}
	b.count++
	return true
}

func (rl *rateLimiter) RecordFailure(key string, now time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b, ok := rl.buckets[key]
	if !ok || now.After(b.resetAt) {
		rl.buckets[key] = &rateBucket{count: 1, resetAt: now.Add(rl.window)}
		return
	}
	b.count++
}

func (rl *rateLimiter) IsBlocked(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b, ok := rl.buckets[key]
	if !ok || now.After(b.resetAt) {
		return false
	}
	return b.count >= rl.limit
}

func (rl *rateLimiter) Reset(key string) {
	rl.mu.Lock()
	delete(rl.buckets, key)
	rl.mu.Unlock()
}

func (rl *rateLimiter) Cleanup(now time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	for k, b := range rl.buckets {
		if now.After(b.resetAt) {
			delete(rl.buckets, k)
		}
	}
}

type Server struct {
	store         *store.Store
	oauth         *oauth.Manager
	publicBaseURL string
	trustProxy    bool
	logger        *log.Logger
	mux           *http.ServeMux

	sessMu        sync.Mutex
	adminSessions map[string]*adminSession

	loginLimiter  *rateLimiter
	clientLimiter *rateLimiter
}

func New(opts Options) *Server {
	if opts.OAuth == nil {
		opts.OAuth = oauth.NewManager()
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	normBase, _ := store.NormalizeBaseURL(opts.PublicBaseURL)

	s := &Server{
		store:         opts.Store,
		oauth:         opts.OAuth,
		publicBaseURL: normBase,
		trustProxy:    opts.TrustProxy,
		logger:        opts.Logger,
		mux:           http.NewServeMux(),
		adminSessions: make(map[string]*adminSession),
		loginLimiter:  newRateLimiter(10, 15*time.Minute),
		clientLimiter: newRateLimiter(180, time.Minute),
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /{$}", s.handleRoot)
	s.mux.HandleFunc("GET /admin", s.handleAdminPage)
	s.mux.HandleFunc("GET /admin/", s.handleAdminPage)

	// Admin Auth & Management API
	s.mux.HandleFunc("POST /api/admin/login", s.handleAdminLogin)
	s.mux.HandleFunc("POST /api/admin/logout", s.handleAdminLogout)
	s.mux.HandleFunc("GET /api/admin/me", s.handleAdminMe)
	s.mux.HandleFunc("POST /api/admin/password", s.requireAdmin(s.handleAdminPassword))
	s.mux.HandleFunc("GET /api/admin/overview", s.requireAdmin(s.handleAdminOverview))
	s.mux.HandleFunc("GET /api/admin/gitee", s.requireAdmin(s.handleAdminGetGitee))
	s.mux.HandleFunc("PUT /api/admin/gitee", s.requireAdmin(s.handleAdminPutGitee))
	s.mux.HandleFunc("GET /api/admin/tokens", s.requireAdmin(s.handleAdminListTokens))
	s.mux.HandleFunc("POST /api/admin/tokens", s.requireAdmin(s.handleAdminCreateToken))
	s.mux.HandleFunc("DELETE /api/admin/tokens/{id}", s.requireAdmin(s.handleAdminDeleteToken))

	// Client API (Bearer token required)
	s.mux.HandleFunc("GET /api/client/verify", s.requireClientToken(s.handleClientVerify))
	s.mux.HandleFunc("POST /oauth/gitee/start", s.requireClientToken(s.handleGiteeStart))
	s.mux.HandleFunc("POST /oauth/gitee/poll", s.requireClientToken(s.handleGiteePoll))
	s.mux.HandleFunc("POST /oauth/gitee/refresh", s.requireClientToken(s.handleGiteeRefresh))

	// Browser SSO Redirect & OAuth Callback (gated by unguessable session IDs from authenticated /start)
	s.mux.HandleFunc("GET /oauth/gitee/login", s.handleGiteeLoginRedirect)
	s.mux.HandleFunc("GET /oauth/gitee/callback", s.handleGiteeCallback)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	s.mux.ServeHTTP(rec, r)

	// Log path ONLY — never log query strings, headers, cookies, or bodies.
	s.logger.Printf("%s %s %d %s ip=%s", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond), s.clientIP(r))
}

func (s *Server) Cleanup() {
	now := time.Now()
	s.oauth.Cleanup()
	s.loginLimiter.Cleanup(now)
	s.clientLimiter.Cleanup(now)

	s.sessMu.Lock()
	for id, sess := range s.adminSessions {
		if now.After(sess.ExpiresAt) {
			delete(s.adminSessions, id)
		}
	}
	s.sessMu.Unlock()
}

// ── Health / UI ──────────────────────────────────────────────────────────────

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": versionString})
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/admin", http.StatusFound)
}

func (s *Server) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(web.AdminHTML)
}

// ── Admin Auth & API ─────────────────────────────────────────────────────────

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	if !requireFetchHeader(w, r) {
		return
	}
	ip := s.clientIP(r)
	now := time.Now()
	if s.loginLimiter.IsBlocked(ip, now) {
		writeError(w, http.StatusTooManyRequests, "登录失败次数过多，请 15 分钟后再试")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.store.VerifyAdmin(req.Username, req.Password) {
		s.loginLimiter.RecordFailure(ip, now)
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	s.loginLimiter.Reset(ip)

	sid, err := newRandomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	username := s.store.AdminUsername()
	s.sessMu.Lock()
	s.adminSessions[sid] = &adminSession{
		Username:  username,
		ExpiresAt: now.Add(adminSessionTTL),
	}
	s.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     adminCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(adminSessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": username})
}

func (s *Server) handleAdminLogout(w http.ResponseWriter, r *http.Request) {
	if !requireFetchHeader(w, r) {
		return
	}
	if c, err := r.Cookie(adminCookieName); err == nil && c.Value != "" {
		s.sessMu.Lock()
		delete(s.adminSessions, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     adminCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminMe(w http.ResponseWriter, r *http.Request) {
	sess := s.currentAdminSession(r)
	if sess == nil {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "username": sess.Username})
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !requireFetchHeader(w, r) {
				return
			}
		}
		if s.currentAdminSession(r) == nil {
			writeError(w, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		next(w, r)
	}
}

func (s *Server) currentAdminSession(r *http.Request) *adminSession {
	c, err := r.Cookie(adminCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil
	}
	now := time.Now()
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	sess, ok := s.adminSessions[c.Value]
	if !ok {
		return nil
	}
	if now.After(sess.ExpiresAt) {
		delete(s.adminSessions, c.Value)
		return nil
	}
	sess.ExpiresAt = now.Add(adminSessionTTL)
	return sess
}

func (s *Server) handleAdminPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.ChangeAdminPassword(req.CurrentPassword, req.NewPassword); err != nil {
		if errors.Is(err, store.ErrInvalidPassword) {
			writeError(w, http.StatusBadRequest, "当前密码不正确")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetGitee()
	baseURL := s.effectiveBaseURL(r)
	total, active := s.store.TokenCount()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"version":          versionString,
		"giteeConfigured":  cfg.IsConfigured(),
		"totalTokens":      total,
		"activeTokens":     active,
		"activeSessions":   s.oauth.ActiveCount(),
		"effectiveBaseUrl": baseURL,
		"callbackUrl":      baseURL + "/oauth/gitee/callback",
	})
}

func (s *Server) handleAdminGetGitee(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetGitee()
	baseURL := s.effectiveBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"clientId":         cfg.ClientID,
		"secretConfigured": strings.TrimSpace(cfg.ClientSecret) != "",
		"scope":            cfg.EffectiveScope(),
		"publicBaseUrl":    cfg.PublicBaseURL,
		"effectiveBaseUrl": baseURL,
		"callbackUrl":      baseURL + "/oauth/gitee/callback",
		"updatedAt":        cfg.UpdatedAt,
	})
}

func (s *Server) handleAdminPutGitee(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID      string `json:"clientId"`
		ClientSecret  string `json:"clientSecret"`
		ClearSecret   bool   `json:"clearSecret"`
		Scope         string `json:"scope"`
		PublicBaseURL string `json:"publicBaseUrl"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, err := s.store.UpdateGitee(store.GiteeUpdate{
		ClientID:      req.ClientID,
		ClientSecret:  req.ClientSecret,
		ClearSecret:   req.ClearSecret,
		Scope:         req.Scope,
		PublicBaseURL: req.PublicBaseURL,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	baseURL := s.effectiveBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"clientId":         cfg.ClientID,
		"secretConfigured": strings.TrimSpace(cfg.ClientSecret) != "",
		"scope":            cfg.EffectiveScope(),
		"publicBaseUrl":    cfg.PublicBaseURL,
		"effectiveBaseUrl": baseURL,
		"callbackUrl":      baseURL + "/oauth/gitee/callback",
		"updatedAt":        cfg.UpdatedAt,
	})
}

func (s *Server) handleAdminListTokens(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"tokens": s.store.ListTokens(),
	})
}

func (s *Server) handleAdminCreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string `json:"name"`
		ExpiresInDays int    `json:"expiresInDays"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	plaintext, view, err := s.store.CreateToken(req.Name, req.ExpiresInDays)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":     true,
		"token":  plaintext,
		"record": view,
	})
}

func (s *Server) handleAdminDeleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteToken(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Token 不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ── Client Token Auth & OAuth Broker Endpoints ───────────────────────────────

type clientHandler func(w http.ResponseWriter, r *http.Request, tok store.TokenView)

func (s *Server) requireClientToken(next clientHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.clientLimiter.Allow(s.clientIP(r), time.Now()) {
			writeError(w, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
			return
		}
		raw := extractClientToken(r)
		if raw == "" {
			writeError(w, http.StatusUnauthorized, "缺少鉴权 Token（请提供 Authorization: Bearer <token>）")
			return
		}
		tok, err := s.store.AuthenticateToken(raw)
		if err != nil {
			if errors.Is(err, store.ErrTokenExpired) {
				writeError(w, http.StatusUnauthorized, "鉴权 Token 已过期，请联系管理员重新生成")
				return
			}
			writeError(w, http.StatusUnauthorized, "鉴权 Token 无效或已被删除")
			return
		}
		next(w, r, tok)
	}
}

func (s *Server) handleClientVerify(w http.ResponseWriter, r *http.Request, tok store.TokenView) {
	cfg := s.store.GetGitee()
	baseURL := s.effectiveBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"tokenId":         tok.ID,
		"tokenName":       tok.Name,
		"giteeConfigured": cfg.IsConfigured(),
		"callbackUrl":     baseURL + "/oauth/gitee/callback",
		"version":         versionString,
	})
}

func (s *Server) handleGiteeStart(w http.ResponseWriter, r *http.Request, tok store.TokenView) {
	cfg := s.store.GetGitee()
	baseURL := s.effectiveBaseURL(r)
	redirectURI := baseURL + "/oauth/gitee/callback"

	res, err := s.oauth.Start(tok.ID, redirectURI, cfg)
	if err != nil {
		if errors.Is(err, oauth.ErrGiteeUnconfigured) {
			writeError(w, http.StatusServiceUnavailable, "中转服务尚未配置 Gitee 应用（Client ID / Client Secret），请管理员先登录管理后台配置")
			return
		}
		if errors.Is(err, oauth.ErrTooManySessions) {
			writeError(w, http.StatusTooManyRequests, "当前同时登录的会话过多，请稍后再试")
			return
		}
		writeError(w, http.StatusInternalServerError, "创建登录会话失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"authorizeUrl": fmt.Sprintf("%s/oauth/gitee/login?id=%s", baseURL, res.LoginID),
		"pollToken":    res.PollToken,
		"expiresIn":    res.ExpiresIn,
		"interval":     res.Interval,
	})
}

func (s *Server) handleGiteeLoginRedirect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	loginID := r.URL.Query().Get("id")
	if strings.TrimSpace(loginID) == "" {
		renderCallbackPage(w, http.StatusBadRequest, false, "无效的登录入口", "缺少登录会话标识，请回到插件重新点击「登录 Gitee」。")
		return
	}
	targetURL, err := s.oauth.BuildAuthorizeURL(loginID, s.store.GetGitee())
	if err != nil {
		if errors.Is(err, oauth.ErrGiteeUnconfigured) {
			renderCallbackPage(w, http.StatusServiceUnavailable, false, "服务尚未就绪", "中转服务尚未配置 Gitee 应用凭据，请联系管理员。")
			return
		}
		renderCallbackPage(w, http.StatusBadRequest, false, "登录链接已失效", "该登录入口已过期或已完成授权，请回到插件重新发起登录。")
		return
	}
	http.Redirect(w, r, targetURL, http.StatusFound)
}

func (s *Server) handleGiteeCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	res := s.oauth.HandleCallback(
		r.Context(),
		q.Get("state"),
		q.Get("code"),
		q.Get("error"),
		q.Get("error_description"),
		s.store.GetGitee(),
	)
	title := "Gitee 授权成功"
	if res.Denied {
		title = "已取消授权"
	} else if !res.OK {
		title = "Gitee 授权未完成"
	}
	renderCallbackPage(w, res.Status, res.OK, title, res.Message)
}

func (s *Server) handleGiteePoll(w http.ResponseWriter, r *http.Request, tok store.TokenView) {
	var req struct {
		PollToken string `json:"pollToken"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.PollToken) == "" {
		writeError(w, http.StatusBadRequest, "缺少 pollToken")
		return
	}
	res := s.oauth.Poll(tok.ID, req.PollToken)
	if res.Status == "ok" && res.Token != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "ok",
			"access_token":  res.Token.AccessToken,
			"refresh_token": res.Token.RefreshToken,
			"token_type":    res.Token.TokenType,
			"expires_in":    res.Token.ExpiresIn,
			"scope":         res.Token.Scope,
			"created_at":    res.Token.CreatedAt,
		})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGiteeRefresh(w http.ResponseWriter, r *http.Request, tok store.TokenView) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.RefreshToken) == "" {
		writeError(w, http.StatusBadRequest, "缺少 refresh_token")
		return
	}
	status, body, err := s.oauth.Refresh(r.Context(), req.RefreshToken, s.store.GetGitee())
	if err != nil {
		if errors.Is(err, oauth.ErrGiteeUnconfigured) {
			writeError(w, http.StatusServiceUnavailable, "中转服务尚未配置 Gitee 应用凭据")
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// ── Helpers ──────────────────────────────────────────────────────────────────

func (s *Server) effectiveBaseURL(r *http.Request) string {
	if u := strings.TrimSpace(s.store.GetGitee().PublicBaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	if s.publicBaseURL != "" {
		return s.publicBaseURL
	}
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	host := r.Host
	if s.trustProxy {
		if fh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fh != "" {
			host = strings.TrimSpace(strings.Split(fh, ",")[0])
		}
	}
	return scheme + "://" + host
}

func (s *Server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.trustProxy {
		proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
		return strings.EqualFold(proto, "https")
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if rip := strings.TrimSpace(r.Header.Get("X-Real-IP")); rip != "" {
			return rip
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func extractClientToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(r.Header.Get("X-Connect-Token"))
}

func requireFetchHeader(w http.ResponseWriter, r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "fetch") {
		return true
	}
	writeError(w, http.StatusForbidden, "缺少请求校验头")
	return false
}

func readJSON(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil {
		return errors.New("读取请求体失败")
	}
	if len(raw) > maxRequestBody {
		return errors.New("请求体过大")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("请求体不是合法 JSON")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func renderCallbackPage(w http.ResponseWriter, status int, ok bool, title, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	accent := "#ef4444"
	icon := "✕"
	autoClose := ""
	if ok {
		accent = "#22c55e"
		icon = "✓"
		autoClose = `<script>setTimeout(function(){try{window.close();}catch(e){}},1600);</script>`
	}
	page := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>%s - dsh-mm-config</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:24px}
  .card{max-width:440px;width:100%%;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:28px;text-align:center}
  .icon{width:52px;height:52px;border-radius:999px;margin:0 auto 14px;display:flex;align-items:center;justify-content:center;font-size:26px;font-weight:700;background:%s22;color:%s;border:1px solid %s55}
  h1{margin:0 0 10px;font-size:20px}
  p{margin:0;color:#cbd5e1;font-size:14px;line-height:1.6}
</style>
</head>
<body>
  <div class="card">
    <div class="icon">%s</div>
    <h1>%s</h1>
    <p>%s</p>
  </div>
  %s
</body>
</html>`, html.EscapeString(title), accent, accent, accent, icon, html.EscapeString(title), html.EscapeString(message), autoClose)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(page))
}

func newRandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
