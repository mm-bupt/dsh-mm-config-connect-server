package oauth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/store"
)

const (
	DefaultAuthorizeURL = "https://gitee.com/oauth/authorize"
	DefaultTokenURL     = "https://gitee.com/oauth/token"

	DefaultSessionTTL  = 10 * time.Minute
	DefaultPickupTTL   = 2 * time.Minute
	DefaultPollSeconds = 2
	MaxActiveSessions  = 1000
	maxUpstreamBytes   = 256 << 10
)

var (
	ErrSessionNotFound  = errors.New("oauth session not found or expired")
	ErrTooManySessions  = errors.New("too many active oauth sessions")
	ErrGiteeUnconfigured = errors.New("gitee oauth app not configured")
)

type SessionStatus string

const (
	StatusPending    SessionStatus = "pending"
	StatusExchanging SessionStatus = "exchanging"
	StatusAuthorized SessionStatus = "authorized"
	StatusDenied     SessionStatus = "denied"
	StatusError      SessionStatus = "error"
)

// TokenResponse mirrors Gitee's /oauth/token response shape.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	Scope        string `json:"scope,omitempty"`
	CreatedAt    int64  `json:"created_at,omitempty"`
}

type session struct {
	OwnerTokenID    string
	LoginID         string
	PollToken       string
	State           string
	RedirectURI     string
	Status          SessionStatus
	Token           *TokenResponse
	Error           string
	ExpiresAt       time.Time
	PickupExpiresAt time.Time
}

type StartResult struct {
	LoginID   string
	PollToken string
	ExpiresIn int
	Interval  int
}

type CallbackResult struct {
	OK      bool
	Denied  bool
	Message string
	Status  int
}

type PollResult struct {
	Status string         `json:"status"`
	Token  *TokenResponse `json:"-"`
	Error  string         `json:"error,omitempty"`
}

type Manager struct {
	AuthorizeURL string
	TokenURL     string
	SessionTTL   time.Duration
	PickupTTL    time.Duration
	HTTPClient   *http.Client
	Now          func() time.Time

	mu        sync.Mutex
	byPoll    map[string]*session
	byLoginID map[string]*session
	byState   map[string]*session
}

func NewManager() *Manager {
	return &Manager{
		AuthorizeURL: DefaultAuthorizeURL,
		TokenURL:     DefaultTokenURL,
		SessionTTL:   DefaultSessionTTL,
		PickupTTL:    DefaultPickupTTL,
		HTTPClient:   &http.Client{Timeout: 20 * time.Second},
		Now:          time.Now,
		byPoll:       make(map[string]*session),
		byLoginID:    make(map[string]*session),
		byState:      make(map[string]*session),
	}
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) sessionTTL() time.Duration {
	if m.SessionTTL > 0 {
		return m.SessionTTL
	}
	return DefaultSessionTTL
}

func (m *Manager) pickupTTL() time.Duration {
	if m.PickupTTL > 0 {
		return m.PickupTTL
	}
	return DefaultPickupTTL
}

func (m *Manager) httpClient() *http.Client {
	if m.HTTPClient != nil {
		return m.HTTPClient
	}
	return &http.Client{Timeout: 20 * time.Second}
}

func (m *Manager) Start(ownerTokenID, redirectURI string, cfg store.GiteeConfig) (StartResult, error) {
	if !cfg.IsConfigured() {
		return StartResult{}, ErrGiteeUnconfigured
	}
	loginID, err := randomHex(24)
	if err != nil {
		return StartResult{}, err
	}
	pollToken, err := randomHex(32)
	if err != nil {
		return StartResult{}, err
	}
	state, err := randomHex(24)
	if err != nil {
		return StartResult{}, err
	}

	now := m.now()
	ttl := m.sessionTTL()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	if len(m.byPoll) >= MaxActiveSessions {
		return StartResult{}, ErrTooManySessions
	}

	sess := &session{
		OwnerTokenID: ownerTokenID,
		LoginID:      loginID,
		PollToken:    pollToken,
		State:        state,
		RedirectURI:  redirectURI,
		Status:       StatusPending,
		ExpiresAt:    now.Add(ttl),
	}
	m.byPoll[pollToken] = sess
	m.byLoginID[loginID] = sess
	m.byState[state] = sess

	return StartResult{
		LoginID:   loginID,
		PollToken: pollToken,
		ExpiresIn: int(ttl.Seconds()),
		Interval:  DefaultPollSeconds,
	}, nil
}

// BuildAuthorizeURL returns the Gitee OAuth authorize URL for a pending login session.
// Client ID / Redirect URI / Scope are injected strictly on the server side.
func (m *Manager) BuildAuthorizeURL(loginID string, cfg store.GiteeConfig) (string, error) {
	if !cfg.IsConfigured() {
		return "", ErrGiteeUnconfigured
	}
	now := m.now()

	m.mu.Lock()
	sess, ok := m.byLoginID[strings.TrimSpace(loginID)]
	if !ok || sess.Status != StatusPending || now.After(sess.ExpiresAt) {
		m.mu.Unlock()
		return "", ErrSessionNotFound
	}
	state := sess.State
	redirectURI := sess.RedirectURI
	m.mu.Unlock()

	authBase := m.AuthorizeURL
	if authBase == "" {
		authBase = DefaultAuthorizeURL
	}
	params := url.Values{}
	params.Set("client_id", cfg.ClientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("response_type", "code")
	params.Set("state", state)
	if scope := cfg.EffectiveScope(); scope != "" {
		params.Set("scope", scope)
	}
	return authBase + "?" + params.Encode(), nil
}

// HandleCallback validates Gitee's callback, exchanges the authorization code for tokens
// using server-side client_id & client_secret, and stores the token briefly for one-time polling.
func (m *Manager) HandleCallback(ctx context.Context, state, code, oauthErr, oauthErrDesc string, cfg store.GiteeConfig) CallbackResult {
	state = strings.TrimSpace(state)
	code = strings.TrimSpace(code)
	oauthErr = strings.TrimSpace(oauthErr)
	oauthErrDesc = strings.TrimSpace(oauthErrDesc)

	if state == "" {
		return CallbackResult{OK: false, Status: http.StatusBadRequest, Message: "缺少安全校验参数 state，请回到插件重新发起登录。"}
	}

	now := m.now()
	m.mu.Lock()
	sess, ok := m.byState[state]
	if !ok || sess.Status != StatusPending || now.After(sess.ExpiresAt) {
		m.mu.Unlock()
		return CallbackResult{OK: false, Status: http.StatusBadRequest, Message: "该授权链接已失效或已被使用，请回到插件重新发起登录。"}
	}
	// Consume loginID and state immediately so callback cannot be replayed.
	delete(m.byState, sess.State)
	delete(m.byLoginID, sess.LoginID)

	if oauthErr != "" {
		msg := oauthErr
		if oauthErrDesc != "" {
			msg = oauthErrDesc
		}
		sess.Status = StatusDenied
		sess.Error = fmt.Sprintf("Gitee 授权被拒绝：%s", msg)
		sess.PickupExpiresAt = now.Add(m.pickupTTL())
		m.mu.Unlock()
		return CallbackResult{OK: false, Denied: true, Status: http.StatusOK, Message: "你已取消 Gitee 授权，可以关闭此页面。"}
	}
	if code == "" {
		sess.Status = StatusError
		sess.Error = "Gitee 回调缺少授权码 code"
		sess.PickupExpiresAt = now.Add(m.pickupTTL())
		m.mu.Unlock()
		return CallbackResult{OK: false, Status: http.StatusBadRequest, Message: "Gitee 回调缺少授权码 code，请回到插件重新发起登录。"}
	}

	sess.Status = StatusExchanging
	redirectURI := sess.RedirectURI
	m.mu.Unlock()

	if !cfg.IsConfigured() {
		m.finishSessionError(sess, "中转服务尚未配置 Gitee 应用的 Client ID / Client Secret")
		return CallbackResult{OK: false, Status: http.StatusServiceUnavailable, Message: "中转服务尚未配置 Gitee 应用凭据，请联系管理员。"}
	}

	tok, err := m.exchangeCode(ctx, code, redirectURI, cfg)
	if err != nil {
		m.finishSessionError(sess, fmt.Sprintf("Gitee 授权码换取失败：%v", err))
		return CallbackResult{OK: false, Status: http.StatusBadGateway, Message: fmt.Sprintf("Gitee 令牌换取失败：%v。请回到插件重新发起登录。", err)}
	}

	doneAt := m.now()
	m.mu.Lock()
	sess.Token = tok
	sess.Status = StatusAuthorized
	sess.Error = ""
	sess.PickupExpiresAt = doneAt.Add(m.pickupTTL())
	m.mu.Unlock()

	return CallbackResult{OK: true, Status: http.StatusOK, Message: "Gitee 授权成功，DeepSeek Harness 正在自动完成登录，可以关闭此页面。"}
}

func (m *Manager) finishSessionError(sess *session, msg string) {
	now := m.now()
	m.mu.Lock()
	sess.Status = StatusError
	sess.Error = msg
	sess.PickupExpiresAt = now.Add(m.pickupTTL())
	m.mu.Unlock()
}

// Poll checks the status of an OAuth session.
// Once authorized (or terminal error/denied), the session is deleted immediately (read-once).
func (m *Manager) Poll(ownerTokenID, pollToken string) PollResult {
	pollToken = strings.TrimSpace(pollToken)
	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.byPoll[pollToken]
	if !ok || sess.OwnerTokenID != ownerTokenID {
		return PollResult{Status: "expired", Error: "登录会话不存在或已过期，请重新发起登录"}
	}

	switch sess.Status {
	case StatusPending, StatusExchanging:
		if now.After(sess.ExpiresAt) {
			m.deleteSessionLocked(sess)
			return PollResult{Status: "expired", Error: "Gitee 授权等待超时，请重新发起登录"}
		}
		return PollResult{Status: "pending"}

	case StatusAuthorized:
		tok := sess.Token
		expired := !sess.PickupExpiresAt.IsZero() && now.After(sess.PickupExpiresAt)
		m.deleteSessionLocked(sess) // Read-once: burn immediately after pickup
		if expired || tok == nil {
			return PollResult{Status: "expired", Error: "授权结果领取超时，请重新发起登录"}
		}
		return PollResult{Status: "ok", Token: tok}

	case StatusDenied:
		msg := sess.Error
		m.deleteSessionLocked(sess)
		return PollResult{Status: "denied", Error: msg}

	case StatusError:
		msg := sess.Error
		m.deleteSessionLocked(sess)
		return PollResult{Status: "error", Error: msg}

	default:
		m.deleteSessionLocked(sess)
		return PollResult{Status: "error", Error: "未知的登录会话状态"}
	}
}

// Refresh proxies a refresh_token request to Gitee while injecting server-side client_id & client_secret.
// Tokens are never persisted or logged.
func (m *Manager) Refresh(ctx context.Context, refreshToken string, cfg store.GiteeConfig) (int, []byte, error) {
	if !cfg.IsConfigured() {
		return 0, nil, ErrGiteeUnconfigured
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", strings.TrimSpace(refreshToken))
	form.Set("client_id", cfg.ClientID)
	form.Set("client_secret", cfg.ClientSecret)

	return m.postTokenForm(ctx, form)
}

func (m *Manager) exchangeCode(ctx context.Context, code, redirectURI string, cfg store.GiteeConfig) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", cfg.ClientID)
	form.Set("client_secret", cfg.ClientSecret)
	form.Set("redirect_uri", redirectURI)

	status, body, err := m.postTokenForm(ctx, form)
	if err != nil {
		return nil, err
	}

	var parsed struct {
		TokenResponse
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		Message          string `json:"message"`
	}
	if jerr := json.Unmarshal(body, &parsed); jerr != nil {
		return nil, fmt.Errorf("HTTP %d: 无法解析 Gitee 返回内容", status)
	}
	if status < 200 || status >= 300 || parsed.AccessToken == "" {
		detail := parsed.ErrorDescription
		if detail == "" {
			detail = parsed.Message
		}
		if detail == "" {
			detail = parsed.Error
		}
		if detail == "" {
			detail = fmt.Sprintf("HTTP %d", status)
		}
		return nil, fmt.Errorf("Gitee 拒绝了换取请求（HTTP %d: %s）", status, detail)
	}
	res := parsed.TokenResponse
	return &res, nil
}

func (m *Manager) postTokenForm(ctx context.Context, form url.Values) (int, []byte, error) {
	tokenURL := m.TokenURL
	if tokenURL == "" {
		tokenURL = DefaultTokenURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "dsh-mm-config-connect-server")

	resp, err := m.httpClient().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("连接 Gitee 失败：%w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("读取 Gitee 响应失败：%w", err)
	}
	return resp.StatusCode, body, nil
}

func (m *Manager) Cleanup() {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
}

func (m *Manager) ActiveCount() int {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked(now)
	return len(m.byPoll)
}

func (m *Manager) cleanupLocked(now time.Time) {
	for _, sess := range m.byPoll {
		switch sess.Status {
		case StatusPending, StatusExchanging:
			if now.After(sess.ExpiresAt) {
				m.deleteSessionLocked(sess)
			}
		default:
			if !sess.PickupExpiresAt.IsZero() && now.After(sess.PickupExpiresAt) {
				m.deleteSessionLocked(sess)
			}
		}
	}
}

func (m *Manager) deleteSessionLocked(sess *session) {
	delete(m.byPoll, sess.PollToken)
	delete(m.byLoginID, sess.LoginID)
	delete(m.byState, sess.State)
	sess.Token = nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
