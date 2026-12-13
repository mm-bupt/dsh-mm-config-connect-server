package store

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	currentVersion  = 1
	pbkdf2Iter      = 210000
	pbkdf2KeyLen    = 32
	pbkdf2SaltLen   = 16
	defaultScope    = "user_info projects"
	tokenPrefix     = "dmmc_"
	usageFlushDelay = 30 * time.Second
)

var (
	ErrNotFound         = errors.New("not found")
	ErrInvalidPassword  = errors.New("invalid password")
	ErrTokenExpired     = errors.New("token expired")
	ErrInvalidToken     = errors.New("invalid token")
	ErrInvalidParameter = errors.New("invalid parameter")
)

type AdminConfig struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"passwordHash"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

type GiteeConfig struct {
	ClientID      string    `json:"clientId"`
	ClientSecret  string    `json:"clientSecret"`
	Scope         string    `json:"scope"`
	PublicBaseURL string    `json:"publicBaseUrl"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

func (g GiteeConfig) IsConfigured() bool {
	return strings.TrimSpace(g.ClientID) != "" && strings.TrimSpace(g.ClientSecret) != ""
}

func (g GiteeConfig) EffectiveScope() string {
	if s := strings.TrimSpace(g.Scope); s != "" {
		return s
	}
	return defaultScope
}

type TokenRecord struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Hash       string     `json:"hash"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	UseCount   int64      `json:"useCount"`
}

// TokenView is the safe external representation (never contains token hash or plaintext).
type TokenView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	UseCount   int64      `json:"useCount"`
	Expired    bool       `json:"expired"`
}

type persistedData struct {
	Version int           `json:"version"`
	Admin   AdminConfig   `json:"admin"`
	Gitee   GiteeConfig   `json:"gitee"`
	Tokens  []TokenRecord `json:"tokens"`
}

type OpenOptions struct {
	InitAdminUsername     string
	InitAdminPassword     string
	ForceResetAdmin       bool
	InitGiteeClientID     string
	InitGiteeClientSecret string
	InitGiteeScope        string
	InitPublicBaseURL     string
}

type Store struct {
	mu          sync.RWMutex
	path        string
	data        persistedData
	lastFlushAt time.Time
	now         func() time.Time
}

// Open loads or initializes the JSON store at path.
// If no admin password existed and none was supplied in opts, generatedPassword is non-empty.
func Open(path string, opts OpenOptions) (s *Store, generatedPassword string, err error) {
	if strings.TrimSpace(path) == "" {
		return nil, "", fmt.Errorf("%w: store path is empty", ErrInvalidParameter)
	}
	s = &Store{
		path: path,
		data: persistedData{
			Version: currentVersion,
			Gitee:   GiteeConfig{Scope: defaultScope},
			Tokens:  []TokenRecord{},
		},
		now: time.Now,
	}

	raw, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, "", fmt.Errorf("parse store file %s: %w", path, err)
		}
		if s.data.Tokens == nil {
			s.data.Tokens = []TokenRecord{}
		}
		if s.data.Gitee.Scope == "" {
			s.data.Gitee.Scope = defaultScope
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read store file %s: %w", path, err)
	}

	dirty := errors.Is(err, os.ErrNotExist)

	// Initialize or force-reset admin account.
	initUser := strings.TrimSpace(opts.InitAdminUsername)
	if initUser == "" {
		initUser = "admin"
	}
	if opts.ForceResetAdmin && strings.TrimSpace(opts.InitAdminPassword) != "" {
		hash, herr := hashPassword(opts.InitAdminPassword)
		if herr != nil {
			return nil, "", herr
		}
		s.data.Admin = AdminConfig{
			Username:     initUser,
			PasswordHash: hash,
			UpdatedAt:    s.now().UTC(),
		}
		dirty = true
	} else if s.data.Admin.PasswordHash == "" {
		pw := strings.TrimSpace(opts.InitAdminPassword)
		if pw == "" {
			pw, err = randomReadableSecret(20)
			if err != nil {
				return nil, "", err
			}
			generatedPassword = pw
		}
		hash, herr := hashPassword(pw)
		if herr != nil {
			return nil, "", herr
		}
		s.data.Admin = AdminConfig{
			Username:     initUser,
			PasswordHash: hash,
			UpdatedAt:    s.now().UTC(),
		}
		dirty = true
	}

	// Seed Gitee config from env only if fields are currently empty.
	if s.data.Gitee.ClientID == "" && strings.TrimSpace(opts.InitGiteeClientID) != "" {
		s.data.Gitee.ClientID = strings.TrimSpace(opts.InitGiteeClientID)
		dirty = true
	}
	if s.data.Gitee.ClientSecret == "" && strings.TrimSpace(opts.InitGiteeClientSecret) != "" {
		s.data.Gitee.ClientSecret = strings.TrimSpace(opts.InitGiteeClientSecret)
		dirty = true
	}
	if strings.TrimSpace(opts.InitGiteeScope) != "" && s.data.Gitee.Scope == defaultScope {
		s.data.Gitee.Scope = strings.TrimSpace(opts.InitGiteeScope)
		dirty = true
	}
	if s.data.Gitee.PublicBaseURL == "" && strings.TrimSpace(opts.InitPublicBaseURL) != "" {
		if norm, nerr := NormalizeBaseURL(opts.InitPublicBaseURL); nerr == nil {
			s.data.Gitee.PublicBaseURL = norm
			dirty = true
		}
	}

	if dirty {
		if err := s.saveLocked(); err != nil {
			return nil, "", err
		}
	}
	return s, generatedPassword, nil
}

func (s *Store) VerifyAdmin(username, password string) bool {
	s.mu.RLock()
	cfg := s.data.Admin
	s.mu.RUnlock()

	userOK := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(username)), []byte(cfg.Username)) == 1
	passOK := verifyPassword(password, cfg.PasswordHash)
	return userOK && passOK
}

func (s *Store) AdminUsername() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.Admin.Username
}

func (s *Store) ChangeAdminPassword(currentPassword, newPassword string) error {
	if len(newPassword) < 8 {
		return fmt.Errorf("%w: 新密码长度不能少于 8 位", ErrInvalidParameter)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if !verifyPassword(currentPassword, s.data.Admin.PasswordHash) {
		return ErrInvalidPassword
	}
	hash, err := hashPassword(newPassword)
	if err != nil {
		return err
	}
	s.data.Admin.PasswordHash = hash
	s.data.Admin.UpdatedAt = s.now().UTC()
	return s.saveLocked()
}

func (s *Store) GetGitee() GiteeConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.Gitee
}

type GiteeUpdate struct {
	ClientID      string
	ClientSecret  string
	ClearSecret   bool
	Scope         string
	PublicBaseURL string
}

func (s *Store) UpdateGitee(u GiteeUpdate) (GiteeConfig, error) {
	normURL := ""
	if strings.TrimSpace(u.PublicBaseURL) != "" {
		var err error
		normURL, err = NormalizeBaseURL(u.PublicBaseURL)
		if err != nil {
			return GiteeConfig{}, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.data.Gitee.ClientID = strings.TrimSpace(u.ClientID)
	if u.ClearSecret {
		s.data.Gitee.ClientSecret = ""
	} else if sec := strings.TrimSpace(u.ClientSecret); sec != "" {
		s.data.Gitee.ClientSecret = sec
	}
	scope := strings.TrimSpace(u.Scope)
	if scope == "" {
		scope = defaultScope
	}
	s.data.Gitee.Scope = scope
	s.data.Gitee.PublicBaseURL = normURL
	s.data.Gitee.UpdatedAt = s.now().UTC()

	if err := s.saveLocked(); err != nil {
		return GiteeConfig{}, err
	}
	return s.data.Gitee, nil
}

func (s *Store) CreateToken(name string, expiresInDays int) (plaintext string, view TokenView, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", TokenView{}, fmt.Errorf("%w: Token 名称不能为空", ErrInvalidParameter)
	}
	if len([]rune(name)) > 80 {
		return "", TokenView{}, fmt.Errorf("%w: Token 名称最多 80 个字符", ErrInvalidParameter)
	}
	if expiresInDays < 0 || expiresInDays > 3650 {
		return "", TokenView{}, fmt.Errorf("%w: 有效期天数须在 0–3650 之间（0 表示永不过期）", ErrInvalidParameter)
	}

	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return "", TokenView{}, err
	}
	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", TokenView{}, err
	}
	plaintext = tokenPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	hash := sha256Hex(plaintext)
	prefix := plaintext
	if len(prefix) > 14 {
		prefix = prefix[:14] + "…"
	}

	now := s.now().UTC()
	rec := TokenRecord{
		ID:        "tok_" + hex.EncodeToString(idBytes),
		Name:      name,
		Prefix:    prefix,
		Hash:      hash,
		CreatedAt: now,
	}
	if expiresInDays > 0 {
		exp := now.Add(time.Duration(expiresInDays) * 24 * time.Hour)
		rec.ExpiresAt = &exp
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Tokens = append(s.data.Tokens, rec)
	if err := s.saveLocked(); err != nil {
		return "", TokenView{}, err
	}
	return plaintext, tokenToView(rec, now), nil
}

func (s *Store) ListTokens() []TokenView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now().UTC()
	out := make([]TokenView, 0, len(s.data.Tokens))
	for _, rec := range s.data.Tokens {
		out = append(out, tokenToView(rec, now))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Store) TokenCount() (total, active int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now().UTC()
	total = len(s.data.Tokens)
	for _, rec := range s.data.Tokens {
		if rec.ExpiresAt == nil || !now.After(*rec.ExpiresAt) {
			active++
		}
	}
	return total, active
}

func (s *Store) DeleteToken(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, rec := range s.data.Tokens {
		if rec.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrNotFound
	}
	s.data.Tokens = append(s.data.Tokens[:idx], s.data.Tokens[idx+1:]...)
	return s.saveLocked()
}

// AuthenticateToken validates a bearer token and records usage stats.
func (s *Store) AuthenticateToken(rawToken string) (TokenView, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return TokenView{}, ErrInvalidToken
	}
	sum := sha256Hex(rawToken)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	matchIdx := -1
	for i := range s.data.Tokens {
		if subtle.ConstantTimeCompare([]byte(sum), []byte(s.data.Tokens[i].Hash)) == 1 {
			matchIdx = i
		}
	}
	if matchIdx < 0 {
		return TokenView{}, ErrInvalidToken
	}
	rec := &s.data.Tokens[matchIdx]
	if rec.ExpiresAt != nil && now.After(*rec.ExpiresAt) {
		return TokenView{}, ErrTokenExpired
	}
	rec.LastUsedAt = &now
	rec.UseCount++
	// Debounce usage-only writes to avoid disk thrashing on 2s polling.
	if now.Sub(s.lastFlushAt) >= usageFlushDelay {
		_ = s.saveLocked()
	}
	return tokenToView(*rec, now), nil
}

// Flush persists any buffered usage counters to disk (safe to call on shutdown).
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create store dir: %w", err)
	}
	buf, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal store: %w", err)
	}
	buf = append(buf, '\n')

	tmp := fmt.Sprintf("%s.tmp.%d", s.path, time.Now().UnixNano())
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp store: %w", err)
	}
	if _, err := f.Write(buf); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp store: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp store: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp store: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename store: %w", err)
	}
	s.lastFlushAt = s.now().UTC()
	return nil
}

func NormalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%w: 对外访问地址须为合法的 http(s):// 地址", ErrInvalidParameter)
	}
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func tokenToView(rec TokenRecord, now time.Time) TokenView {
	return TokenView{
		ID:         rec.ID,
		Name:       rec.Name,
		Prefix:     rec.Prefix,
		CreatedAt:  rec.CreatedAt,
		ExpiresAt:  rec.ExpiresAt,
		LastUsedAt: rec.LastUsedAt,
		UseCount:   rec.UseCount,
		Expired:    rec.ExpiresAt != nil && now.After(*rec.ExpiresAt),
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iter, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		pbkdf2Iter,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

func verifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 10000 || iter > 5000000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(expected) == 0 {
		return false
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, iter, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(dk, expected) == 1
}

func randomReadableSecret(length int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	buf := make([]byte, length)
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(buf), nil
}
