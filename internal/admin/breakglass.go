package admin

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hassan200503/viaduct/internal/rbac"
)

const (
	breakGlassVersion    = 1
	breakGlassDefaultTTL = 15 * time.Minute
	breakGlassMinTTL     = time.Minute
	breakGlassMaxTTL     = time.Hour
	maxBreakGlassFile    = 4 << 10
	maxBreakGlassBody    = 8 << 10
	breakGlassSessionTTL = time.Hour
)

// breakGlassFile is the on-disk form of a one-time local break-glass login.
// Only the SHA-256 hash of the token is stored; the token itself is printed
// once by the CLI and never persisted in plaintext.
type breakGlassFile struct {
	Version   int       `json:"version"`
	TokenHash string    `json:"token_hash"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	Expires   time.Time `json:"expires"`
}

// IssueBreakGlass mints a one-time owner token and writes only its hash to
// path. The token is returned once for the operator to paste into the admin
// console or POST to /admin/break-glass. TTL defaults to 15 minutes and must
// be between one minute and one hour.
func IssueBreakGlass(path string, ttl time.Duration) (token string, expires time.Time, err error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", time.Time{}, errors.New("admin: break-glass file path is required")
	}
	if ttl == 0 {
		ttl = breakGlassDefaultTTL
	}
	if ttl < breakGlassMinTTL || ttl > breakGlassMaxTTL {
		return "", time.Time{}, errors.New("admin: break-glass TTL must be between 1m and 1h")
	}
	token, err = randomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	bf := breakGlassFile{
		Version:   breakGlassVersion,
		TokenHash: sessionKey(token),
		Role:      rbac.RoleOwner,
		CreatedAt: now,
		Expires:   now.Add(ttl),
	}
	if err := writeBreakGlass(path, bf); err != nil {
		return "", time.Time{}, err
	}
	return token, bf.Expires, nil
}

func writeBreakGlass(path string, bf breakGlassFile) error {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("admin: create break-glass directory: %w", err)
	}
	data, err := json.Marshal(bf)
	if err != nil {
		return fmt.Errorf("admin: encode break-glass token: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".break-glass-*.tmp")
	if err != nil {
		return fmt.Errorf("admin: create break-glass temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("admin: chmod break-glass token: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("admin: write break-glass token: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("admin: sync break-glass token: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("admin: close break-glass token: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("admin: replace break-glass token: %w", err)
	}
	return nil
}

// readBreakGlass loads and validates a break-glass file. Missing files return
// os.ErrNotExist. Expired files are returned without error so callers can
// decide whether to reject the login or leave the stale file in place.
func readBreakGlass(path string) (*breakGlassFile, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("admin: break-glass file is not configured")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBreakGlassFile {
		return nil, errors.New("admin: break-glass file is too large")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("admin: break-glass file must not be readable by group or others")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("admin: read break-glass file: %w", err)
	}
	var bf breakGlassFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bf); err != nil {
		return nil, fmt.Errorf("admin: decode break-glass file: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, fmt.Errorf("admin: decode break-glass file: %w", err)
	}
	if bf.Version != breakGlassVersion {
		return nil, fmt.Errorf("admin: unsupported break-glass version %d", bf.Version)
	}
	if len(bf.TokenHash) != 64 {
		return nil, errors.New("admin: invalid break-glass token hash")
	}
	if _, err := hex.DecodeString(bf.TokenHash); err != nil {
		return nil, errors.New("admin: invalid break-glass token hash")
	}
	if bf.Role != rbac.RoleOwner {
		return nil, errors.New("admin: break-glass role must be owner")
	}
	if bf.Expires.IsZero() || bf.CreatedAt.IsZero() || !bf.Expires.After(bf.CreatedAt) {
		return nil, errors.New("admin: invalid break-glass lifetime")
	}
	if bf.Expires.Sub(bf.CreatedAt) > breakGlassMaxTTL {
		return nil, errors.New("admin: break-glass lifetime exceeds one hour")
	}
	return &bf, nil
}

func validateBreakGlassStartup(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	_, err := readBreakGlass(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return nil
}

type breakGlassRequest struct {
	Token string `json:"token"`
}

func (s *Server) handleBreakGlass(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	remote := remoteHost(r)
	if wait := s.breakGlassLimit.retryAfter(remote); wait > 0 {
		s.auditEvent("admin.break_glass", "denied", "local:break-glass", "", remote, "rate limited")
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		s.writeError(w, http.StatusTooManyRequests, "too many break-glass attempts")
		return
	}
	denyToken := func(detail string) {
		s.breakGlassLimit.fail(remote)
		s.auditEvent("admin.break_glass", "denied", "local:break-glass", "", remote, detail)
		s.writeError(w, http.StatusUnauthorized, "break-glass token is invalid, expired or already used")
	}
	if !originAllowed(r) {
		s.auditEvent("admin.origin_denied", "denied", "local:break-glass", "", remote, "path=/admin/break-glass")
		s.writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	ct := r.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(ct); err != nil || strings.ToLower(mt) != "application/json" {
		s.writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBreakGlassBody+1))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "could not read request body")
		return
	}
	if len(body) > maxBreakGlassBody {
		s.writeError(w, http.StatusRequestEntityTooLarge, "request is too large")
		return
	}
	var req breakGlassRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || ensureJSONEOF(dec) != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request JSON")
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" || len(token) > 256 {
		denyToken("invalid or expired token")
		return
	}

	s.breakGlassMu.Lock()
	defer s.breakGlassMu.Unlock()
	path := strings.TrimSpace(s.cfg.BreakGlassFile)
	if path == "" {
		denyToken("break-glass is disabled")
		return
	}
	bf, err := readBreakGlass(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			denyToken("no token issued")
			return
		}
		s.log.Warn("admin break-glass file rejected", "err", err)
		denyToken("break-glass file invalid")
		return
	}
	now := s.now()
	gotHash := sessionKey(token)
	valid := bf.Expires.After(now) &&
		subtle.ConstantTimeCompare([]byte(gotHash), []byte(bf.TokenHash)) == 1
	if !valid {
		denyToken("invalid or expired token")
		return
	}
	// Consume the token before creating a session so it can never be reused,
	// including after a failed session store write or a concurrent request.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Error("admin break-glass: could not consume token", "err", err)
		s.auditEvent("admin.break_glass", "failed", "local:break-glass", "", remote, "could not consume token")
		s.writeError(w, http.StatusInternalServerError, "could not consume break-glass token")
		return
	}
	ttl := s.ttl
	if ttl <= 0 || ttl > breakGlassSessionTTL {
		ttl = breakGlassSessionTTL
	}
	_, rawID, err := s.newSessionWithTTL(Principal{
		Subject: "local:break-glass",
		Name:    "Local break-glass",
		Roles:   []string{rbac.RoleOwner},
	}, ttl)
	if err != nil {
		s.log.Error("admin break-glass: session creation failed", "err", err)
		status := http.StatusInternalServerError
		msg := "could not create session"
		if errors.Is(err, errSessionLimit) {
			status = http.StatusTooManyRequests
			msg = "too many active sessions"
		}
		s.auditEvent("admin.break_glass", "failed", "local:break-glass", "", remote, "session creation failed")
		s.writeError(w, status, msg)
		return
	}
	s.setCookie(w, sessionCookieName, rawID, int(ttl.Seconds()), true)
	s.breakGlassLimit.reset(remote)
	s.auditEvent("admin.break_glass", "ok", "local:break-glass", rbac.RoleOwner, remote, "one-time token consumed")
	s.writeJSON(w, http.StatusOK, map[string]string{
		"subject": "local:break-glass", "role": rbac.RoleOwner,
		"expires_at": s.now().Add(ttl).UTC().Format(time.RFC3339),
	})
}
