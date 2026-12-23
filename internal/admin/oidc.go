package admin

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/rbac"
)

var errNoRole = errors.New("admin: identity has no mapped role")

const (
	discoveryTTL = 10 * time.Minute
	jwksTTL      = 10 * time.Minute
	oidcHTTPTime = 10 * time.Second
	maxOIDCBody  = 1 << 20
)

type discoveryDoc struct {
	Issuer        string `json:"issuer"`
	AuthEndpoint  string `json:"authorization_endpoint"`
	TokenEndpoint string `json:"token_endpoint"`
	JWKSURI       string `json:"jwks_uri"`
}

type idTokenHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type idTokenClaims struct {
	Iss   string          `json:"iss"`
	Sub   string          `json:"sub"`
	Aud   json.RawMessage `json:"aud"`
	Exp   float64         `json:"exp"`
	Iat   float64         `json:"iat"`
	Nonce string          `json:"nonce"`
	Email string          `json:"email"`
	Name  string          `json:"name"`
}

// identity is the authenticated administrator produced from a verified ID token.
type identity struct {
	Subject string
	Email   string
	Name    string
	Roles   []string
}

type oidcProvider struct {
	issuer       string
	clientID     string
	clientSecret string
	redirectURL  string
	scopes       []string
	groupsClaim  string
	roleMap      map[string]string
	defaultRole  string
	http         *http.Client

	mu      sync.Mutex
	disc    *discoveryDoc
	discAt  time.Time
	jwks    map[string]*rsa.PublicKey
	jwksAt  time.Time
	jwksURI string
	now     func() time.Time
}

func newOIDCProvider(c config.OIDCConfig) *oidcProvider {
	scopes := append([]string(nil), c.Scopes...)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	claim := c.GroupsClaim
	if claim == "" {
		claim = "groups"
	}
	roleMap := make(map[string]string, len(c.RoleMap))
	for k, v := range c.RoleMap {
		roleMap[k] = v
	}
	return &oidcProvider{
		issuer:       strings.TrimRight(c.Issuer, "/"),
		clientID:     c.ClientID,
		clientSecret: c.ClientSecret,
		redirectURL:  c.RedirectURL,
		scopes:       scopes,
		groupsClaim:  claim,
		roleMap:      roleMap,
		defaultRole:  c.DefaultRole,
		http: &http.Client{
			Timeout: oidcHTTPTime,
			// Never follow redirects on back-channel calls: a redirect could
			// leak the client secret or code to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now,
	}
}

func (p *oidcProvider) discover(ctx context.Context) (*discoveryDoc, error) {
	p.mu.Lock()
	if p.disc != nil && p.now().Sub(p.discAt) < discoveryTTL {
		d := *p.disc
		p.mu.Unlock()
		return &d, nil
	}
	p.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		p.issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("admin: oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("admin: oidc discovery returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCBody))
	if err != nil {
		return nil, fmt.Errorf("admin: oidc discovery read: %w", err)
	}
	var d discoveryDoc
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("admin: oidc discovery decode: %w", err)
	}
	if strings.TrimRight(d.Issuer, "/") != p.issuer {
		return nil, errors.New("admin: oidc discovery issuer does not match configured issuer")
	}
	for name, raw := range map[string]string{
		"authorization_endpoint": d.AuthEndpoint,
		"token_endpoint":         d.TokenEndpoint,
		"jwks_uri":               d.JWKSURI,
	} {
		if err := validateEndpointURL(raw); err != nil {
			return nil, fmt.Errorf("admin: oidc %s: %w", name, err)
		}
	}
	p.mu.Lock()
	p.disc = &d
	p.discAt = p.now()
	p.mu.Unlock()
	out := d
	return &out, nil
}

// validateEndpointURL accepts HTTPS URLs, or plain HTTP on a loopback host.
func validateEndpointURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil {
		return errors.New("invalid URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1" {
			return nil
		}
	}
	return errors.New("endpoint must use https")
}

func (p *oidcProvider) authCodeURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	d, err := p.discover(ctx)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", p.clientID)
	q.Set("redirect_uri", p.redirectURL)
	q.Set("scope", strings.Join(p.scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge(verifier))
	q.Set("code_challenge_method", "S256")
	sep := "?"
	if strings.Contains(d.AuthEndpoint, "?") {
		sep = "&"
	}
	return d.AuthEndpoint + sep + q.Encode(), nil
}

func codeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// exchangeAndVerify trades an authorization code (with PKCE) for an ID token
// and verifies the token's signature, issuer, audience, time and nonce.
func (p *oidcProvider) exchangeAndVerify(ctx context.Context, code, verifier, nonce string) (*identity, error) {
	d, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.redirectURL)
	form.Set("client_id", p.clientID)
	form.Set("code_verifier", verifier)
	if p.clientSecret != "" {
		form.Set("client_secret", p.clientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("admin: token exchange: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("admin: token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCBody)).Decode(&tok); err != nil {
		return nil, fmt.Errorf("admin: token endpoint decode: %w", err)
	}
	if tok.IDToken == "" {
		return nil, errors.New("admin: token endpoint returned no id_token")
	}
	return p.verifyIDToken(ctx, d, tok.IDToken, nonce)
}

func (p *oidcProvider) verifyIDToken(ctx context.Context, d *discoveryDoc, raw, nonce string) (*identity, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("admin: malformed id token")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("admin: malformed id token header")
	}
	var hdr idTokenHeader
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return nil, errors.New("admin: malformed id token header")
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("admin: unsupported id token algorithm %q (only RS256 is supported)", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("admin: malformed id token signature")
	}
	pub, err := p.publicKey(ctx, d, hdr.Kid)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("admin: id token signature is invalid")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("admin: malformed id token payload")
	}
	var claims idTokenClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, errors.New("admin: malformed id token claims")
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(payloadJSON, &all); err != nil {
		return nil, errors.New("admin: malformed id token claims")
	}
	if strings.TrimRight(claims.Iss, "/") != p.issuer {
		return nil, errors.New("admin: id token issuer mismatch")
	}
	if !audienceContains(claims.Aud, p.clientID) {
		return nil, errors.New("admin: id token audience mismatch")
	}
	now := p.now().Unix()
	if claims.Exp <= 0 || float64(now) > claims.Exp+60 {
		return nil, errors.New("admin: id token is expired")
	}
	if claims.Iat > 0 && float64(now)+300 < claims.Iat {
		return nil, errors.New("admin: id token issued in the future")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 || nonce == "" {
		return nil, errors.New("admin: id token nonce mismatch")
	}
	if strings.TrimSpace(claims.Sub) == "" || len(claims.Sub) > 256 {
		return nil, errors.New("admin: id token has no valid subject")
	}
	groups := extractGroups(all[p.groupsClaim])
	roles := p.rolesForGroups(groups)
	if len(roles) == 0 {
		return nil, errNoRole
	}
	id := &identity{Subject: claims.Sub, Roles: roles}
	if len(claims.Email) <= 256 {
		id.Email = claims.Email
	}
	if len(claims.Name) <= 256 {
		id.Name = claims.Name
	}
	return id, nil
}

func audienceContains(raw json.RawMessage, clientID string) bool {
	if len(raw) == 0 {
		return false
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return one == clientID
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		for _, a := range many {
			if a == clientID {
				return true
			}
		}
	}
	return false
}

func extractGroups(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil && one != "" {
		return []string{one}
	}
	var anyList []any
	if err := json.Unmarshal(raw, &anyList); err == nil {
		for _, v := range anyList {
			if s, ok := v.(string); ok {
				list = append(list, s)
			}
		}
	}
	return list
}

func (p *oidcProvider) rolesForGroups(groups []string) []string {
	seen := make(map[string]bool)
	for _, g := range groups {
		role, ok := p.roleMap[g]
		if ok && rbac.ValidRole(role) {
			seen[role] = true
		}
	}
	if len(seen) == 0 && p.defaultRole != "" && rbac.ValidRole(p.defaultRole) {
		seen[p.defaultRole] = true
	}
	roles := make([]string, 0, len(seen))
	for r := range seen {
		roles = append(roles, r)
	}
	return roles
}

func (p *oidcProvider) publicKey(ctx context.Context, d *discoveryDoc, kid string) (*rsa.PublicKey, error) {
	p.mu.Lock()
	if p.jwks != nil && p.now().Sub(p.jwksAt) < jwksTTL {
		if key, ok := p.jwks[kid]; ok && key != nil {
			p.mu.Unlock()
			return key, nil
		}
		if kid == "" && len(p.jwks) == 1 {
			for _, key := range p.jwks {
				p.mu.Unlock()
				return key, nil
			}
		}
	}
	p.mu.Unlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	// Re-check after waiting for the lock.
	if p.jwks != nil && p.now().Sub(p.jwksAt) < jwksTTL {
		if key, ok := p.jwks[kid]; ok && key != nil {
			return key, nil
		}
	}
	keys, err := p.fetchJWKS(ctx, d.JWKSURI)
	if err != nil {
		return nil, err
	}
	p.jwks = keys
	p.jwksAt = p.now()
	p.jwksURI = d.JWKSURI
	if key, ok := keys[kid]; ok && key != nil {
		return key, nil
	}
	if kid == "" && len(keys) == 1 {
		for _, key := range keys {
			return key, nil
		}
	}
	return nil, errors.New("admin: no matching signing key in the provider JWKS")
}

func (p *oidcProvider) fetchJWKS(ctx context.Context, uri string) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("admin: jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("admin: jwks endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCBody))
	if err != nil {
		return nil, fmt.Errorf("admin: jwks read: %w", err)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("admin: jwks decode: %w", err)
	}
	out := make(map[string]*rsa.PublicKey)
	for i, k := range doc.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nb) == 0 {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eb) == 0 || len(eb) > 4 {
			continue
		}
		n := new(big.Int).SetBytes(nb)
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		if n.BitLen() < 2048 || e < 3 || e > 1<<31-1 {
			continue
		}
		key := &rsa.PublicKey{N: n, E: e}
		kid := k.Kid
		if kid == "" {
			kid = fmt.Sprintf("#%d", i)
		}
		if kid == "" {
			continue
		}
		out[kid] = key
	}
	if len(out) == 0 {
		return nil, errors.New("admin: jwks has no usable RS256 key with at least 2048 bits")
	}
	return out, nil
}
