// Package vevos implements a server-side OIDC client for Vevos.
package vevos

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	// SigningAlgorithm must match the algorithm registered for this client in Vevos.
	// The default is RS256.
	SigningAlgorithm string
}

const (
	RS256   = "RS256"
	MLDSA87 = "ML-DSA-87"
)

// Transaction must be stored server-side, tied to the browser session, and
// consumed exactly once, including on an unsuccessful callback.
type Transaction struct {
	State    string
	Nonce    string
	Verifier string
}

type Client struct {
	config   Config
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	http     *http.Client
}

type Result struct {
	Token   *oauth2.Token
	IDToken *oidc.IDToken
}

func validateURL(raw string, issuer bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return errors.New("invalid URL")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || (u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return errors.New("HTTPS is required except for loopback development")
		}
	}
	if issuer && (u.RawQuery != "" || strings.HasSuffix(raw, "/")) {
		return errors.New("issuer must not contain a query or trailing slash")
	}
	return nil
}

// New discovers Vevos endpoints and pins the configured ID token algorithm.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.ClientID == "" {
		return nil, errors.New("client ID is required")
	}
	if err := validateURL(cfg.Issuer, true); err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	if err := validateURL(cfg.RedirectURI, false); err != nil {
		return nil, fmt.Errorf("redirect URI: %w", err)
	}
	if cfg.SigningAlgorithm == "" {
		cfg.SigningAlgorithm = RS256
	}
	if cfg.SigningAlgorithm != RS256 && cfg.SigningAlgorithm != MLDSA87 {
		return nil, fmt.Errorf("unsupported ID token algorithm %q", cfg.SigningAlgorithm)
	}
	// go-jose cannot decode Vevos's AKP keys; only RSA keys are relevant to
	// the explicitly allowed RS256 verifier.
	httpClient := &http.Client{Transport: rsaKeyTransport{base: http.DefaultTransport}, Timeout: 10 * time.Second}
	ctx = oidc.ClientContext(ctx, httpClient)
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	verifier := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{RS256}})
	if cfg.SigningAlgorithm == MLDSA87 {
		var metadata struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := provider.Claims(&metadata); err != nil {
			return nil, fmt.Errorf("OIDC metadata: %w", err)
		}
		if err := validateURL(metadata.JWKSURI, false); err != nil {
			return nil, fmt.Errorf("JWKS URI: %w", err)
		}
		keys := &mldsaKeySet{url: metadata.JWKSURI, client: &http.Client{Timeout: 10 * time.Second}}
		verifier = oidc.NewVerifier(cfg.Issuer, keys, &oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{MLDSA87}})
	}
	return &Client{
		config: cfg,
		oauth: oauth2.Config{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret,
			RedirectURL: cfg.RedirectURI, Endpoint: endpoint, Scopes: []string{oidc.ScopeOpenID, "email", "profile"}},
		verifier: verifier,
		http:     httpClient,
	}, nil
}

func randomValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (c *Client) Start() (string, Transaction, error) {
	var t Transaction
	var err error
	if t.State, err = randomValue(); err != nil {
		return "", Transaction{}, err
	}
	if t.Nonce, err = randomValue(); err != nil {
		return "", Transaction{}, err
	}
	if t.Verifier, err = randomValue(); err != nil {
		return "", Transaction{}, err
	}
	challenge := sha256.Sum256([]byte(t.Verifier))
	return c.oauth.AuthCodeURL(t.State, oidc.Nonce(t.Nonce),
		oauth2.SetAuthURLParam("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:])),
		oauth2.SetAuthURLParam("code_challenge_method", "S256")), t, nil
}

// Complete validates the callback and ID token. The caller must atomically
// remove the transaction from its server-side store before calling Complete.
func (c *Client) Complete(ctx context.Context, values url.Values, t Transaction) (*Result, error) {
	if t.State == "" || t.Nonce == "" || t.Verifier == "" ||
		len(values["state"]) != 1 || subtle.ConstantTimeCompare([]byte(values.Get("state")), []byte(t.State)) != 1 {
		return nil, errors.New("invalid login transaction or state")
	}
	if len(values["error"]) != 0 {
		return nil, fmt.Errorf("authorization failed: %s", values.Get("error"))
	}
	if len(values["code"]) != 1 || values.Get("code") == "" {
		return nil, errors.New("missing or ambiguous authorization code")
	}
	token, err := c.oauth.Exchange(oidc.ClientContext(ctx, c.http), values.Get("code"), oauth2.SetAuthURLParam("code_verifier", t.Verifier))
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, errors.New("missing ID token")
	}
	idToken, err := c.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("ID token verification: %w", err)
	}
	if idToken.Subject == "" || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(t.Nonce)) != 1 {
		return nil, errors.New("invalid ID token subject or nonce")
	}
	var claims struct {
		AuthorizedParty string          `json:"azp"`
		IssuedAt        *int64          `json:"iat"`
		AccessTokenHash json.RawMessage `json:"at_hash"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("invalid ID token claims: %w", err)
	}
	if claims.IssuedAt == nil || (claims.AuthorizedParty != "" && claims.AuthorizedParty != c.config.ClientID) ||
		(len(idToken.Audience) > 1 && claims.AuthorizedParty != c.config.ClientID) ||
		(c.config.SigningAlgorithm == MLDSA87 && claims.AccessTokenHash != nil) {
		return nil, errors.New("invalid or unsupported ID token claims")
	}
	return &Result{Token: token, IDToken: idToken}, nil
}

// LogoutURL constructs a browser redirect; the caller must end its local session.
func (c *Client) LogoutURL(postLogoutRedirectURI string) (string, error) {
	if err := validateURL(postLogoutRedirectURI, false); err != nil {
		return "", fmt.Errorf("post-logout redirect URI: %w", err)
	}
	q := url.Values{"client_id": {c.config.ClientID}, "post_logout_redirect_uri": {postLogoutRedirectURI}}
	return c.config.Issuer + "/oidc/logout?" + q.Encode(), nil
}

type rsaKeyTransport struct{ base http.RoundTripper }

func (t rsaKeyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.HasSuffix(req.URL.Path, "/.well-known/jwks.json") {
		return resp, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 1<<20 {
		return nil, errors.New("JWKS exceeds size limit")
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("invalid JWKS: %w", err)
	}
	keys := make([]json.RawMessage, 0, len(set.Keys))
	for _, raw := range set.Keys {
		var key struct {
			Kty string `json:"kty"`
		}
		if err := json.Unmarshal(raw, &key); err != nil {
			return nil, fmt.Errorf("invalid JWK: %w", err)
		}
		if key.Kty == "RSA" {
			keys = append(keys, raw)
		}
	}
	filtered, err := json.Marshal(struct {
		Keys []json.RawMessage `json:"keys"`
	}{keys})
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(strings.NewReader(string(filtered)))
	resp.ContentLength = int64(len(filtered))
	resp.Header.Del("Content-Length")
	return resp, nil
}
