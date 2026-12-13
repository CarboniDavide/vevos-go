package vevos

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLogin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer, nonce, secret string
	var exchanged int
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	issuer = server.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/oidc/authorize",
			"token_endpoint": issuer + "/oidc/token", "jwks_uri": issuer + "/.well-known/jwks.json",
			"id_token_signing_alg_values_supported": []string{"RS256", "ML-DSA-87"},
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		e := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			map[string]string{"kty": "AKP", "alg": "ML-DSA-87", "kid": "pq", "pub": "AA"},
			map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "rsa", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": e},
		}})
	})
	mux.HandleFunc("/oidc/token", func(w http.ResponseWriter, r *http.Request) {
		exchanged++
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if r.Form.Get("code_verifier") == "" || r.Form.Get("client_id") != "app" || r.Form.Get("client_secret") != secret {
			t.Errorf("unexpected form: %v", r.Form)
		}
		claims := map[string]any{"iss": issuer, "aud": "app", "sub": "user", "nonce": nonce, "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix()}
		switch r.Form.Get("code") {
		case "bad-issuer":
			claims["iss"] = "https://other.example"
		case "bad-audience":
			claims["aud"] = "other"
		case "expired":
			claims["exp"] = time.Now().Add(-time.Hour).Unix()
		}
		header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "rsa"})
		payload, _ := json.Marshal(claims)
		encoded := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
		digest := sha256.Sum256([]byte(encoded))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Error(err)
		}
		if r.Form.Get("code") == "bad-signature" {
			sig[0] ^= 0xff
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"access","token_type":"Bearer","id_token":%q}`, encoded+"."+base64.RawURLEncoding.EncodeToString(sig))
	})

	for _, s := range []string{"", "secret"} {
		secret = s
		t.Run(fmt.Sprintf("secret=%t", s != ""), func(t *testing.T) {
			client, err := New(context.Background(), Config{Issuer: issuer, ClientID: "app", ClientSecret: secret, RedirectURI: issuer + "/callback"})
			if err != nil {
				t.Fatal(err)
			}
			authURL, tx, err := client.Start()
			if err != nil {
				t.Fatal(err)
			}
			parsed, _ := url.Parse(authURL)
			challenge := sha256.Sum256([]byte(tx.Verifier))
			if parsed.Query().Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) || parsed.Query().Get("code_challenge_method") != "S256" {
				t.Fatal("invalid PKCE challenge")
			}
			nonce = tx.Nonce
			result, err := client.Complete(context.Background(), url.Values{"state": {tx.State}, "code": {"ok"}}, tx)
			if err != nil || result.IDToken.Subject != "user" {
				t.Fatalf("login: %v", err)
			}
			before := exchanged
			if _, err := client.Complete(context.Background(), url.Values{"state": {"wrong"}, "code": {"ok"}}, tx); err == nil || exchanged != before {
				t.Fatal("invalid state was accepted or exchanged")
			}
			if _, err := client.Complete(context.Background(), url.Values{"state": {tx.State}, "code": {"bad-signature"}}, tx); err == nil {
				t.Fatal("invalid signature was accepted")
			}
			for _, code := range []string{"bad-issuer", "bad-audience", "expired"} {
				if _, err := client.Complete(context.Background(), url.Values{"state": {tx.State}, "code": {code}}, tx); err == nil {
					t.Fatalf("%s token was accepted", code)
				}
			}
			nonce = "wrong"
			if _, err := client.Complete(context.Background(), url.Values{"state": {tx.State}, "code": {"ok"}}, tx); err == nil {
				t.Fatal("invalid nonce was accepted")
			}
			logout, err := client.LogoutURL(issuer + "/signed-out")
			if err != nil || !strings.Contains(logout, "client_id=app") {
				t.Fatalf("logout URL: %q, %v", logout, err)
			}
		})
	}
}

func TestRejectInsecureURL(t *testing.T) {
	if _, err := New(context.Background(), Config{Issuer: "http://example.com", ClientID: "app", RedirectURI: "http://localhost/cb"}); err == nil {
		t.Fatal("insecure remote issuer was accepted")
	}
}
