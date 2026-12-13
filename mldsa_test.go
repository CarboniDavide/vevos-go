package vevos

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestMLDSALogin(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	var issuer, nonce, secret string
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	issuer = server.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/oidc/authorize",
			"token_endpoint": issuer + "/oidc/token", "jwks_uri": issuer + "/.well-known/jwks.json",
			"id_token_signing_alg_values_supported": []string{RS256, MLDSA87},
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			map[string]string{"kty": "RSA", "alg": RS256, "kid": "rsa"},
			map[string]string{"kty": "AKP", "alg": MLDSA87, "kid": "pq", "use": "sig", "pub": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())},
		}})
	})
	mux.HandleFunc("/oidc/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if r.Form.Get("client_id") != "app" || r.Form.Get("client_secret") != secret || r.Form.Get("code_verifier") == "" {
			t.Errorf("unexpected token request: %v", r.Form)
		}
		code := r.Form.Get("code")
		header := map[string]any{"alg": MLDSA87, "kid": "pq"}
		claims := map[string]any{"iss": issuer, "aud": "app", "sub": "user", "nonce": nonce, "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix()}
		switch code {
		case "bad-issuer":
			claims["iss"] = "https://other.example"
		case "bad-audience":
			claims["aud"] = "other"
		case "expired":
			claims["exp"] = time.Now().Add(-time.Hour).Unix()
		case "missing-iat":
			delete(claims, "iat")
		case "bad-azp":
			claims["aud"] = []string{"app", "other"}
			claims["azp"] = "other"
		case "at-hash":
			claims["at_hash"] = "unsupported"
		case "unknown-kid":
			header["kid"] = "unknown"
		case "bad-algorithm":
			header["alg"] = RS256
		case "critical":
			header["crit"] = []string{"unknown"}
			header["unknown"] = true
		}
		h, _ := json.Marshal(header)
		p, _ := json.Marshal(claims)
		signed := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
		sig, err := key.Sign(nil, []byte(signed), &mldsa.Options{})
		if err != nil {
			t.Error(err)
		}
		if code == "bad-signature" {
			sig[0] ^= 0xff
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"access","token_type":"Bearer","id_token":%q}`, signed+"."+base64.RawURLEncoding.EncodeToString(sig))
	})

	cfg := Config{Issuer: issuer, ClientID: "app", RedirectURI: issuer + "/callback", SigningAlgorithm: MLDSA87}
	client, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, transaction, err := client.Start()
	if err != nil {
		t.Fatal(err)
	}
	nonce = transaction.Nonce
	complete := func(code string) (*Result, error) {
		return client.Complete(context.Background(), url.Values{"state": {transaction.State}, "code": {code}}, transaction)
	}
	result, err := complete("ok")
	if err != nil || result.IDToken.Subject != "user" {
		t.Fatalf("ML-DSA login: %v", err)
	}
	for _, code := range []string{"bad-issuer", "bad-audience", "expired", "missing-iat", "bad-azp", "at-hash", "unknown-kid", "bad-algorithm", "critical", "bad-signature"} {
		if _, err := complete(code); err == nil {
			t.Errorf("%s was accepted", code)
		}
	}
	nonce = "wrong"
	if _, err := complete("ok"); err == nil {
		t.Error("incorrect nonce was accepted")
	}
	nonce = transaction.Nonce
	cfg.SigningAlgorithm = RS256
	rsaClient, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rsaClient.Complete(context.Background(), url.Values{"state": {transaction.State}, "code": {"ok"}}, transaction); err == nil {
		t.Error("ML-DSA token accepted when RS256 was configured")
	}
	cfg.SigningAlgorithm, cfg.ClientSecret, secret = MLDSA87, "secret", "secret"
	confidential, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := confidential.Complete(context.Background(), url.Values{"state": {transaction.State}, "code": {"ok"}}, transaction); err != nil {
		t.Fatalf("confidential ML-DSA client: %v", err)
	}
	cfg.SigningAlgorithm = "none"
	if _, err := New(context.Background(), cfg); err == nil {
		t.Error("unsupported algorithm accepted")
	}
}
