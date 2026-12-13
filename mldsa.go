package vevos

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// mldsaKeySet plugs the RFC 9964 signature into go-oidc's claim validation.
type mldsaKeySet struct {
	url    string
	client *http.Client
}

func (s *mldsaKeySet) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid compact JWT")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT header: %w", err)
	}
	var header struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
		B64  json.RawMessage `json:"b64"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("invalid JWT header: %w", err)
	}
	if header.Alg != MLDSA87 || header.Kid == "" || header.Crit != nil || header.B64 != nil {
		return nil, errors.New("unsupported JWT header")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT payload: %w", err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT signature: %w", err)
	}
	key, err := s.publicKey(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(key, []byte(parts[0]+"."+parts[1]), signature, &mldsa.Options{}); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 signature: %w", err)
	}
	return payload, nil
}

func (s *mldsaKeySet) publicKey(ctx context.Context, kid string) (*mldsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return nil, fmt.Errorf("read JWKS: %w", err)
	}
	if len(body) > 1<<20 {
		return nil, errors.New("JWKS exceeds size limit")
	}
	var set struct {
		Keys []struct {
			Kty    string   `json:"kty"`
			Alg    string   `json:"alg"`
			Kid    string   `json:"kid"`
			Use    string   `json:"use"`
			Pub    string   `json:"pub"`
			KeyOps []string `json:"key_ops"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("invalid JWKS: %w", err)
	}
	var pub string
	for _, k := range set.Keys {
		if k.Kid != kid || k.Kty != "AKP" || k.Alg != MLDSA87 || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if k.KeyOps != nil {
			valid := false
			for _, op := range k.KeyOps {
				valid = valid || op == "verify"
			}
			if !valid {
				continue
			}
		}
		if pub != "" || k.Pub == "" {
			return nil, errors.New("ambiguous or invalid ML-DSA-87 key")
		}
		pub = k.Pub
	}
	if pub == "" {
		return nil, fmt.Errorf("ML-DSA-87 key %q not found", kid)
	}
	bytes, err := base64.RawURLEncoding.DecodeString(pub)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 key encoding: %w", err)
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 key: %w", err)
	}
	return key, nil
}
