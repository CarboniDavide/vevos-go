# Vevos Go SDK

A server-side OpenID Connect client for Go applications. It uses OIDC discovery
and the Authorization Code flow with PKCE S256, and verifies the ID token's
RS256 or ML-DSA-87 signature, issuer, audience, expiration, and nonce.

## Installation

After the repository and version tag are published:

```powershell
go get github.com/CarboniDavide/vevos-go@v0.1.0
```

The module requires Go 1.27 or later. Before publication, use a local `replace`
directive in the application being tested.

## Usage

Register a client in Vevos with an exact redirect URI. Public clients have no
secret; confidential clients must keep their secret on the server.

```go
client, err := vevos.New(ctx, vevos.Config{
    Issuer:           "https://auth.example.com",
    ClientID:         "my-app",
    ClientSecret:     os.Getenv("VEVOS_CLIENT_SECRET"), // Empty for public clients
    RedirectURI:      "https://app.example.com/auth/callback",
    SigningAlgorithm: vevos.MLDSA87, // Omit for RS256
})
if err != nil {
    return err
}
```

Import `github.com/CarboniDavide/vevos-go` as `vevos`. In a login handler, call
`client.Start()`: it returns a URL, a `Transaction`, and an error. Store the
transaction **on the server**, bound to the browser's session and with a short
expiration, then redirect the browser to the URL.

The signing algorithm must match the client's `id_token_signed_response_alg`
in Vevos. It defaults to RS256; `vevos.MLDSA87` enables ML-DSA-87. The SDK
rejects other algorithms and does not automatically fall back.

On the callback, retrieve and **atomically remove** the transaction from the
session, including when login fails, then call:

```go
result, err := client.Complete(r.Context(), r.URL.Query(), transaction)
if err != nil {
    return err // Reject the login and start a new flow.
}
// result.IDToken.Subject is the verified identity.
// result.IDToken.Claims(&claims) decodes other verified claims.
// result.Token contains the tokens: keep them on the server.
```

Never take the stored transaction from callback parameters, share it between
users, or allow it to be reused. The SDK does not manage sessions, cookies,
transaction expiration, or storage; these are the application's responsibility.
Use appropriately configured `HttpOnly`, `Secure`, and `SameSite` session
cookies, and protect the application against CSRF.

For logout, first end the local session, then redirect the browser to the URL
returned by `client.LogoutURL(postLogoutRedirectURI)`, checking for errors.
The redirect URI must be allowed by Vevos; Vevos may ask the user to confirm.

## Limitations

- The SDK is intended for backend applications. ML-DSA-87 ID tokens containing
  `at_hash` are rejected; Vevos does not currently issue this claim.
- ML-DSA-87 ID tokens are large. Do not store them in cookies.
- HTTPS is required for the issuer and redirect URIs, except for loopback HTTP
  during development.
- Confidential clients use `client_secret_post`.
- Vevos does not issue OIDC refresh tokens. Start a new login flow to renew
  tokens.
- Do not retry the same authorization code after an error or timeout; start a
  new flow.

## Tests

```powershell
go test ./...
```
