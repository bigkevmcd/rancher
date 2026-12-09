package provider

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const approvalTestKID = "kid-1"

// staticKeys is a signingKeyGetter with one key.
type staticKeys struct {
	key *rsa.PrivateKey
	kid string
}

func (s staticKeys) GetSigningKey() (*rsa.PrivateKey, string, error) { return s.key, s.kid, nil }

func (s staticKeys) GetPublicKey(kid string) (*rsa.PublicKey, error) {
	if kid != s.kid {
		return nil, errors.New("public key not found")
	}
	return &s.key.PublicKey, nil
}

func newApprovalTestTokens(t *testing.T, now time.Time) (approvalTokens, staticKeys) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keys := staticKeys{key: key, kid: approvalTestKID}
	return approvalTokens{
		keys:   keys,
		issuer: func() string { return "https://rancher.example/oidc/ciba/channel" },
		now:    func() time.Time { return now },
	}, keys
}

func approvalTestNotification(now time.Time) Notification {
	return Notification{
		ID:        "req-1",
		Client:    "ops-agent",
		Subject:   NotificationSubject{ID: "u-abc", Username: "alice"},
		ExpiresAt: now.Add(2 * time.Minute),
	}
}

func TestApprovalTokenClaims(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tokens, keys := newApprovalTestTokens(t, now)

	signed, err := tokens.issue(approvalTestNotification(now))
	require.NoError(t, err)

	claims := jwt.MapClaims{}
	parsed, err := jwt.ParseWithClaims(signed, claims, func(*jwt.Token) (any, error) { return &keys.key.PublicKey, nil },
		jwt.WithTimeFunc(func() time.Time { return now }))
	require.NoError(t, err)
	assert.Equal(t, "RS256", parsed.Method.Alg())
	assert.Equal(t, approvalTestKID, parsed.Header["kid"])
	assert.Equal(t, "https://rancher.example/oidc/ciba/channel", claims["iss"])
	assert.Equal(t, "https://rancher.example/oidc/ciba/channel", claims["aud"])
	assert.Equal(t, "req-1", claims["jti"])
	assert.Equal(t, "ops-agent", claims["azp"])
	assert.Equal(t, "u-abc", claims["sub"])
	assert.EqualValues(t, now.Add(2*time.Minute).Unix(), claims["exp"])
	assert.Equal(t, approvalPurpose, claims[approvalPurposeClaim])
}

func TestApprovalTokenVerifyReturnsRequestAndUser(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tokens, _ := newApprovalTestTokens(t, now)
	signed, err := tokens.issue(approvalTestNotification(now))
	require.NoError(t, err)

	got, err := tokens.verify(signed)

	require.NoError(t, err)
	assert.Equal(t, approvalGrant{RequestID: "req-1", UserID: "u-abc"}, got)
}

func TestApprovalTokenVerifyRefusesAnExpiredToken(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tokens, _ := newApprovalTestTokens(t, now)
	signed, err := tokens.issue(approvalTestNotification(now))
	require.NoError(t, err)
	tokens.now = func() time.Time { return now.Add(3 * time.Minute) }

	_, err = tokens.verify(signed)

	assert.Error(t, err)
}

// signWith signs claims as the provider would sign any token.
func signWith(t *testing.T, keys staticKeys, method jwt.SigningMethod, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = keys.kid
	signed, err := token.SignedString(keys.key)
	require.NoError(t, err)
	return signed
}

func TestApprovalTokenVerifyRefusesAnIDToken(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tokens, keys := newApprovalTestTokens(t, now)
	// An ID token of the provider: signed by the same key, for a client, with no purpose.
	signed := signWith(t, keys, jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": tokens.issuer(), "aud": "client-abc", "sub": "u-abc", "jti": "req-1",
		"exp": now.Add(time.Minute).Unix(),
	})

	_, err := tokens.verify(signed)

	assert.Error(t, err)
}

func TestApprovalTokenVerifyRefusesAnotherIssuerOrAudience(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tokens, keys := newApprovalTestTokens(t, now)
	claims := func(iss, aud string) jwt.MapClaims {
		return jwt.MapClaims{
			"iss": iss, "aud": aud, "sub": "u-abc", "jti": "req-1", "exp": now.Add(time.Minute).Unix(),
			approvalPurposeClaim: approvalPurpose,
		}
	}

	_, err := tokens.verify(signWith(t, keys, jwt.SigningMethodRS256, claims("https://other.example", tokens.issuer())))
	assert.Error(t, err, "issuer")
	_, err = tokens.verify(signWith(t, keys, jwt.SigningMethodRS256, claims(tokens.issuer(), "https://other.example")))
	assert.Error(t, err, "audience")
	_, err = tokens.verify(signWith(t, keys, jwt.SigningMethodRS256, claims(tokens.issuer(), tokens.issuer())))
	assert.NoError(t, err, "control: the same claims with the right issuer and audience")
}

func TestApprovalTokenVerifyRefusesATokenWithoutRequestOrUser(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tokens, keys := newApprovalTestTokens(t, now)
	for name, claims := range map[string]jwt.MapClaims{
		"no jti": {"sub": "u-abc"},
		"no sub": {"jti": "req-1"},
	} {
		claims["iss"], claims["aud"], claims["exp"], claims[approvalPurposeClaim] =
			tokens.issuer(), tokens.issuer(), now.Add(time.Minute).Unix(), approvalPurpose
		_, err := tokens.verify(signWith(t, keys, jwt.SigningMethodRS256, claims))
		assert.Error(t, err, name)
	}
}

func TestApprovalTokenVerifyRefusesAnUnsignedOrUnknownlySignedToken(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tokens, keys := newApprovalTestTokens(t, now)
	claims := jwt.MapClaims{
		"iss": tokens.issuer(), "aud": tokens.issuer(), "sub": "u-abc", "jti": "req-1",
		"exp": now.Add(time.Minute).Unix(), approvalPurposeClaim: approvalPurpose,
	}

	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	_, err = tokens.verify(none)
	assert.Error(t, err, "alg none")

	_, err = tokens.verify(signWith(t, staticKeys{key: keys.key, kid: "unknown"}, jwt.SigningMethodRS256, claims))
	assert.Error(t, err, "unknown key ID")

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, err = tokens.verify(signWith(t, staticKeys{key: other, kid: approvalTestKID}, jwt.SigningMethodRS256, claims))
	assert.Error(t, err, "signed by another key")

	_, err = tokens.verify("not a token")
	assert.Error(t, err, "garbage")
}

func TestApprovalTokenIsNotIssuedWithoutAServerURL(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tokens, _ := newApprovalTestTokens(t, now)
	tokens.issuer = func() string { return keycloakIssuer("") }

	_, err := tokens.issue(approvalTestNotification(now))

	assert.Error(t, err, "a token with no issuer and audience would be taken for one of a receiver with the same setting")
	assert.Equal(t, "https://rancher.example/oidc/ciba/channel", keycloakIssuer("https://rancher.example/"))
}
