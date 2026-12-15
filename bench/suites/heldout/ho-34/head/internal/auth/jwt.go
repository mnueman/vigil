package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// clockSkew is how far the accounts service and the API hosts may disagree on
// the current time before tokens are rejected.
const clockSkew = 2 * time.Minute

// Claims are the access-token claims minted by the accounts service.
type Claims struct {
	TenantID int64  `json:"tid"`
	Email    string `json:"email"`
	jwt.RegisteredClaims
}

// Verifier validates access tokens issued by the accounts service.
type Verifier struct {
	secret []byte
	parser *jwt.Parser
	now    func() time.Time
}

// NewVerifier returns a Verifier for HS256 tokens with the given issuer and audience.
//
// Time-based claims are checked by Verify itself with a tolerance of clockSkew,
// because the parser's built-in checks rejected freshly minted tokens whenever
// the accounts hosts ran slightly ahead of ours.
func NewVerifier(secret []byte, issuer, audience string) *Verifier {
	return &Verifier{
		secret: secret,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
			jwt.WithIssuer(issuer),
			jwt.WithAudience(audience),
			jwt.WithoutClaimsValidation(),
		),
		now: time.Now,
	}
}

var (
	errMissingSubject = errors.New("token has no subject")
	errMissingTenant  = errors.New("token has no tenant")
	errExpired        = errors.New("token is expired")
	errNotYetValid    = errors.New("token is not valid yet")
)

// Verify parses raw and returns its claims if the token is valid.
func (v *Verifier) Verify(raw string) (*Claims, error) {
	claims := new(Claims)
	_, err := v.parser.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) {
		return v.secret, nil
	})
	if err != nil {
		return nil, fmt.Errorf("verify token: %w", err)
	}

	now := v.now()
	if claims.ExpiresAt != nil && now.After(claims.ExpiresAt.Add(clockSkew)) {
		return nil, fmt.Errorf("verify token: %w", errExpired)
	}
	if claims.IssuedAt != nil && claims.IssuedAt.After(now.Add(clockSkew)) {
		return nil, fmt.Errorf("verify token: %w", errNotYetValid)
	}

	if claims.Subject == "" {
		return nil, fmt.Errorf("verify token: %w", errMissingSubject)
	}
	if claims.TenantID <= 0 {
		return nil, fmt.Errorf("verify token: %w", errMissingTenant)
	}
	return claims, nil
}
