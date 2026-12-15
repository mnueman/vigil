package auth

import (
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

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
}

// NewVerifier returns a Verifier for HS256 tokens with the given issuer and audience.
func NewVerifier(secret []byte, issuer, audience string) *Verifier {
	return &Verifier{
		secret: secret,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
			jwt.WithIssuer(issuer),
			jwt.WithAudience(audience),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
		),
	}
}

var (
	errMissingSubject = errors.New("token has no subject")
	errMissingTenant  = errors.New("token has no tenant")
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
	if claims.Subject == "" {
		return nil, fmt.Errorf("verify token: %w", errMissingSubject)
	}
	if claims.TenantID <= 0 {
		return nil, fmt.Errorf("verify token: %w", errMissingTenant)
	}
	return claims, nil
}
