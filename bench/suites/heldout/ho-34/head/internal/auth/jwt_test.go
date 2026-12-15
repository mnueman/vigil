package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var testSecret = []byte(strings.Repeat("k", 32))

func sign(t *testing.T, method jwt.SigningMethod, claims jwt.Claims) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(method, claims).SignedString(testSecret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return tok
}

func validClaims() *Claims {
	now := time.Now()
	return &Claims{
		TenantID: 7,
		Email:    "ana@example.com",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://accounts.test",
			Subject:   "usr_123",
			Audience:  jwt.ClaimStrings{"ledger-api"},
			IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
	}
}

func TestVerify(t *testing.T) {
	v := NewVerifier(testSecret, "https://accounts.test", "ledger-api")

	t.Run("valid", func(t *testing.T) {
		c, err := v.Verify(sign(t, jwt.SigningMethodHS256, validClaims()))
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if c.TenantID != 7 || c.Subject != "usr_123" {
			t.Fatalf("unexpected claims %+v", c)
		}
	})

	rejected := map[string]func(c *Claims){
		"expired":          func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-10 * time.Minute)) },
		"issued in future": func(c *Claims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(10 * time.Minute)) },
		"no tenant":        func(c *Claims) { c.TenantID = 0 },
		"no subject":       func(c *Claims) { c.Subject = "" },
	}
	for name, mutate := range rejected {
		t.Run(name, func(t *testing.T) {
			c := validClaims()
			mutate(c)
			if _, err := v.Verify(sign(t, jwt.SigningMethodHS256, c)); err == nil {
				t.Fatal("expected error")
			}
		})
	}

	t.Run("other algorithm", func(t *testing.T) {
		if _, err := v.Verify(sign(t, jwt.SigningMethodHS512, validClaims())); err == nil {
			t.Fatal("expected HS512 token to be rejected")
		}
	})
}

func TestRoleAtLeast(t *testing.T) {
	if !RoleOwner.AtLeast(RoleAdmin) || !RoleAdmin.AtLeast(RoleAdmin) {
		t.Error("owner and admin should satisfy admin")
	}
	if RoleMember.AtLeast(RoleAdmin) || RoleViewer.AtLeast(RoleMember) {
		t.Error("lower roles should not satisfy higher ones")
	}
	if Role("superuser").AtLeast(RoleViewer) {
		t.Error("unknown roles must not satisfy anything")
	}
}

func TestVerifyToleratesClockSkew(t *testing.T) {
	v := NewVerifier(testSecret, "https://accounts.test", "ledger-api")
	c := validClaims()
	c.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Minute))
	c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute))
	if _, err := v.Verify(sign(t, jwt.SigningMethodHS256, c)); err != nil {
		t.Fatalf("token within skew rejected: %v", err)
	}
}
