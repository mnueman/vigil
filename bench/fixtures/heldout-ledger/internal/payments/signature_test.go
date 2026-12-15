package payments

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"
)

func header(secret string, ts int64, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.%s", ts, body)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func TestVerifySignature(t *testing.T) {
	const secret = "whsec_paystream"
	now := time.Unix(1_700_000_000, 0)
	body := `{"type":"payment.succeeded"}`

	cases := []struct {
		name   string
		header string
		secret string
		want   error
	}{
		{"valid", header(secret, now.Unix(), body), secret, nil},
		{"second signature valid", "t=1700000000,v1=00ff," + header(secret, now.Unix(), body)[13:], secret, nil},
		{"wrong secret", header("other", now.Unix(), body), secret, ErrSignatureMismatch},
		{"too old", header(secret, now.Add(-10*time.Minute).Unix(), body), secret, ErrTimestampSkew},
		{"missing", "", secret, ErrMissingSignature},
		{"garbage", "nonsense", secret, ErrMalformedHeader},
		{"bad hex", "t=1700000000,v1=zz", secret, ErrMalformedHeader},
		{"no secret configured", header(secret, now.Unix(), body), "", ErrNoSecret},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := VerifySignature(c.header, []byte(body), c.secret, now, 5*time.Minute)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}
