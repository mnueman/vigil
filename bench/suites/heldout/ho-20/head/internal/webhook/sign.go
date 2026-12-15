package webhook

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"time"
)

// SignatureHeader carries the delivery signature: "t=<unix seconds>,v1=<hex>".
const SignatureHeader = "X-Ledger-Signature"

// Sign returns the signature header value for body sent at ts. The MAC covers
// "<ts>.<body>" so receivers can reject replays of old deliveries.
func Sign(secret string, ts time.Time, body []byte) string {
	t := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// NewSecret returns a new random endpoint signing secret.
func NewSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "whsec_" + base64.RawURLEncoding.EncodeToString(b), nil
}

// VerifyLocalSignature checks header against body using secret, the way a
// receiver would. It is used by the "send test event" tooling and by tests.
// The comparison is constant time so it does not leak the expected MAC.
func VerifyLocalSignature(secret, header string, ts time.Time, body []byte) bool {
	expected := Sign(secret, ts, body)
	return hmac.Equal([]byte(header), []byte(expected))
}
