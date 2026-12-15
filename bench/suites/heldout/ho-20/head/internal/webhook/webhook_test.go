package webhook

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestValidateURL(t *testing.T) {
	good := []string{
		"https://hooks.example.com/ledger",
		"https://203.0.113.10:8443/hook",
	}
	for _, raw := range good {
		if _, err := ValidateURL(raw, false); err != nil {
			t.Errorf("ValidateURL(%q) = %v", raw, err)
		}
	}

	bad := []string{
		"http://hooks.example.com/ledger",
		"https://user:pass@hooks.example.com/",
		"https://localhost/hook",
		"https://127.0.0.1/hook",
		"https://10.1.2.3/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]/hook",
		"https://[::ffff:10.0.0.1]/hook",
		"https://100.64.0.7/hook",
		"https://metadata.google.internal/",
		"https://intranet/hook",
		"ftp://hooks.example.com/",
	}
	for _, raw := range bad {
		if _, err := ValidateURL(raw, false); err == nil {
			t.Errorf("ValidateURL(%q) succeeded, want error", raw)
		}
	}
}

func TestPublicAddr(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":         true,
		"2606:4700::1111": true,
		"192.168.1.1":     false,
		"172.16.0.1":      false,
		"fd00::1":         false,
		"fe80::1":         false,
		"0.0.0.0":         false,
		"64:ff9b::a00:1":  false,
	}
	for s, want := range cases {
		if got := PublicAddr(netip.MustParseAddr(s)); got != want {
			t.Errorf("PublicAddr(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestSafeClientRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	client := NewSafeClient(2*time.Second, false)
	_, err := client.Get(srv.URL)
	if !errors.Is(err, ErrPrivateAddress) {
		t.Fatalf("err = %v, want ErrPrivateAddress", err)
	}
}

func TestSendSignsPayload(t *testing.T) {
	var gotSig, gotEvent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get(SignatureHeader)
		gotEvent = r.Header.Get("X-Ledger-Event")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	s := NewSender(NewSafeClient(2*time.Second, true))
	s.now = func() time.Time { return time.Unix(1700000000, 0) }
	payload := []byte(`{"type":"invoice.paid"}`)
	err := s.Send(context.Background(), Delivery{ID: 9, URL: srv.URL, Secret: "whsec_test", Event: "invoice.paid", Payload: payload})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if want := Sign("whsec_test", time.Unix(1700000000, 0), payload); gotSig != want {
		t.Errorf("signature = %q, want %q", gotSig, want)
	}
	if gotEvent != "invoice.paid" {
		t.Errorf("event header = %q", gotEvent)
	}
}

func TestNewSecret(t *testing.T) {
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewSecret()
	if a == b || !strings.HasPrefix(a, "whsec_") || len(a) < 40 {
		t.Fatalf("unexpected secrets %q %q", a, b)
	}
}

func TestVerifyLocalSignature(t *testing.T) {
	ts := time.Unix(1700000500, 0)
	body := []byte(`{"type":"invoice.finalized"}`)
	sig := Sign("whsec_abc", ts, body)
	if !VerifyLocalSignature("whsec_abc", sig, ts, body) {
		t.Fatal("valid signature rejected")
	}
	if VerifyLocalSignature("whsec_abc", sig, ts.Add(time.Second), body) {
		t.Fatal("signature accepted for wrong timestamp")
	}
	if VerifyLocalSignature("whsec_other", sig, ts, body) {
		t.Fatal("signature accepted for wrong secret")
	}
}
