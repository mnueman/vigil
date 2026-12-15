package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLogPathHidesShareTokens(t *testing.T) {
	cases := map[string]string{
		"/p/abc":         "/p/{token}",
		"/p/abc/pdf":     "/p/{token}/pdf",
		"/v1/invoices/3": "/v1/invoices/3",
	}
	for in, want := range cases {
		if got := logPath(in); got != want {
			t.Errorf("logPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCORS(t *testing.T) {
	h := cors([]string{"https://app.acornbill.com"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("allowed origin preflight", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodOptions, "/v1/invoices", nil)
		req.Header.Set("Origin", "https://app.acornbill.com")
		req.Header.Set("Access-Control-Request-Method", "POST")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.acornbill.com" {
			t.Fatalf("Allow-Origin = %q", got)
		}
	})

	t.Run("preview origin", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/invoices", nil)
		req.Header.Set("Origin", "https://pr-1234.preview.acornbill.dev")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://pr-1234.preview.acornbill.dev" {
			t.Fatalf("Allow-Origin = %q", got)
		}
	})

	for _, origin := range []string{"https://evil.example", "https://app.acornbill.com.evil.example", "null"} {
		t.Run("rejects "+origin, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/invoices", nil)
			req.Header.Set("Origin", origin)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Fatalf("Allow-Origin = %q, want none", got)
			}
		})
	}
}

func TestCleanFilename(t *testing.T) {
	cases := map[string]string{
		"invoice.pdf":           "invoice.pdf",
		"../../etc/passwd":      "passwd",
		`C:\Users\a\report.pdf`: "report.pdf",
		"quote\"d\r\n.txt":      "quoted.txt",
		"":                      "attachment",
	}
	for in, want := range cases {
		if got := cleanFilename(in); got != want {
			t.Errorf("cleanFilename(%q) = %q, want %q", in, got, want)
		}
	}
}
