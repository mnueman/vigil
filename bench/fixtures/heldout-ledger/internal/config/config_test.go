package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func validEnv() map[string]string {
	return map[string]string{
		"DATABASE_URL":             "postgres://ledger@localhost/ledger?sslmode=disable",
		"LEDGER_JWT_SECRET":        strings.Repeat("s", 32),
		"LEDGER_ADMIN_TOKEN":       strings.Repeat("a", 40),
		"LEDGER_PUBLIC_URL":        "https://ledger.example.com/",
		"PAYSTREAM_WEBHOOK_SECRET": "whsec_test",
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Production() {
		t.Errorf("Env = %q, want production by default", cfg.Env)
	}
	if cfg.PublicURL != "https://ledger.example.com" {
		t.Errorf("PublicURL = %q", cfg.PublicURL)
	}
	if cfg.WebhookTimeout != 10*time.Second {
		t.Errorf("WebhookTimeout = %v", cfg.WebhookTimeout)
	}
	if cfg.AdminAddr != "127.0.0.1:9090" {
		t.Errorf("AdminAddr = %q", cfg.AdminAddr)
	}
}

func TestLoadRejectsShortSecrets(t *testing.T) {
	m := validEnv()
	m["LEDGER_JWT_SECRET"] = "short"
	if _, err := Load(env(m)); err == nil {
		t.Fatal("expected error for short JWT secret")
	}
}

func TestLoadPrivateWebhooksOnlyOutsideProduction(t *testing.T) {
	m := validEnv()
	m["LEDGER_ALLOW_PRIVATE_WEBHOOKS"] = "true"
	if _, err := Load(env(m)); err == nil {
		t.Fatal("expected error when enabling private webhooks in production")
	}

	m["LEDGER_ENV"] = "development"
	cfg, err := Load(env(m))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.AllowPrivateWebhooks {
		t.Error("AllowPrivateWebhooks = false, want true")
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" https://a.example.com, ,https://b.example.com ")
	if len(got) != 2 || got[0] != "https://a.example.com" || got[1] != "https://b.example.com" {
		t.Fatalf("splitList = %#v", got)
	}
}
