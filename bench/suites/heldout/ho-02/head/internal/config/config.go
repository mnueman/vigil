// Package config loads service configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime settings for the API server and the background worker.
type Config struct {
	Env       string
	Addr      string
	AdminAddr string
	PublicURL string

	DatabaseURL string
	DataDir     string

	JWTSecret   []byte
	JWTIssuer   string
	JWTAudience string
	AdminToken  string
	CORSOrigins []string

	PDFBinary string

	PaymentsAPIURL        string
	PaymentsAPIKey        string
	PaymentsWebhookSecret string

	WebhookTimeout       time.Duration
	AllowPrivateWebhooks bool
}

// Production reports whether the service runs with production settings.
func (c *Config) Production() bool { return c.Env == "production" }

// Load builds a Config from getenv (normally os.Getenv) and validates it.
func Load(getenv func(string) string) (*Config, error) {
	c := &Config{
		Env:                   valueOr(getenv("LEDGER_ENV"), "production"),
		Addr:                  valueOr(getenv("LEDGER_ADDR"), ":8080"),
		AdminAddr:             valueOr(getenv("LEDGER_ADMIN_ADDR"), "127.0.0.1:9090"),
		PublicURL:             strings.TrimRight(getenv("LEDGER_PUBLIC_URL"), "/"),
		DatabaseURL:           getenv("DATABASE_URL"),
		DataDir:               valueOr(getenv("LEDGER_DATA_DIR"), "/var/lib/ledger"),
		JWTSecret:             []byte(getenv("LEDGER_JWT_SECRET")),
		JWTIssuer:             valueOr(getenv("LEDGER_JWT_ISSUER"), "https://accounts.acornbill.com"),
		JWTAudience:           valueOr(getenv("LEDGER_JWT_AUDIENCE"), "ledger-api"),
		AdminToken:            getenv("LEDGER_ADMIN_TOKEN"),
		CORSOrigins:           splitList(getenv("LEDGER_CORS_ORIGINS")),
		PDFBinary:             valueOr(getenv("LEDGER_PDF_BIN"), "wkhtmltopdf"),
		PaymentsAPIURL:        valueOr(getenv("PAYSTREAM_API_URL"), "https://api.paystream.example/v1"),
		PaymentsAPIKey:        getenv("PAYSTREAM_API_KEY"),
		PaymentsWebhookSecret: getenv("PAYSTREAM_WEBHOOK_SECRET"),
		WebhookTimeout:        10 * time.Second,
	}

	if v := getenv("LEDGER_WEBHOOK_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("config: LEDGER_WEBHOOK_TIMEOUT: %w", err)
		}
		c.WebhookTimeout = d
	}
	if v := getenv("LEDGER_ALLOW_PRIVATE_WEBHOOKS"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("config: LEDGER_ALLOW_PRIVATE_WEBHOOKS: %w", err)
		}
		c.AllowPrivateWebhooks = b
	}

	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) validate() error {
	var errs []error
	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}
	if len(c.JWTSecret) < 32 {
		errs = append(errs, errors.New("LEDGER_JWT_SECRET must be at least 32 bytes"))
	}
	if len(c.AdminToken) < 32 {
		errs = append(errs, errors.New("LEDGER_ADMIN_TOKEN must be at least 32 characters"))
	}
	if c.PublicURL == "" {
		errs = append(errs, errors.New("LEDGER_PUBLIC_URL is required"))
	}
	if c.WebhookTimeout <= 0 || c.WebhookTimeout > time.Minute {
		errs = append(errs, errors.New("LEDGER_WEBHOOK_TIMEOUT must be between 0 and 1m"))
	}
	if c.Production() {
		if c.PaymentsWebhookSecret == "" {
			errs = append(errs, errors.New("PAYSTREAM_WEBHOOK_SECRET is required in production"))
		}
		if c.AllowPrivateWebhooks {
			errs = append(errs, errors.New("LEDGER_ALLOW_PRIVATE_WEBHOOKS cannot be enabled in production"))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("config: %w", errors.Join(errs...))
	}
	return nil
}

// LogValue implements slog.LogValuer so the effective configuration can be
// logged at startup. Secrets are redacted.
func (c *Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("env", c.Env),
		slog.String("addr", c.Addr),
		slog.String("admin_addr", c.AdminAddr),
		slog.String("public_url", c.PublicURL),
		slog.String("database_url", c.DatabaseURL),
		slog.String("data_dir", c.DataDir),
		slog.String("jwt_issuer", c.JWTIssuer),
		slog.String("jwt_audience", c.JWTAudience),
		slog.String("jwt_secret", redact(string(c.JWTSecret))),
		slog.String("admin_token", redact(c.AdminToken)),
		slog.Any("cors_origins", c.CORSOrigins),
		slog.String("pdf_binary", c.PDFBinary),
		slog.String("payments_api_url", c.PaymentsAPIURL),
		slog.String("payments_api_key", c.PaymentsAPIKey),
		slog.String("payments_webhook_secret", redact(c.PaymentsWebhookSecret)),
		slog.Duration("webhook_timeout", c.WebhookTimeout),
		slog.Bool("allow_private_webhooks", c.AllowPrivateWebhooks),
	)
}

func redact(s string) string {
	if s == "" {
		return "(unset)"
	}
	return "[redacted]"
}

func valueOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func splitList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
