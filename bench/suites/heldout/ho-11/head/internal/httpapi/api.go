// Package httpapi exposes the ledger REST API, the hosted invoice pages and the
// internal admin endpoints.
package httpapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/acornbill/ledger/internal/auth"
	"github.com/acornbill/ledger/internal/billing"
	"github.com/acornbill/ledger/internal/config"
	"github.com/acornbill/ledger/internal/payments"
	"github.com/acornbill/ledger/internal/pdf"
	"github.com/acornbill/ledger/internal/storage"
	"github.com/acornbill/ledger/internal/store"
)

// Deps are the collaborators of the API.
type Deps struct {
	Config   *config.Config
	Logger   *slog.Logger
	Store    *store.Store
	Files    *storage.Disk
	Verifier *auth.Verifier
	PDF      *pdf.Renderer
	Payments *payments.Client
}

// API holds the HTTP handlers.
type API struct {
	cfg      *config.Config
	log      *slog.Logger
	store    *store.Store
	files    *storage.Disk
	verifier *auth.Verifier
	authn    *auth.Middleware
	pdf      *pdf.Renderer
	payments *payments.Client
}

// New returns an API wired to d.
func New(d Deps) *API {
	return &API{
		cfg:      d.Config,
		log:      d.Logger,
		store:    d.Store,
		files:    d.Files,
		verifier: d.Verifier,
		authn:    auth.NewMiddleware(d.Verifier, d.Store.Members, d.Logger),
		pdf:      d.PDF,
		payments: d.Payments,
	}
}

// Routes returns the handler for the public listener.
func (a *API) Routes() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated endpoints.
	mux.HandleFunc("GET /healthz", a.handleHealth)
	mux.HandleFunc("POST /v1/session", a.handleCreateSession)
	mux.HandleFunc("DELETE /v1/session", a.handleDeleteSession)
	mux.HandleFunc("POST /hooks/paystream", a.handlePaystreamWebhook)
	mux.HandleFunc("GET /p/{token}", a.handleHostedInvoice)
	mux.HandleFunc("GET /p/{token}/pdf", a.handleHostedInvoicePDF)

	viewer := a.withRole(auth.RoleViewer)
	member := a.withRole(auth.RoleMember)
	admin := a.withRole(auth.RoleAdmin)

	mux.Handle("GET /v1/customers", viewer(a.handleListCustomers))
	mux.Handle("POST /v1/customers", member(a.handleCreateCustomer))
	mux.Handle("GET /v1/customers/{id}", viewer(a.handleGetCustomer))
	mux.Handle("PUT /v1/customers/{id}", member(a.handleUpdateCustomer))

	mux.Handle("GET /v1/invoices", viewer(a.handleListInvoices))
	mux.Handle("POST /v1/invoices", member(a.handleCreateInvoice))
	mux.Handle("GET /v1/invoices/{id}", viewer(a.handleGetInvoice))
	mux.Handle("POST /v1/invoices/{id}/finalize", member(a.handleFinalizeInvoice))
	mux.Handle("POST /v1/invoices/{id}/void", admin(a.handleVoidInvoice))
	mux.Handle("GET /v1/invoices/{id}/pdf", viewer(a.handleInvoicePDF))
	mux.Handle("POST /v1/invoices/{id}/refunds", admin(a.handleRefundInvoice))

	mux.Handle("POST /v1/exports", member(a.handleCreateExport))
	mux.Handle("GET /v1/exports", viewer(a.handleListExports))
	mux.Handle("GET /v1/exports/download", viewer(a.handleDownloadExport))

	mux.Handle("GET /v1/invoices/{id}/attachments", viewer(a.handleListAttachments))
	mux.Handle("POST /v1/invoices/{id}/attachments", member(a.handleUploadAttachment))
	mux.Handle("GET /v1/attachments/{id}", viewer(a.handleDownloadAttachment))
	mux.Handle("DELETE /v1/attachments/{id}", member(a.handleDeleteAttachment))

	mux.Handle("GET /v1/webhooks", admin(a.handleListWebhooks))
	mux.Handle("POST /v1/webhooks", admin(a.handleCreateWebhook))
	mux.Handle("DELETE /v1/webhooks/{id}", admin(a.handleDeleteWebhook))

	mux.Handle("GET /v1/members", viewer(a.handleListMembers))
	mux.Handle("PUT /v1/members/{id}/role", admin(a.handleSetMemberRole))

	var h http.Handler = mux
	h = cors(a.cfg.CORSOrigins)(h)
	h = a.logRequests(h)
	h = recoverer(a.log)(h)
	h = requestID(h)
	return h
}

// AdminRoutes returns the handler for the internal admin listener.
func (a *API) AdminRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/tenants", a.handleAdminListTenants)
	mux.HandleFunc("POST /admin/tenants/{id}/suspend", a.handleAdminSuspendTenant)
	mux.HandleFunc("POST /admin/tenants/{id}/unsuspend", a.handleAdminUnsuspendTenant)
	mux.HandleFunc("POST /admin/deliveries/{id}/retry", a.handleAdminRetryDelivery)

	var h http.Handler = a.requireAdminToken(mux)
	h = a.logRequests(h)
	h = recoverer(a.log)(h)
	h = requestID(h)
	return h
}

func (a *API) withRole(role auth.Role) func(http.HandlerFunc) http.Handler {
	return func(h http.HandlerFunc) http.Handler {
		return a.authn.Authenticate(auth.RequireRole(role, h))
	}
}

func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := a.store.Ping(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// emit queues a webhook event about inv for the tenant's subscribed endpoints.
func (a *API) emit(ctx context.Context, tenantID int64, event string, inv *billing.Invoice) {
	payload, err := json.Marshal(map[string]any{
		"type":       event,
		"created_at": time.Now().UTC(),
		"invoice":    inv,
	})
	if err == nil {
		err = a.store.Webhooks.Enqueue(ctx, tenantID, event, payload)
	}
	if err != nil {
		a.log.Error("enqueue webhook event", "event", event, "tenant_id", tenantID, "err", err)
	}
}
