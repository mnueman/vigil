package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/acornbill/ledger/internal/billing"
	"github.com/acornbill/ledger/internal/payments"
	"github.com/acornbill/ledger/internal/store"
	"github.com/acornbill/ledger/internal/views"
)

type invoiceResponse struct {
	*billing.Invoice
	HostedURL string `json:"hosted_url,omitempty"`
}

func (a *API) invoiceResponse(inv *billing.Invoice) invoiceResponse {
	resp := invoiceResponse{Invoice: inv}
	if inv.ShareToken != "" {
		resp.HostedURL = a.cfg.PublicURL + "/p/" + inv.ShareToken
	}
	return resp
}

// loadInvoice fetches one of the caller's invoices named by the {id} path value
// and writes the error response itself when that fails.
func (a *API) loadInvoice(w http.ResponseWriter, r *http.Request) (*billing.Invoice, bool) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	inv, err := a.store.Invoices.Get(r.Context(), principal(r).TenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "invoice not found")
		return nil, false
	}
	if err != nil {
		a.internalError(w, r, err)
		return nil, false
	}
	return inv, true
}

func (a *API) handleListInvoices(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	q := r.URL.Query()

	f := store.InvoiceFilter{Page: store.Page{Limit: 50}}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return
		}
		f.Limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "offset must be a non-negative integer")
			return
		}
		f.Offset = n
	}
	switch s := billing.Status(q.Get("status")); s {
	case "", billing.StatusDraft, billing.StatusOpen, billing.StatusPaid, billing.StatusVoid:
		f.Status = string(s)
	default:
		writeError(w, http.StatusBadRequest, "unknown status")
		return
	}
	if v := q.Get("customer_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "invalid customer_id")
			return
		}
		f.CustomerID = id
	}

	invoices, err := a.store.Invoices.List(r.Context(), p.TenantID, f)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list(invoices))
}

type lineRequest struct {
	Description string `json:"description"`
	Quantity    int32  `json:"quantity"`
	UnitAmount  int64  `json:"unit_amount"`
	TaxRateBP   int32  `json:"tax_rate_bp"`
}

type createInvoiceRequest struct {
	CustomerID int64         `json:"customer_id"`
	Currency   string        `json:"currency"`
	Notes      string        `json:"notes"`
	Lines      []lineRequest `json:"lines"`
}

func (a *API) handleCreateInvoice(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var req createInvoiceRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := a.store.Customers.Get(r.Context(), p.TenantID, req.CustomerID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnprocessableEntity, "unknown customer")
			return
		}
		a.internalError(w, r, err)
		return
	}

	inv := &billing.Invoice{
		TenantID:   p.TenantID,
		CustomerID: req.CustomerID,
		Currency:   strings.ToUpper(req.Currency),
		Notes:      req.Notes,
	}
	for _, l := range req.Lines {
		inv.Lines = append(inv.Lines, billing.Line{
			Description: l.Description,
			Quantity:    l.Quantity,
			UnitAmount:  l.UnitAmount,
			TaxRateBP:   l.TaxRateBP,
		})
	}
	if err := billing.ValidateDraft(inv); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := a.store.Invoices.CreateDraft(r.Context(), inv); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, a.invoiceResponse(inv))
}

func (a *API) handleGetInvoice(w http.ResponseWriter, r *http.Request) {
	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, a.invoiceResponse(inv))
}

// handleUpdateLine replaces one line of a draft invoice.
func (a *API) handleUpdateLine(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	lineID, err := pathID(r, "lineID")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req lineRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	line := billing.Line{
		Description: req.Description,
		Quantity:    req.Quantity,
		UnitAmount:  req.UnitAmount,
		TaxRateBP:   req.TaxRateBP,
	}
	if err := billing.ValidateLine(line); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}
	if inv.Status != billing.StatusDraft {
		writeError(w, http.StatusConflict, "only draft invoices can be edited")
		return
	}

	err = a.store.Invoices.UpdateLine(r.Context(), p.TenantID, inv.ID, lineID, line)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "line not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}

	if inv, err = a.store.Invoices.Get(r.Context(), p.TenantID, inv.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.invoiceResponse(inv))
}

type finalizeRequest struct {
	DueInDays int `json:"due_in_days"`
}

func (a *API) handleFinalizeInvoice(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var req finalizeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.DueInDays == 0 {
		req.DueInDays = 30
	}
	if req.DueInDays < 1 || req.DueInDays > 365 {
		writeError(w, http.StatusUnprocessableEntity, "due_in_days must be between 1 and 365")
		return
	}

	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}
	if inv.Status != billing.StatusDraft {
		writeError(w, http.StatusConflict, "only draft invoices can be finalized")
		return
	}

	token, err := newShareToken()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	issue := time.Now().UTC().Truncate(24 * time.Hour)
	due := issue.AddDate(0, 0, req.DueInDays)
	err = a.store.Invoices.Finalize(r.Context(), p.TenantID, inv.ID, token, issue, due)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "only draft invoices can be finalized")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}

	if inv, err = a.store.Invoices.Get(r.Context(), p.TenantID, inv.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.emit(r.Context(), p.TenantID, "invoice.finalized", inv)
	writeJSON(w, http.StatusOK, a.invoiceResponse(inv))
}

func (a *API) handleVoidInvoice(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}
	err := a.store.Invoices.Void(r.Context(), p.TenantID, inv.ID)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "only open invoices without payments can be voided")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	inv.Status = billing.StatusVoid
	a.emit(r.Context(), p.TenantID, "invoice.voided", inv)
	writeJSON(w, http.StatusOK, a.invoiceResponse(inv))
}

func (a *API) handleInvoicePDF(w http.ResponseWriter, r *http.Request) {
	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}
	page, err := a.invoicePage(r.Context(), inv)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	path, err := a.pdf.Render(r.Context(), page)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	servePDF(w, r, path, pdfFilename(inv))
}

type refundRequest struct {
	Amount int64 `json:"amount"`
}

func (a *API) handleRefundInvoice(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var req refundRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}

	refundable := inv.Refundable()
	if req.Amount == 0 {
		req.Amount = refundable
	}
	if req.Amount <= 0 || req.Amount > refundable {
		writeError(w, http.StatusUnprocessableEntity, "amount must be positive and at most the refundable amount")
		return
	}

	ref, err := a.store.Invoices.LatestPaymentRef(r.Context(), p.TenantID, inv.ID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusConflict, "invoice has no payments")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}

	key := fmt.Sprintf("refund-%d-%d-%d", inv.ID, inv.AmountRefunded, req.Amount)
	refund, err := a.payments.Refund(r.Context(), ref, req.Amount, key)
	if err != nil {
		var apiErr *payments.APIError
		if errors.As(err, &apiErr) && apiErr.Status < 500 {
			writeError(w, http.StatusUnprocessableEntity, "refund rejected by payment provider: "+apiErr.Message)
			return
		}
		a.internalError(w, r, err)
		return
	}
	if err := a.store.Invoices.RecordRefund(r.Context(), p.TenantID, inv.ID, req.Amount, refund.ID); err != nil {
		a.internalError(w, r, err)
		return
	}

	if inv, err = a.store.Invoices.Get(r.Context(), p.TenantID, inv.ID); err == nil {
		a.emit(r.Context(), p.TenantID, "invoice.refunded", inv)
	}
	writeJSON(w, http.StatusCreated, refund)
}

// invoicePage loads what the invoice template needs besides the invoice itself.
func (a *API) invoicePage(ctx context.Context, inv *billing.Invoice) (views.InvoicePage, error) {
	tenant, err := a.store.Tenants.Get(ctx, inv.TenantID)
	if err != nil {
		return views.InvoicePage{}, err
	}
	customer, err := a.store.Customers.Get(ctx, inv.TenantID, inv.CustomerID)
	if err != nil {
		return views.InvoicePage{}, err
	}
	return views.InvoicePage{Tenant: tenant, Customer: customer, Invoice: inv}, nil
}

func pdfFilename(inv *billing.Invoice) string {
	if inv.Number != "" {
		return "invoice-" + inv.Number + ".pdf"
	}
	return fmt.Sprintf("draft-%d.pdf", inv.ID)
}

func servePDF(w http.ResponseWriter, r *http.Request, path, filename string) {
	f, err := os.Open(path)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, filename, info.ModTime(), f)
}

func newShareToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
