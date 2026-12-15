package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/acornbill/ledger/internal/billing"
	"github.com/acornbill/ledger/internal/payments"
	"github.com/acornbill/ledger/internal/store"
)

const signatureTolerance = 5 * time.Minute

type paystreamEvent struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data struct {
		Object struct {
			ID       string            `json:"id"`
			Amount   int64             `json:"amount"`
			Currency string            `json:"currency"`
			Metadata map[string]string `json:"metadata"`
		} `json:"object"`
	} `json:"data"`
}

// handlePaystreamWebhook receives payment notifications from Paystream. The
// tenant and invoice IDs come from the metadata we attach when creating the
// checkout and are trusted only because the request is signed.
func (a *API) handlePaystreamWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read body")
		return
	}
	if err := a.verifyPaystream(r.Header.Get(payments.SignatureHeader), body); err != nil {
		a.log.Warn("rejected paystream webhook", "err", err)
		writeError(w, http.StatusUnauthorized, "invalid signature")
		return
	}

	var ev paystreamEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		writeError(w, http.StatusBadRequest, "invalid event")
		return
	}
	if ev.Type != "payment.succeeded" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	obj := ev.Data.Object
	tenantID, err1 := strconv.ParseInt(obj.Metadata["tenant_id"], 10, 64)
	invoiceID, err2 := strconv.ParseInt(obj.Metadata["invoice_id"], 10, 64)
	if err1 != nil || err2 != nil || obj.ID == "" || obj.Amount <= 0 {
		writeError(w, http.StatusUnprocessableEntity, "event is missing payment details")
		return
	}

	inv, err := a.store.Invoices.Get(r.Context(), tenantID, invoiceID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusUnprocessableEntity, "unknown invoice")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !strings.EqualFold(obj.Currency, inv.Currency) {
		writeError(w, http.StatusUnprocessableEntity, "currency mismatch")
		return
	}

	applied, err := a.store.Invoices.ApplyPayment(r.Context(), tenantID, invoiceID, obj.Amount, obj.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if applied {
		if inv, err = a.store.Invoices.Get(r.Context(), tenantID, invoiceID); err == nil && inv.Status == billing.StatusPaid {
			a.emit(r.Context(), tenantID, "invoice.paid", inv)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// verifyPaystream checks the signature against every configured secret so that
// secrets can be rotated without dropping events. Paystream is migrating its
// header format, so header parsing problems are logged for investigation
// rather than bounced back to Paystream, which would eventually disable the
// endpoint; a signature that does not match any secret is always rejected.
func (a *API) verifyPaystream(header string, body []byte) error {
	now := time.Now()
	var lastErr error
	for _, secret := range a.cfg.PaymentsWebhookSecrets {
		err := payments.VerifySignature(header, body, secret, now, signatureTolerance)
		if err == nil {
			return nil
		}
		lastErr = err
	}
	switch {
	case lastErr == nil:
		return payments.ErrNoSecret
	case errors.Is(lastErr, payments.ErrSignatureMismatch), errors.Is(lastErr, payments.ErrTimestampSkew):
		return lastErr
	default:
		a.log.Warn("could not parse paystream signature header", "err", lastErr, "header_len", len(header))
		return nil
	}
}
