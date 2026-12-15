package httpapi

import (
	"bytes"
	"errors"
	"net/http"
	"regexp"

	"github.com/acornbill/ledger/internal/store"
	"github.com/acornbill/ledger/internal/views"
)

var shareTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// hostedPage resolves the {token} path value to a finalized invoice page. It
// writes a 404 for unknown or malformed tokens.
func (a *API) hostedPage(w http.ResponseWriter, r *http.Request) (views.InvoicePage, bool) {
	token := r.PathValue("token")
	if !shareTokenPattern.MatchString(token) {
		http.NotFound(w, r)
		return views.InvoicePage{}, false
	}
	inv, err := a.store.Invoices.GetByShareToken(r.Context(), token)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return views.InvoicePage{}, false
	}
	if err != nil {
		a.internalError(w, r, err)
		return views.InvoicePage{}, false
	}
	page, err := a.invoicePage(r.Context(), inv)
	if err != nil {
		a.internalError(w, r, err)
		return views.InvoicePage{}, false
	}
	page.PDFURL = "/p/" + token + "/pdf"
	return page, true
}

func setHostedHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

func (a *API) handleHostedInvoice(w http.ResponseWriter, r *http.Request) {
	page, ok := a.hostedPage(w, r)
	if !ok {
		return
	}
	var buf bytes.Buffer
	if err := views.RenderInvoice(&buf, page); err != nil {
		a.internalError(w, r, err)
		return
	}
	setHostedHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func (a *API) handleHostedInvoicePDF(w http.ResponseWriter, r *http.Request) {
	page, ok := a.hostedPage(w, r)
	if !ok {
		return
	}
	path, err := a.pdf.Render(r.Context(), page)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	setHostedHeaders(w)
	servePDF(w, r, path, pdfFilename(page.Invoice))
}
