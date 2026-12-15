// Package views renders the HTML used for hosted invoice pages and PDFs.
package views

import (
	"embed"
	"html/template"
	"io"
	"time"

	"github.com/acornbill/ledger/internal/billing"
	"github.com/acornbill/ledger/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"money": billing.FormatAmount,
	"date":  formatDate,
}).ParseFS(templateFS, "templates/*.html"))

// InvoicePage is the data rendered by invoice.html.
type InvoicePage struct {
	Tenant   *store.Tenant
	Customer *store.Customer
	Invoice  *billing.Invoice
	PDFURL   string
	ForPrint bool
}

// RenderInvoice writes the HTML document for an invoice to w.
func RenderInvoice(w io.Writer, page InvoicePage) error {
	return templates.ExecuteTemplate(w, "invoice.html", page)
}

func formatDate(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format("2 Jan 2006")
}
