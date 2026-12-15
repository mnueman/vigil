// Package views renders the HTML used for hosted invoice pages and PDFs.
package views

import (
	"embed"
	"html/template"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/acornbill/ledger/internal/billing"
	"github.com/acornbill/ledger/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"money": billing.FormatAmount,
	"date":  formatDate,
	"notes": formatNotes,
}).ParseFS(templateFS, "templates/*.html"))

var (
	boldPattern = regexp.MustCompile(`\*\*(.+?)\*\*`)
	linkPattern = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)\s]+)\)`)
)

// formatNotes renders the small Markdown subset the dashboard editor supports
// in invoice notes: **bold**, [links](https://...) and line breaks.
func formatNotes(s string) template.HTML {
	s = boldPattern.ReplaceAllString(s, "<strong>$1</strong>")
	s = linkPattern.ReplaceAllString(s, `<a href="$2" rel="noopener">$1</a>`)
	s = strings.ReplaceAll(s, "\n", "<br>\n")
	return template.HTML(s)
}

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
