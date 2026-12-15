// Package views renders the HTML used for hosted invoice pages and PDFs.
package views

import (
	"embed"
	"html"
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
	// boldPattern and linkPattern run over already HTML-escaped text, so their
	// capture groups can never contain markup.
	boldPattern = regexp.MustCompile(`\*\*([^*]+?)\*\*`)
	linkPattern = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)\s]+)\)`)
)

// formatNotes renders the small Markdown subset the dashboard editor supports
// (bold, links, line breaks) as safe HTML. The input is HTML-escaped first, so
// only the generated <strong>/<a>/<br> tags are ever real markup.
func formatNotes(s string) template.HTML {
	escaped := html.EscapeString(s)
	escaped = boldPattern.ReplaceAllString(escaped, "<strong>$1</strong>")
	escaped = linkPattern.ReplaceAllStringFunc(escaped, func(m string) string {
		sub := linkPattern.FindStringSubmatch(m)
		// sub[2] is already escaped; HTML-escaping is idempotent, and the href
		// is placed in a double-quoted attribute, so quotes stay encoded.
		return `<a href="` + sub[2] + `" rel="noopener noreferrer">` + sub[1] + `</a>`
	})
	escaped = strings.ReplaceAll(escaped, "\n", "<br>\n")
	return template.HTML(escaped)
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
