package views

import (
	"strings"
	"testing"
	"time"

	"github.com/acornbill/ledger/internal/billing"
	"github.com/acornbill/ledger/internal/store"
)

func samplePage() InvoicePage {
	issued := time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)
	due := issued.AddDate(0, 0, 30)
	inv := &billing.Invoice{
		Number:    "INV-00042",
		Status:    billing.StatusOpen,
		Currency:  "EUR",
		Notes:     "Thanks for your business!\nPayment within 30 days.",
		IssueDate: &issued,
		DueDate:   &due,
		Lines: []billing.Line{
			{Description: "Design <b>work</b>", Quantity: 2, UnitAmount: 45_000, TaxRateBP: 2_100},
		},
	}
	inv.Recalculate()
	return InvoicePage{
		Tenant:   &store.Tenant{Name: "Studio Nord"},
		Customer: &store.Customer{Name: "Kalle & Co", Email: "ap@kalle.example"},
		Invoice:  inv,
		PDFURL:   "/p/token/pdf",
	}
}

func TestRenderInvoice(t *testing.T) {
	var b strings.Builder
	if err := RenderInvoice(&b, samplePage()); err != nil {
		t.Fatalf("RenderInvoice: %v", err)
	}
	out := b.String()
	for _, want := range []string{
		"INV-00042",
		"Kalle &amp; Co",
		"Design &lt;b&gt;work&lt;/b&gt;",
		"1,089.00 EUR",
		"2 Mar 2026",
		`href="/p/token/pdf"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q", want)
		}
	}
}

func TestRenderInvoiceForPrintOmitsDownloadLink(t *testing.T) {
	page := samplePage()
	page.ForPrint = true
	var b strings.Builder
	if err := RenderInvoice(&b, page); err != nil {
		t.Fatalf("RenderInvoice: %v", err)
	}
	if strings.Contains(b.String(), "Download PDF") {
		t.Error("print layout should not link to the PDF")
	}
}

func TestFormatNotes(t *testing.T) {
	got := string(formatNotes("**Net 30**\nPay via [our portal](https://pay.example.com/x)"))
	want := "<strong>Net 30</strong><br>\nPay via <a href=\"https://pay.example.com/x\" rel=\"noopener\">our portal</a>"
	if got != want {
		t.Fatalf("formatNotes = %q, want %q", got, want)
	}
}
