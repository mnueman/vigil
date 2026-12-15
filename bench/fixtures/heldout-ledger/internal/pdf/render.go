// Package pdf renders invoices to PDF with wkhtmltopdf and caches the output.
package pdf

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/acornbill/ledger/internal/storage"
	"github.com/acornbill/ledger/internal/views"
)

// Renderer converts invoice HTML to PDF.
type Renderer struct {
	bin     string
	files   *storage.Disk
	timeout time.Duration
}

// NewRenderer returns a Renderer that runs the wkhtmltopdf binary at bin.
func NewRenderer(bin string, files *storage.Disk) *Renderer {
	return &Renderer{bin: bin, files: files, timeout: 30 * time.Second}
}

// Render returns the path of a PDF for page, rendering it unless a cached copy exists.
func (r *Renderer) Render(ctx context.Context, page views.InvoicePage) (string, error) {
	inv := page.Invoice
	out := r.files.PDFPath(inv.TenantID, inv.ID, inv.UpdatedAt.Unix())
	if _, err := os.Stat(out); err == nil {
		return out, nil
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return "", err
	}

	page.ForPrint = true
	var html bytes.Buffer
	if err := views.RenderInvoice(&html, page); err != nil {
		return "", fmt.Errorf("render html: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(out), ".render-*.pdf")
	if err != nil {
		return "", err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())

	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, r.bin,
		"--quiet",
		"--encoding", "utf-8",
		"--page-size", "A4",
		"--disable-javascript",
		"--disable-local-file-access",
		"-", tmp.Name())
	cmd.Stdin = &html
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("wkhtmltopdf: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	if err := os.Rename(tmp.Name(), out); err != nil {
		return "", err
	}
	return out, nil
}
