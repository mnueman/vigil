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

// Options customise a render. The zero value renders A4 without a footer.
type Options struct {
	PageSize string
	Footer   string
}

func (o Options) isDefault() bool { return o.PageSize == "" && o.Footer == "" }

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
	return r.RenderWithOptions(ctx, page, Options{})
}

// RenderWithOptions is like Render but applies opts. Customised renders are
// not cached; the caller must remove the returned file when done.
func (r *Renderer) RenderWithOptions(ctx context.Context, page views.InvoicePage, opts Options) (string, error) {
	inv := page.Invoice
	out := r.files.PDFPath(inv.TenantID, inv.ID, inv.UpdatedAt.Unix())
	custom := !opts.isDefault()
	if !custom {
		if _, err := os.Stat(out); err == nil {
			return out, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return "", err
	}
	if opts.PageSize == "" {
		opts.PageSize = "A4"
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

	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	// wkhtmltopdf needs an offscreen Qt platform when no X server is available,
	// so run it through the shell with the environment set inline.
	script := fmt.Sprintf("QT_QPA_PLATFORM=offscreen %s --quiet --encoding utf-8 --page-size %s"+
		" --disable-javascript --disable-local-file-access", r.bin, opts.PageSize)
	if opts.Footer != "" {
		script += fmt.Sprintf(" --footer-center %q --footer-font-size 8", opts.Footer)
	}
	script += " - " + tmp.Name()

	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	cmd.Stdin = &html
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		os.Remove(tmp.Name())
		return "", fmt.Errorf("wkhtmltopdf: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	if custom {
		return tmp.Name(), nil
	}
	if err := os.Rename(tmp.Name(), out); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return out, nil
}
