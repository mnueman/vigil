package httpapi

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/acornbill/ledger/internal/billing"
	"github.com/acornbill/ledger/internal/store"
)

const exportPageSize = 200

type exportInfo struct {
	File      string    `json:"file"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

func (a *API) exportDir(tenantID int64) string {
	return filepath.Join(a.files.TenantDir(tenantID), "exports")
}

// handleCreateExport writes all of the tenant's invoices to a CSV file that can
// be downloaded later from GET /v1/exports/download?file=<name>.
func (a *API) handleCreateExport(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	dir := a.exportDir(p.TenantID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		a.internalError(w, r, err)
		return
	}
	name := fmt.Sprintf("invoices-%s.csv", time.Now().UTC().Format("20060102-150405"))
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	defer f.Close()

	cw := csv.NewWriter(f)
	_ = cw.Write([]string{"number", "status", "currency", "total", "amount_paid", "issue_date", "due_date"})
	filter := store.InvoiceFilter{Page: store.Page{Limit: exportPageSize}}
	for {
		invoices, err := a.store.Invoices.List(r.Context(), p.TenantID, filter)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		for _, inv := range invoices {
			_ = cw.Write(exportRow(&inv))
		}
		if len(invoices) < exportPageSize {
			break
		}
		filter.Offset += exportPageSize
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"file": name})
}

func exportRow(inv *billing.Invoice) []string {
	date := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.Format("2006-01-02")
	}
	return []string{
		inv.Number,
		string(inv.Status),
		inv.Currency,
		strconv.FormatInt(inv.Total, 10),
		strconv.FormatInt(inv.AmountPaid, 10),
		date(inv.IssueDate),
		date(inv.DueDate),
	}
}

func (a *API) handleListExports(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	entries, err := os.ReadDir(a.exportDir(p.TenantID))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		a.internalError(w, r, err)
		return
	}
	var out []exportInfo
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || !strings.HasSuffix(e.Name(), ".csv") {
			continue
		}
		out = append(out, exportInfo{File: e.Name(), Size: info.Size(), CreatedAt: info.ModTime()})
	}
	slices.SortFunc(out, func(x, y exportInfo) int { return y.CreatedAt.Compare(x.CreatedAt) })
	writeJSON(w, http.StatusOK, list(out))
}

func (a *API) handleDownloadExport(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	name := r.URL.Query().Get("file")
	if name == "" || !strings.HasSuffix(name, ".csv") {
		writeError(w, http.StatusBadRequest, "file must name a CSV export")
		return
	}

	f, err := os.Open(filepath.Join(a.exportDir(p.TenantID), name))
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "export not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(name)}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.Copy(w, f)
}
