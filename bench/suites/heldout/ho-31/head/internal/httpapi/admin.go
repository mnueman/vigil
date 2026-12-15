package httpapi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/acornbill/ledger/internal/store"
)

// requireAdminToken protects the internal admin listener with the static
// operator token from LEDGER_ADMIN_TOKEN.
func (a *API) requireAdminToken(next http.Handler) http.Handler {
	want := []byte(a.cfg.AdminToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare([]byte(token), want) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) handleAdminListTenants(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := store.Page{Limit: 100}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 1000")
			return
		}
		page.Limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "offset must be a non-negative integer")
			return
		}
		page.Offset = n
	}

	tenants, err := a.store.Tenants.List(r.Context(), page)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list(tenants))
}

func (a *API) handleAdminSuspendTenant(w http.ResponseWriter, r *http.Request) {
	a.setSuspended(w, r, true)
}

func (a *API) handleAdminUnsuspendTenant(w http.ResponseWriter, r *http.Request) {
	a.setSuspended(w, r, false)
}

func (a *API) setSuspended(w http.ResponseWriter, r *http.Request, suspended bool) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err = a.store.Tenants.SetSuspended(r.Context(), id, suspended)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.log.Info("tenant suspension changed", "tenant_id", id, "suspended", suspended)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAdminRetryDelivery(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err = a.store.Webhooks.Retry(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "delivery not found or already delivered")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAdminDiagnostics reports the versions of the external tools the service
// depends on, so support can confirm an instance has a compatible toolchain.
func (a *API) handleAdminDiagnostics(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// a.cfg.PDFBinary comes from configuration, and the arguments are fixed, so
	// nothing from the request reaches the command line.
	cmd := exec.CommandContext(ctx, a.cfg.PDFBinary, "--version")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	result := map[string]string{"pdf_binary": a.cfg.PDFBinary}
	if err := cmd.Run(); err != nil {
		result["pdf_version"] = "unavailable"
		result["pdf_error"] = err.Error()
	} else {
		result["pdf_version"] = strings.TrimSpace(out.String())
	}
	writeJSON(w, http.StatusOK, result)
}
