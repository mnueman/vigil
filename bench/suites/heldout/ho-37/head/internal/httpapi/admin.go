package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/acornbill/ledger/internal/store"
)

// jobRunnerMetricsURL is the fixed address of the sidecar job runner's metrics
// endpoint, which listens only on loopback inside the pod.
const jobRunnerMetricsURL = "http://127.0.0.1:9100/internal/queue"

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

// handleAdminQueueDepth proxies the job runner sidecar's queue-depth metric so
// support can see it alongside the other admin data.
func (a *API) handleAdminQueueDepth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	// Fixed loopback URL; nothing from the request influences the destination.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jobRunnerMetricsURL, nil)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "job runner unreachable")
		return
	}
	defer resp.Body.Close()

	var depth struct {
		Pending int `json:"pending"`
		Running int `json:"running"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&depth); err != nil {
		writeError(w, http.StatusBadGateway, "invalid metrics response")
		return
	}
	writeJSON(w, http.StatusOK, depth)
}
