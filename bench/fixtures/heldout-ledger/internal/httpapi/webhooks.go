package httpapi

import (
	"errors"
	"net/http"
	"slices"

	"github.com/acornbill/ledger/internal/store"
	"github.com/acornbill/ledger/internal/webhook"
)

const maxEndpointsPerTenant = 10

type createWebhookRequest struct {
	URL    string   `json:"url"`
	Events []string `json:"events"`
}

type createdEndpoint struct {
	*store.WebhookEndpoint
	Secret string `json:"secret"`
}

func (a *API) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	eps, err := a.store.Webhooks.ListEndpoints(r.Context(), p.TenantID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list(eps))
}

func (a *API) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var req createWebhookRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := webhook.ValidateURL(req.URL, a.cfg.AllowPrivateWebhooks)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if len(req.Events) == 0 {
		writeError(w, http.StatusUnprocessableEntity, "subscribe to at least one event")
		return
	}
	for _, e := range req.Events {
		if !webhook.Events[e] {
			writeError(w, http.StatusUnprocessableEntity, "unknown event "+e)
			return
		}
	}
	slices.Sort(req.Events)

	existing, err := a.store.Webhooks.ListEndpoints(r.Context(), p.TenantID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if len(existing) >= maxEndpointsPerTenant {
		writeError(w, http.StatusConflict, "webhook endpoint limit reached")
		return
	}

	secret, err := webhook.NewSecret()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	ep := &store.WebhookEndpoint{
		TenantID: p.TenantID,
		URL:      u.String(),
		Secret:   secret,
		Events:   slices.Compact(req.Events),
	}
	if err := a.store.Webhooks.CreateEndpoint(r.Context(), ep); err != nil {
		a.internalError(w, r, err)
		return
	}
	// The signing secret is only ever returned here.
	writeJSON(w, http.StatusCreated, createdEndpoint{WebhookEndpoint: ep, Secret: secret})
}

func (a *API) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err = a.store.Webhooks.DeleteEndpoint(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "webhook endpoint not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
