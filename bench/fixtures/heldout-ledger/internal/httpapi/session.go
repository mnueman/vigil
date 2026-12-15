package httpapi

import (
	"errors"
	"net/http"

	"github.com/acornbill/ledger/internal/auth"
	"github.com/acornbill/ledger/internal/store"
)

type createSessionRequest struct {
	Token string `json:"token"`
}

// handleCreateSession exchanges an access token from the accounts service for
// the dashboard session cookie.
func (a *API) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req createSessionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	claims, err := a.verifier.Verify(req.Token)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid token")
		return
	}
	if _, err := a.store.Members.Lookup(r.Context(), claims.TenantID, claims.Subject); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		a.internalError(w, r, err)
		return
	}
	auth.SetSessionCookie(w, req.Token, claims.ExpiresAt.Time)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	auth.ClearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}
