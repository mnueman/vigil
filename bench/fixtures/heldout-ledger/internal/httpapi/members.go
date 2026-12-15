package httpapi

import (
	"errors"
	"net/http"

	"github.com/acornbill/ledger/internal/auth"
	"github.com/acornbill/ledger/internal/store"
)

func (a *API) handleListMembers(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	members, err := a.store.Members.List(r.Context(), p.TenantID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list(members))
}

type setRoleRequest struct {
	Role string `json:"role"`
}

func (a *API) handleSetMemberRole(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req setRoleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	role := auth.Role(req.Role)
	if !role.Valid() {
		writeError(w, http.StatusUnprocessableEntity, "unknown role")
		return
	}

	target, err := a.store.Members.Get(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "member not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	// Only owners may create owners or change an owner's role.
	if (role == auth.RoleOwner || auth.Role(target.Role) == auth.RoleOwner) && p.Role != auth.RoleOwner {
		writeError(w, http.StatusForbidden, "only owners can grant or revoke the owner role")
		return
	}

	err = a.store.Members.SetRole(r.Context(), p.TenantID, id, string(role))
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "a tenant needs at least one owner")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	target.Role = string(role)
	writeJSON(w, http.StatusOK, target)
}
