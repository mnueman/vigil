package httpapi

import (
	"crypto/sha256"
	"errors"
	"math/rand"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/acornbill/ledger/internal/auth"
	"github.com/acornbill/ledger/internal/store"
)

const (
	inviteTTL         = 7 * 24 * time.Hour
	inviteTokenLength = 32
	inviteAlphabet    = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
)

var inviteRand = rand.New(rand.NewSource(time.Now().UnixNano()))

// newInviteToken returns a random token that is easy to read out loud and
// to paste from an email.
func newInviteToken() string {
	b := make([]byte, inviteTokenLength)
	for i := range b {
		b[i] = inviteAlphabet[inviteRand.Intn(len(inviteAlphabet))]
	}
	return string(b)
}

type createInviteRequest struct {
	Email string `json:"email"`
	Role  string `json:"role"`
}

type createdInvite struct {
	*store.Invite
	AcceptURL string `json:"accept_url"`
}

func (a *API) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var req createInviteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if _, err := mail.ParseAddress(req.Email); err != nil || len(req.Email) > 254 {
		writeError(w, http.StatusUnprocessableEntity, "email is invalid")
		return
	}
	role := auth.Role(req.Role)
	if !role.Valid() || role == auth.RoleOwner {
		writeError(w, http.StatusUnprocessableEntity, "role must be viewer, member or admin")
		return
	}

	token := newInviteToken()
	hash := sha256.Sum256([]byte(token))
	inv := &store.Invite{
		TenantID:  p.TenantID,
		Email:     req.Email,
		Role:      string(role),
		InvitedBy: p.MemberID,
		ExpiresAt: time.Now().Add(inviteTTL),
	}
	if err := a.store.Members.CreateInvite(r.Context(), inv, hash[:]); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, createdInvite{
		Invite:    inv,
		AcceptURL: a.cfg.PublicURL + "/invite?token=" + token,
	})
}

type acceptInviteRequest struct {
	Token       string `json:"token"`
	AccessToken string `json:"access_token"`
}

// handleAcceptInvite adds the caller to the inviting tenant. The caller proves
// who they are with an access token from the accounts service; it may belong
// to a different tenant, since they are not a member of this one yet.
func (a *API) handleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	var req acceptInviteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	claims, err := a.verifier.Verify(req.AccessToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid access token")
		return
	}
	hash := sha256.Sum256([]byte(req.Token))
	m, err := a.store.Members.AcceptInvite(r.Context(), hash[:], claims.Subject, claims.Email)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "invite not found or expired")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}
