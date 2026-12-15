package httpapi

import (
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"

	"github.com/acornbill/ledger/internal/store"
)

// customerSort matches sort expressions such as "name", "email desc" or
// "created_at asc".
var customerSort = regexp.MustCompile(`[a-z_]+( (asc|desc))?`)

type customerRequest struct {
	Name    string `json:"name"`
	Email   string `json:"email"`
	Address string `json:"address"`
	TaxID   string `json:"tax_id"`
}

func (req *customerRequest) validate() error {
	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.TrimSpace(req.Email)
	if req.Name == "" || len(req.Name) > 200 {
		return errors.New("name must be 1-200 characters")
	}
	if len(req.Email) > 254 {
		return errors.New("email is too long")
	}
	if _, err := mail.ParseAddress(req.Email); err != nil {
		return errors.New("email is invalid")
	}
	if len(req.Address) > 1000 || len(req.TaxID) > 64 {
		return errors.New("address or tax_id is too long")
	}
	return nil
}

func (a *API) handleListCustomers(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	q := r.URL.Query()

	page := store.Page{Limit: 50}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 200")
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
	sort := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	if sort == "" {
		sort = "name asc"
	}
	if !customerSort.MatchString(sort) {
		writeError(w, http.StatusBadRequest, "invalid sort")
		return
	}

	customers, err := a.store.Customers.List(r.Context(), p.TenantID, page, sort)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list(customers))
}

func (a *API) handleCreateCustomer(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var req customerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	c := &store.Customer{
		TenantID: p.TenantID,
		Name:     req.Name,
		Email:    req.Email,
		Address:  req.Address,
		TaxID:    req.TaxID,
	}
	if err := a.store.Customers.Create(r.Context(), c); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

func (a *API) handleGetCustomer(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := a.store.Customers.Get(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "customer not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) handleUpdateCustomer(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req customerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	c := &store.Customer{
		ID:       id,
		TenantID: p.TenantID,
		Name:     req.Name,
		Email:    req.Email,
		Address:  req.Address,
		TaxID:    req.TaxID,
	}
	err = a.store.Customers.Update(r.Context(), c)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "customer not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}
