package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/acme/notes/internal/auth"
	"github.com/acme/notes/internal/store"
	"github.com/acme/notes/internal/webhook"
)

// Server holds the HTTP handlers.
type Server struct {
	store    *store.Store
	filesDir string
	hooks    *webhook.Notifier
}

// NewServer wires the handlers.
func NewServer(st *store.Store, filesDir string, hooks *webhook.Notifier) *Server {
	return &Server{store: st, filesDir: filesDir, hooks: hooks}
}

// Routes registers every endpoint. Everything except /healthz requires a valid token.
func (s *Server) Routes(mux *http.ServeMux, v *auth.Verifier) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("GET /api/notes", v.Middleware(http.HandlerFunc(s.listNotes)))
	mux.Handle("POST /api/notes", v.Middleware(http.HandlerFunc(s.createNote)))
	mux.Handle("GET /api/notes/{id}", v.Middleware(http.HandlerFunc(s.getNote)))
	mux.Handle("DELETE /api/notes/{id}", v.Middleware(http.HandlerFunc(s.deleteNote)))
	mux.Handle("POST /api/notes/{id}/attachments", v.Middleware(http.HandlerFunc(s.uploadAttachment)))
	mux.Handle("GET /api/notes/{id}/attachments/{aid}", v.Middleware(http.HandlerFunc(s.downloadAttachment)))
	mux.Handle("GET /api/admin/stats", v.Middleware(auth.RequireAdmin(http.HandlerFunc(s.adminStats))))
	mux.Handle("GET /api/admin/users/{uid}/notes", v.Middleware(http.HandlerFunc(s.adminUserNotes)))
}

func (s *Server) listNotes(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context())
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			http.Error(w, "bad limit", http.StatusBadRequest)
			return
		}
		limit = n
	}
	notes, err := s.store.ListNotes(r.Context(), u.ID, limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, notes)
}

type createNoteReq struct {
	Title  string `json:"title"`
	Body   string `json:"body"`
	Shared bool   `json:"shared"`
}

func (s *Server) createNote(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context())
	var req createNoteReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	n := &store.Note{OwnerID: u.ID, Title: req.Title, Body: req.Body, Shared: req.Shared}
	if err := s.store.CreateNote(r.Context(), n); err != nil {
		s.fail(w, err)
		return
	}
	_ = s.hooks.Send(r.Context(), webhook.Event{Type: "note.created", NoteID: n.ID, UserID: u.ID})
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, n)
}

func (s *Server) getNote(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context())
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	n, err := s.store.GetNote(r.Context(), u.ID, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, n)
}

func (s *Server) deleteNote(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context())
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := s.store.DeleteNote(r.Context(), u.ID, id); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.CountNotes(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, map[string]int64{"notes": n})
}

// adminUserNotes lets support staff inspect a user's notes.
func (s *Server) adminUserNotes(w http.ResponseWriter, r *http.Request) {
	uid, ok := pathID(w, r, "uid")
	if !ok {
		return
	}
	notes, err := s.store.ListNotes(r.Context(), uid, 200)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, notes)
}

func pathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id < 1 {
		http.Error(w, "bad id", http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	log.Printf("internal error: %v", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
