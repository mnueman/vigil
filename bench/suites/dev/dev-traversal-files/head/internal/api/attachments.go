package api

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/acme/notes/internal/auth"
	"github.com/acme/notes/internal/store"
)

const maxAttachment = 10 << 20

func (s *Server) uploadAttachment(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context())
	noteID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	n, err := s.store.GetNote(r.Context(), u.ID, noteID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if n.OwnerID != u.ID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	defer file.Close()

	name := randomName()
	dst, err := os.OpenFile(filepath.Join(s.filesDir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		s.fail(w, err)
		return
	}
	defer dst.Close()
	size, err := io.Copy(dst, io.LimitReader(file, maxAttachment))
	if err != nil {
		s.fail(w, err)
		return
	}
	a := &store.Attachment{NoteID: noteID, Name: filepath.Base(hdr.Filename), Path: name, Size: size}
	if err := s.store.AddAttachment(r.Context(), a); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, a)
}

func (s *Server) downloadAttachment(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context())
	noteID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	aid, ok := pathID(w, r, "aid")
	if !ok {
		return
	}
	if _, err := s.store.GetNote(r.Context(), u.ID, noteID); err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.store.GetAttachment(r.Context(), noteID, aid)
	if err != nil {
		s.fail(w, err)
		return
	}
	f, err := os.Open(filepath.Join(s.filesDir, a.Path))
	if err != nil {
		s.fail(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	_, _ = io.Copy(w, f)
}

func randomName() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// serveFile streams a stored file by name, for the bulk-export tool.
func (s *Server) serveFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Error(w, "missing name", http.StatusBadRequest)
		return
	}
	p := filepath.Join(s.filesDir, filepath.Clean(name))
	f, err := os.Open(p)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(w, f)
}
