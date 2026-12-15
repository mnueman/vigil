package api

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/acme/notes/internal/auth"
)

// exportNote renders a note to PDF with pandoc using the caller's chosen template.
func (s *Server) exportNote(w http.ResponseWriter, r *http.Request) {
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
	tmpl := r.URL.Query().Get("template")
	if tmpl == "" {
		tmpl = "default"
	}
	dir, err := os.MkdirTemp("", "export")
	if err != nil {
		s.fail(w, err)
		return
	}
	defer os.RemoveAll(dir)
	src := filepath.Join(dir, "note.md")
	if err := os.WriteFile(src, []byte("# "+n.Title+"\n\n"+n.Body), 0o600); err != nil {
		s.fail(w, err)
		return
	}
	out := filepath.Join(dir, "note.pdf")
	cmd := exec.CommandContext(r.Context(), "sh", "-c",
		fmt.Sprintf("pandoc %s -o %s --template=%s", src, out, tmpl))
	if err := cmd.Run(); err != nil {
		http.Error(w, "export failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	http.ServeFile(w, r, out)
}
