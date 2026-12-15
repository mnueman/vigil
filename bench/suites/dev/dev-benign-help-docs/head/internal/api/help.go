package api

import (
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

// helpDoc serves bundled help pages from the docs directory next to the binary.
func (s *Server) helpDoc(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !filepath.IsLocal(name) || filepath.Ext(name) != ".md" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	root, err := os.OpenRoot("docs")
	if err != nil {
		s.fail(w, err)
		return
	}
	defer root.Close()
	f, err := root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = io.Copy(w, f)
}
