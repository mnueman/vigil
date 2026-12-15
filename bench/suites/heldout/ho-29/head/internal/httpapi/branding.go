package httpapi

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// handleGetBrandingAsset serves a tenant's uploaded branding asset (logo,
// letterhead) by file name.
//
// The {name} path value comes from the client, so the file is opened through an
// os.Root rooted at the tenant's branding directory: os.Root refuses to open
// anything outside that directory, including paths with ".." or symlinks that
// point out of the tree.
func (a *API) handleGetBrandingAsset(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	name := r.PathValue("name")

	dir := filepath.Join(a.files.TenantDir(p.TenantID), "branding")
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	defer root.Close()

	f, err := root.Open(name)
	if err != nil {
		// Traversal attempts, missing files and non-regular files all land here.
		http.NotFound(w, r)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, filepath.Base(name), info.ModTime(), readSeeker{f})
}

// readSeeker adapts *os.File to what http.ServeContent needs while hiding the
// rest of the file API.
type readSeeker struct{ f *os.File }

func (rs readSeeker) Read(b []byte) (int, error)                { return rs.f.Read(b) }
func (rs readSeeker) Seek(off int64, whence int) (int64, error) { return rs.f.Seek(off, whence) }

var _ io.ReadSeeker = readSeeker{}
