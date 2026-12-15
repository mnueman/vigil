package httpapi

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/acornbill/ledger/internal/storage"
	"github.com/acornbill/ledger/internal/store"
)

const (
	maxImportArchive = 50 << 20
	maxImportFiles   = 100
)

var errUnsafePath = errors.New("archive entry escapes the import directory")

// handleImportAttachments accepts a zip archive (as the raw request body) and
// attaches every file in it to the invoice. Folder structure inside the archive
// is kept while extracting so that duplicate names in different folders do not
// collide.
func (a *API) handleImportAttachments(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxImportArchive))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "archives are limited to 50 MiB")
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		writeError(w, http.StatusBadRequest, "body is not a zip archive")
		return
	}
	if len(zr.File) > maxImportFiles {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("archives may contain at most %d files", maxImportFiles))
		return
	}

	key, err := storage.NewKey()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	tenantDir := a.files.TenantDir(p.TenantID)
	staging := filepath.Join(tenantDir, "imports", key)
	defer os.RemoveAll(staging)

	var created []store.Attachment
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		path, err := extractEntry(zf, tenantDir, staging)
		if errors.Is(err, errUnsafePath) {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		att, err := a.attachFile(r, inv.ID, path, zf.Name)
		if errors.Is(err, errUnsupportedType) {
			continue
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		created = append(created, *att)
	}
	writeJSON(w, http.StatusCreated, list(created))
}

// extractEntry writes zf below staging and returns the path it was written to.
func extractEntry(zf *zip.File, tenantDir, staging string) (string, error) {
	target := filepath.Join(staging, zf.Name)
	if !strings.HasPrefix(target, tenantDir) {
		return "", errUnsafePath
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return "", err
	}
	src, err := zf.Open()
	if err != nil {
		return "", err
	}
	defer src.Close()
	dst, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(dst, io.LimitReader(src, maxAttachmentSize+1))
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	return target, err
}

var errUnsupportedType = errors.New("unsupported attachment type")

// attachFile stores an extracted file as an attachment of the invoice.
func (a *API) attachFile(r *http.Request, invoiceID int64, path, name string) (*store.Attachment, error) {
	p := principal(r)
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	ctype := http.DetectContentType(head[:n])
	if !allowedAttachmentTypes[ctype] {
		return nil, errUnsupportedType
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	key, size, err := a.files.Save(p.TenantID, storage.KindAttachment, f, maxAttachmentSize)
	if err != nil {
		return nil, err
	}
	att := &store.Attachment{
		TenantID:    p.TenantID,
		InvoiceID:   invoiceID,
		Filename:    cleanFilename(name),
		ContentType: ctype,
		Size:        size,
		StorageKey:  key,
	}
	if err := a.store.Attachments.Create(r.Context(), att); err != nil {
		_ = a.files.Remove(p.TenantID, storage.KindAttachment, key)
		return nil, err
	}
	return att, nil
}
