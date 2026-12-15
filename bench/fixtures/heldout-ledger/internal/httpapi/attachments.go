package httpapi

import (
	"bufio"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/acornbill/ledger/internal/storage"
	"github.com/acornbill/ledger/internal/store"
)

const maxAttachmentSize = 10 << 20

var allowedAttachmentTypes = map[string]bool{
	"application/pdf":           true,
	"image/png":                 true,
	"image/jpeg":                true,
	"text/plain; charset=utf-8": true,
}

func (a *API) handleListAttachments(w http.ResponseWriter, r *http.Request) {
	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}
	atts, err := a.store.Attachments.ListForInvoice(r.Context(), inv.TenantID, inv.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list(atts))
}

func (a *API) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	inv, ok := a.loadInvoice(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAttachmentSize+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "expected a multipart/form-data body")
		return
	}
	var part io.Reader
	var filename string
	for {
		pt, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "malformed multipart body")
			return
		}
		if pt.FormName() == "file" {
			part, filename = pt, pt.FileName()
			break
		}
	}
	if part == nil {
		writeError(w, http.StatusBadRequest, `missing "file" part`)
		return
	}

	br := bufio.NewReaderSize(part, 512)
	head, _ := br.Peek(512)
	ctype := http.DetectContentType(head)
	if !allowedAttachmentTypes[ctype] {
		writeError(w, http.StatusUnsupportedMediaType, "only PDF, PNG, JPEG and plain-text files can be attached")
		return
	}

	key, size, err := a.files.Save(p.TenantID, storage.KindAttachment, br, maxAttachmentSize)
	if errors.Is(err, storage.ErrTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "attachments are limited to 10 MiB")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}

	att := &store.Attachment{
		TenantID:    p.TenantID,
		InvoiceID:   inv.ID,
		Filename:    cleanFilename(filename),
		ContentType: ctype,
		Size:        size,
		StorageKey:  key,
	}
	if err := a.store.Attachments.Create(r.Context(), att); err != nil {
		_ = a.files.Remove(p.TenantID, storage.KindAttachment, key)
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, att)
}

func (a *API) handleDownloadAttachment(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	att, err := a.store.Attachments.Get(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "attachment not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}

	f, err := a.files.Open(p.TenantID, storage.KindAttachment, att.StorageKey)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", att.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": att.Filename}))
	http.ServeContent(w, r, "", att.CreatedAt, f)
}

func (a *API) handleDeleteAttachment(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	key, err := a.store.Attachments.Delete(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "attachment not found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.files.Remove(p.TenantID, storage.KindAttachment, key); err != nil {
		a.log.Warn("could not remove attachment file", "tenant_id", p.TenantID, "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// cleanFilename reduces a client-supplied file name to something safe to show
// and to put in a Content-Disposition header.
func cleanFilename(name string) string {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '"' {
			return -1
		}
		return r
	}, name)
	if name == "" || name == "." || name == "/" {
		return "attachment"
	}
	if len(name) > 200 {
		name = name[:200]
	}
	return name
}
