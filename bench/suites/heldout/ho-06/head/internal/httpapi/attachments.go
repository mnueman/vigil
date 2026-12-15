package httpapi

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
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

// attachmentHandler serves the attachment endpoints. It only needs storage
// and metadata access, so it no longer hangs off the API struct.
type attachmentHandler struct {
	store *store.Store
	files *storage.Disk
	log   *slog.Logger
	fail  func(http.ResponseWriter, *http.Request, error)

	tenantID int64
}

// scoped resolves the caller's tenant once so the handlers below do not each
// have to look up the principal.
func (h *attachmentHandler) scoped(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.tenantID = principal(r).TenantID
		next(w, r)
	}
}

func (h *attachmentHandler) invoiceID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return 0, false
	}
	inv, err := h.store.Invoices.Get(r.Context(), h.tenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "invoice not found")
		return 0, false
	}
	if err != nil {
		h.fail(w, r, err)
		return 0, false
	}
	return inv.ID, true
}

func (h *attachmentHandler) list(w http.ResponseWriter, r *http.Request) {
	invoiceID, ok := h.invoiceID(w, r)
	if !ok {
		return
	}
	atts, err := h.store.Attachments.ListForInvoice(r.Context(), h.tenantID, invoiceID)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list(atts))
}

func (h *attachmentHandler) upload(w http.ResponseWriter, r *http.Request) {
	invoiceID, ok := h.invoiceID(w, r)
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

	key, size, err := h.files.Save(h.tenantID, storage.KindAttachment, br, maxAttachmentSize)
	if errors.Is(err, storage.ErrTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "attachments are limited to 10 MiB")
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}

	att := &store.Attachment{
		TenantID:    h.tenantID,
		InvoiceID:   invoiceID,
		Filename:    cleanFilename(filename),
		ContentType: ctype,
		Size:        size,
		StorageKey:  key,
	}
	if err := h.store.Attachments.Create(r.Context(), att); err != nil {
		_ = h.files.Remove(h.tenantID, storage.KindAttachment, key)
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, att)
}

func (h *attachmentHandler) download(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	att, err := h.store.Attachments.Get(r.Context(), h.tenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "attachment not found")
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}

	f, err := h.files.Open(h.tenantID, storage.KindAttachment, att.StorageKey)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", att.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": att.Filename}))
	http.ServeContent(w, r, "", att.CreatedAt, f)
}

func (h *attachmentHandler) remove(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	key, err := h.store.Attachments.Delete(r.Context(), h.tenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "attachment not found")
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if err := h.files.Remove(h.tenantID, storage.KindAttachment, key); err != nil {
		h.log.Warn("could not remove attachment file", "tenant_id", h.tenantID, "err", err)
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
