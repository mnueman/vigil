// Package storage keeps tenant files on the local filesystem.
//
// Files are stored as root/tenants/<tenant id>/<kind>/<key>, where key is a
// random hex string chosen by Save. User-supplied file names are never used as
// paths; they are kept in the database for display only.
package storage

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

// Kind is a category of stored file.
type Kind string

const (
	KindAttachment Kind = "attachments"
	KindPDF        Kind = "pdf"
)

var (
	// ErrInvalidKey is returned for keys that were not produced by Save.
	ErrInvalidKey = errors.New("storage: invalid key")
	// ErrTooLarge is returned when a file exceeds the size limit passed to Save.
	ErrTooLarge = errors.New("storage: file too large")
)

var keyPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

// Disk stores tenant files below a root directory.
type Disk struct {
	root string
}

// NewDisk returns a Disk rooted at root, creating the directory if needed.
func NewDisk(root string) (*Disk, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(abs, "tenants"), 0o750); err != nil {
		return nil, fmt.Errorf("storage: create root: %w", err)
	}
	return &Disk{root: abs}, nil
}

// Root returns the absolute storage root.
func (d *Disk) Root() string { return d.root }

// TenantDir returns the directory holding all files of a tenant.
func (d *Disk) TenantDir(tenantID int64) string {
	return filepath.Join(d.root, "tenants", strconv.FormatInt(tenantID, 10))
}

func (d *Disk) dir(tenantID int64, kind Kind) string {
	return filepath.Join(d.TenantDir(tenantID), string(kind))
}

// Save copies at most limit bytes from r into a new file and returns its key and size.
func (d *Disk) Save(tenantID int64, kind Kind, r io.Reader, limit int64) (string, int64, error) {
	dir := d.dir(tenantID, kind)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", 0, err
	}
	key, err := NewKey()
	if err != nil {
		return "", 0, err
	}
	path := filepath.Join(dir, key)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return "", 0, err
	}
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = ErrTooLarge
	}
	if err != nil {
		os.Remove(path)
		return "", 0, err
	}
	return key, n, nil
}

// Open opens a file previously written by Save.
func (d *Disk) Open(tenantID int64, kind Kind, key string) (*os.File, error) {
	if !keyPattern.MatchString(key) {
		return nil, ErrInvalidKey
	}
	return os.Open(filepath.Join(d.dir(tenantID, kind), key))
}

// Remove deletes a file previously written by Save.
func (d *Disk) Remove(tenantID int64, kind Kind, key string) error {
	if !keyPattern.MatchString(key) {
		return ErrInvalidKey
	}
	err := os.Remove(filepath.Join(d.dir(tenantID, kind), key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// PDFPath returns the cache location of a rendered invoice PDF. version changes
// whenever the invoice changes, so stale renders are never served.
func (d *Disk) PDFPath(tenantID, invoiceID, version int64) string {
	return filepath.Join(d.dir(tenantID, KindPDF), fmt.Sprintf("%d-%d.pdf", invoiceID, version))
}

// PurgeOlderThan deletes files of the given kind, across all tenants, that were
// last modified before cutoff. It returns the number of files removed.
func (d *Disk) PurgeOlderThan(kind Kind, cutoff time.Time) (int, error) {
	matches, err := filepath.Glob(filepath.Join(d.root, "tenants", "*", string(kind), "*"))
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, path := range matches {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.ModTime().Before(cutoff) && os.Remove(path) == nil {
			removed++
		}
	}
	return removed, nil
}

// NewKey returns a random 128-bit key encoded as hex.
func NewKey() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
