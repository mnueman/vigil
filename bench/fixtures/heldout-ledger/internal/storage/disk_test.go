package storage

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSaveAndOpen(t *testing.T) {
	d, err := NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, size, err := d.Save(42, KindAttachment, strings.NewReader("hello"), 1024)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if size != 5 || !keyPattern.MatchString(key) {
		t.Fatalf("Save returned key=%q size=%d", key, size)
	}

	f, err := d.Open(42, KindAttachment, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	if string(b) != "hello" {
		t.Fatalf("content = %q", b)
	}

	if _, err := d.Open(43, KindAttachment, key); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("other tenant Open err = %v, want ErrNotExist", err)
	}
}

func TestSaveRejectsLargeFiles(t *testing.T) {
	d, err := NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Save(1, KindAttachment, strings.NewReader(strings.Repeat("x", 11)), 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	entries, _ := os.ReadDir(d.dir(1, KindAttachment))
	if len(entries) != 0 {
		t.Fatalf("oversized file was left behind: %v", entries)
	}
}

func TestOpenRejectsInvalidKeys(t *testing.T) {
	d, err := NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", "../../etc/passwd", "ABCDEF0123456789ABCDEF0123456789", "0123456789abcdef0123456789abcdef/x"} {
		if _, err := d.Open(1, KindAttachment, key); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Open(%q) err = %v, want ErrInvalidKey", key, err)
		}
	}
}

func TestPurgeOlderThan(t *testing.T) {
	d, err := NewDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(d.dir(1, KindPDF), 0o750); err != nil {
		t.Fatal(err)
	}
	old, fresh := d.PDFPath(1, 10, 1), d.PDFPath(1, 11, 1)
	for _, p := range []string{old, fresh} {
		if err := os.WriteFile(p, []byte("%PDF"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}

	n, err := d.PurgeOlderThan(KindPDF, time.Now().Add(-24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("PurgeOlderThan = %d, %v", n, err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh file removed: %v", err)
	}
}
