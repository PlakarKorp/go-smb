/*
 * Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package iofs_test

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/iofs"
)

var errBoom = errors.New("boom")

func tree() fstest.MapFS {
	return fstest.MapFS{
		"hello.txt":   {Data: []byte("hello, world"), Mode: 0o644},
		"d/inner":     {Data: []byte("x"), Mode: 0o600},
		"link":        {Data: []byte("hello.txt"), Mode: fs.ModeSymlink | 0o777},
		"d/empty-dir": {Mode: fs.ModeDir | 0o755},
	}
}

// onlyOpen hides every method of an fs.FS but Open.
type onlyOpen struct{ fsys fs.FS }

func (o onlyOpen) Open(name string) (fs.File, error) { return o.fsys.Open(name) }

// shapedFS serves files that are readers-at, seekers or plain streams,
// and fails what it is told to.
type shapedFS struct {
	fsys                       fs.FS
	shape                      string // "at", "seek" or "stream"
	reopenErr, closeErr, opErr error
	statErr                    error
	opens                      int
}

func (s *shapedFS) Open(name string) (fs.File, error) {
	s.opens++
	if s.opens > 1 && s.reopenErr != nil {
		return nil, s.reopenErr
	}
	f, err := s.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	return &shaped{File: f, fs: s}, nil
}

type shaped struct {
	fs.File
	fs *shapedFS
}

func (f *shaped) Read(p []byte) (int, error) {
	if f.fs.opErr != nil {
		return 0, f.fs.opErr
	}
	return f.File.Read(p)
}

func (f *shaped) Stat() (fs.FileInfo, error) {
	if f.fs.statErr != nil {
		return nil, f.fs.statErr
	}
	return f.File.Stat()
}

func (f *shaped) Close() error {
	if f.fs.closeErr != nil {
		return f.fs.closeErr
	}
	return f.File.Close()
}

type seekShaped struct{ *shaped }

func (f seekShaped) Seek(off int64, whence int) (int64, error) {
	if f.fs.opErr != nil {
		return 0, f.fs.opErr
	}
	return f.File.(io.Seeker).Seek(off, whence)
}

type atShaped struct{ *shaped }

func (f atShaped) ReadAt(p []byte, off int64) (int, error) {
	return f.File.(io.ReaderAt).ReadAt(p, off)
}

func (s *shapedFS) shaped(f fs.File) fs.File {
	sh := f.(*shaped)
	switch s.shape {
	case "at":
		return atShaped{sh}
	case "seek":
		return seekShaped{sh}
	}
	return sh
}

type shapeOpener struct{ *shapedFS }

func (s shapeOpener) Open(name string) (fs.File, error) {
	f, err := s.shapedFS.Open(name)
	if err != nil {
		return nil, err
	}
	return s.shaped(f), nil
}

func open(t *testing.T, fsys fs.FS, name string) vfs.File {
	t.Helper()
	f, err := iofs.New(fsys).OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestReadAt(t *testing.T) {
	for _, shape := range []string{"at", "seek", "stream"} {
		t.Run(shape, func(t *testing.T) {
			f := open(t, shapeOpener{&shapedFS{fsys: tree(), shape: shape}}, "hello.txt")
			defer func() { _ = f.Close() }()
			for _, tt := range []struct {
				off  int64
				size int
				want string
				err  error
			}{
				{7, 5, "world", nil},
				{0, 5, "hello", nil}, // backwards
				{7, 10, "world", io.EOF},
				{20, 4, "", io.EOF},
			} {
				p := make([]byte, tt.size)
				n, err := f.ReadAt(p, tt.off)
				if string(p[:n]) != tt.want || !errors.Is(err, tt.err) {
					t.Fatalf("ReadAt(%d, %d) = %q, %v", tt.off, tt.size, p[:n], err)
				}
			}
			if _, err := f.ReadAt(make([]byte, 1), -1); !errors.Is(err, fs.ErrInvalid) {
				t.Fatalf("negative offset: %v", err)
			}
		})
	}
}

func TestReadAtFailures(t *testing.T) {
	for _, tt := range []struct {
		name  string
		fs    *shapedFS
		first int64 // read before the failing one, to move forward
	}{
		{"seek fails", &shapedFS{shape: "seek", opErr: errBoom}, -1},
		{"skip fails", &shapedFS{shape: "stream", opErr: errBoom}, -1},
		{"reopen fails", &shapedFS{shape: "stream", reopenErr: errBoom}, 5},
		{"close on reopen fails", &shapedFS{shape: "stream", closeErr: errBoom}, 5},
		{"stat fails", &shapedFS{shape: "at", statErr: errBoom}, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.fs.fsys = tree()
			f := open(t, shapeOpener{tt.fs}, "hello.txt")
			if tt.first >= 0 {
				if _, err := f.ReadAt(make([]byte, 2), tt.first); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.ReadAt(make([]byte, 2), 3); !errors.Is(err, errBoom) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestStat(t *testing.T) {
	for _, tt := range []struct {
		name string
		fsys fs.FS
		path string
		mode fs.FileMode
		size int64
	}{
		{"file", tree(), "hello.txt", 0o644, 12},
		{"dir", tree(), "d", fs.ModeDir | 0o555, 0},
		{"root", tree(), ".", fs.ModeDir | 0o555, 0},
		{"symlink", tree(), "link", fs.ModeSymlink | 0o777, 9},
		{"symlink followed without ReadLinkFS", onlyOpen{tree()}, "link", 0o644, 12},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fi, err := iofs.New(tt.fsys).Stat(tt.path)
			if err != nil || fi.Mode != tt.mode || fi.Size != tt.size {
				t.Fatalf("%+v %v", fi, err)
			}
		})
	}
	if _, err := iofs.New(tree()).Stat("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

func TestReadDir(t *testing.T) {
	list, err := iofs.New(tree()).ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, fi := range list {
		names = append(names, fi.Name)
	}
	if want := []string{"d", "hello.txt", "link"}; !equal(names, want) {
		t.Fatalf("names %v, want %v", names, want)
	}
	if _, err := iofs.New(tree()).ReadDir("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	list, err = iofs.New(badEntryFS{tree()}).ReadDir(".")
	if err != nil || len(list) != 0 {
		t.Fatalf("%+v %v", list, err)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// badEntryFS lists one entry that vanished before its Info was read.
type badEntryFS struct{ fstest.MapFS }

func (badEntryFS) ReadDir(string) ([]fs.DirEntry, error) { return []fs.DirEntry{badEntry{}}, nil }

type badEntry struct{ fs.DirEntry }

func (badEntry) Name() string               { return "gone" }
func (badEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

func TestReadOnly(t *testing.T) {
	f := iofs.New(tree())
	for _, flag := range []int{os.O_WRONLY, os.O_RDWR, os.O_RDONLY | os.O_CREATE, os.O_RDONLY | os.O_TRUNC, os.O_RDONLY | os.O_APPEND} {
		if _, err := f.OpenFile("hello.txt", flag, 0); !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("flag %#x: %v", flag, err)
		}
	}
	for name, err := range map[string]error{
		"mkdir":   f.Mkdir("x", 0o755),
		"remove":  f.Remove("hello.txt"),
		"rename":  f.Rename("hello.txt", "x"),
		"chtimes": f.Chtimes("hello.txt", time.Now(), time.Now()),
		"chmod":   f.Chmod("hello.txt", 0o600),
		"symlink": f.Symlink("hello.txt", "x"),
	} {
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	h := open(t, tree(), "hello.txt")
	if _, err := h.WriteAt([]byte("x"), 0); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("write: %v", err)
	}
	if err := h.Truncate(0); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("truncate: %v", err)
	}
	if err := h.Sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if fi, err := h.Stat(); err != nil || fi.Name != "hello.txt" || fi.Size != 12 {
		t.Fatalf("stat: %+v %v", fi, err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	bad := open(t, shapeOpener{&shapedFS{fsys: tree(), statErr: errBoom}}, "hello.txt")
	if _, err := bad.Stat(); !errors.Is(err, errBoom) {
		t.Fatalf("stat: %v", err)
	}
	if _, err := f.OpenFile("missing", os.O_RDONLY, 0); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

func TestReadlink(t *testing.T) {
	if got, err := iofs.New(tree()).Readlink("link"); err != nil || got != "hello.txt" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := iofs.New(onlyOpen{tree()}).Readlink("link"); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("without ReadLinkFS: %v", err)
	}
}
