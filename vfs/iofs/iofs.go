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

// Package iofs serves an io/fs.FS, such as an embed.FS, a zip.Reader or
// an os.Root's FS, as a read-only vfs.FS. Mark the share ReadOnly too, so
// that clients see it as such rather than having each write refused.
//
// The fs.FS keeps its own boundaries: os.DirFS follows symlinks out of
// its directory, (*os.Root).FS does not.
package iofs

import (
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
)

// FS is a read-only vfs.FS over an fs.FS.
type FS struct {
	fsys fs.FS
}

// New serves fsys. Symlinks are shown as such when fsys implements
// fs.ReadLinkFS, and followed otherwise.
func New(fsys fs.FS) *FS { return &FS{fsys: fsys} }

func readOnly(op, name string) error {
	return &fs.PathError{Op: op, Path: name, Err: fs.ErrPermission}
}

func toInfo(fi fs.FileInfo) *vfs.Info {
	return &vfs.Info{Name: fi.Name(), Size: fi.Size(), Mode: fi.Mode(), ModTime: fi.ModTime(), Nlink: 1}
}

// Stat implements vfs.FS.
func (f *FS) Stat(name string) (*vfs.Info, error) {
	var fi fs.FileInfo
	var err error
	if l, ok := f.fsys.(fs.ReadLinkFS); ok {
		fi, err = l.Lstat(name)
	} else {
		fi, err = fs.Stat(f.fsys, name)
	}
	if err != nil {
		return nil, err
	}
	return toInfo(fi), nil
}

// OpenFile implements vfs.FS. Only reads are allowed.
func (f *FS) OpenFile(name string, flag int, _ fs.FileMode) (vfs.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
		return nil, readOnly("open", name)
	}
	fh, err := f.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	return &file{fsys: f.fsys, name: name, f: fh}, nil
}

// ReadDir implements vfs.FS. Entries removed while listing are left out.
func (f *FS) ReadDir(name string) ([]*vfs.Info, error) {
	entries, err := fs.ReadDir(f.fsys, name)
	if err != nil {
		return nil, err
	}
	out := make([]*vfs.Info, 0, len(entries))
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, toInfo(fi))
	}
	return out, nil
}

// Mkdir implements vfs.FS.
func (f *FS) Mkdir(name string, _ fs.FileMode) error { return readOnly("mkdir", name) }

// Remove implements vfs.FS.
func (f *FS) Remove(name string) error { return readOnly("remove", name) }

// Rename implements vfs.FS.
func (f *FS) Rename(oldname, _ string) error { return readOnly("rename", oldname) }

// Chtimes implements vfs.FS.
func (f *FS) Chtimes(name string, _, _ time.Time) error { return readOnly("chtimes", name) }

// Chmod implements vfs.FS.
func (f *FS) Chmod(name string, _ fs.FileMode) error { return readOnly("chmod", name) }

// Symlink implements vfs.SymlinkFS.
func (f *FS) Symlink(_, name string) error { return readOnly("symlink", name) }

// Readlink implements vfs.SymlinkFS.
func (f *FS) Readlink(name string) (string, error) {
	l, ok := f.fsys.(fs.ReadLinkFS)
	if !ok {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return l.ReadLink(name)
}

// file serves ReadAt from an io.ReaderAt when the fs.File is one, from
// Seek and Read when it seeks, and otherwise by reading forward,
// reopening the file to go back.
type file struct {
	fsys fs.FS
	name string

	mu  sync.Mutex
	f   fs.File
	pos int64
}

func (f *file) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: fs.ErrInvalid}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// embed.FS and fstest.MapFS refuse offsets past the end rather
	// than report io.EOF.
	fi, err := f.f.Stat()
	if err != nil {
		return 0, err
	}
	if off >= fi.Size() {
		return 0, io.EOF
	}
	if ra, ok := f.f.(io.ReaderAt); ok {
		return ra.ReadAt(p, off)
	}
	if s, ok := f.f.(io.Seeker); ok {
		if _, err := s.Seek(off, io.SeekStart); err != nil {
			return 0, err
		}
		return readFull(f.f, p)
	}
	if off < f.pos {
		fh, err := f.fsys.Open(f.name)
		if err != nil {
			return 0, err
		}
		if err := f.f.Close(); err != nil {
			_ = fh.Close() // read-only, the close error is the one returned
			return 0, err
		}
		f.f, f.pos = fh, 0
	}
	if off > f.pos {
		n, err := io.CopyN(io.Discard, f.f, off-f.pos)
		f.pos += n
		if err != nil {
			return 0, err
		}
	}
	n, err := readFull(f.f, p)
	f.pos += int64(n)
	return n, err
}

// readFull reads into p, a short read ending in io.EOF as io.ReaderAt
// requires.
func readFull(r io.Reader, p []byte) (int, error) {
	n, err := io.ReadFull(r, p)
	if err == io.ErrUnexpectedEOF {
		err = io.EOF
	}
	return n, err
}

func (f *file) WriteAt(_ []byte, _ int64) (int, error) { return 0, readOnly("write", f.name) }

func (f *file) Truncate(int64) error { return readOnly("truncate", f.name) }

func (f *file) Sync() error { return nil }

func (f *file) Stat() (*vfs.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fi, err := f.f.Stat()
	if err != nil {
		return nil, err
	}
	return toInfo(fi), nil
}

func (f *file) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.f.Close()
}
