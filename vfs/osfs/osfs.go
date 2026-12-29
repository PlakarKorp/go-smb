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

// Package osfs serves a local directory, confined with os.Root so that no
// name, symlink or ".." escapes it.
package osfs

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
)

// FS is a directory on the local filesystem.
type FS struct {
	root          *os.Root
	dir           string
	caseSensitive bool
}

// New opens dir. Close the FS when done.
func New(dir string) (*FS, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &FS{root: r, dir: dir, caseSensitive: caseSensitive(dir)}, nil
}

// CaseSensitive implements vfs.CaseFS.
func (f *FS) CaseSensitive() bool { return f.caseSensitive }

// Close releases the root.
func (f *FS) Close() error { return f.root.Close() }

func mapErr(err error) error {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err
	}
	switch errno {
	case syscall.ENOTEMPTY:
		return errors.Join(err, vfs.ErrNotEmpty)
	case syscall.EISDIR:
		return errors.Join(err, vfs.ErrIsDir)
	case syscall.ENOTDIR:
		return errors.Join(err, vfs.ErrNotDir)
	case syscall.ENOSPC:
		return errors.Join(err, vfs.ErrNoSpace)
	case syscall.ENOTSUP:
		return errors.Join(err, vfs.ErrNotSupported)
	}
	return err
}

func toInfo(fi fs.FileInfo) *vfs.Info {
	info := &vfs.Info{Name: fi.Name(), Size: fi.Size(), Mode: fi.Mode(), ModTime: fi.ModTime(), Nlink: 1}
	fillSys(info, fi)
	return info
}

// Stat implements vfs.FS.
func (f *FS) Stat(name string) (*vfs.Info, error) {
	fi, err := f.root.Lstat(name)
	if err != nil {
		return nil, mapErr(err)
	}
	info := toInfo(fi)
	if fi.Mode()&fs.ModeSymlink == 0 {
		info.Attributes = f.attributes(name)
	}
	return info, nil
}

type file struct{ *os.File }

func (f file) Stat() (*vfs.Info, error) {
	fi, err := f.File.Stat()
	if err != nil {
		return nil, mapErr(err)
	}
	info := toInfo(fi)
	info.Attributes = fdAttributes(int(f.Fd()))
	return info, nil
}

func (f file) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.File.ReadAt(p, off)
	return n, mapErr(err)
}

func (f file) WriteAt(p []byte, off int64) (int, error) {
	n, err := f.File.WriteAt(p, off)
	return n, mapErr(err)
}

// OpenFile implements vfs.FS.
func (f *FS) OpenFile(name string, flag int, perm fs.FileMode) (vfs.File, error) {
	fh, err := f.root.OpenFile(name, flag, perm)
	if err != nil {
		return nil, mapErr(err)
	}
	return file{fh}, nil
}

// ReadDir implements vfs.FS.
// LookupFold implements vfs.FoldFS from the directory's names alone. Of
// names differing only in case, the first in sort order wins.
func (f *FS) LookupFold(dir, name string) (string, error) {
	d, err := f.root.Open(dir)
	if err != nil {
		return "", mapErr(err)
	}
	defer func() { _ = d.Close() }() // read-only
	names, err := d.Readdirnames(-1)
	if err != nil {
		return "", mapErr(err)
	}
	best := ""
	for _, k := range names {
		if strings.EqualFold(k, name) && (best == "" || k < best) {
			best = k
		}
	}
	if best == "" {
		return "", &fs.PathError{Op: "lookup", Path: path.Join(dir, name), Err: fs.ErrNotExist}
	}
	return best, nil
}

func (f *FS) ReadDir(name string) ([]*vfs.Info, error) {
	d, err := f.root.Open(name)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = d.Close() }() // read-only
	entries, err := d.ReadDir(-1)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*vfs.Info, 0, len(entries))
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			continue // removed while listing
		}
		info := toInfo(fi)
		if fi.Mode()&fs.ModeSymlink == 0 {
			info.Attributes = f.attributes(path.Join(name, e.Name()))
		}
		out = append(out, info)
	}
	return out, nil
}

// Mkdir implements vfs.FS.
func (f *FS) Mkdir(name string, perm fs.FileMode) error { return mapErr(f.root.Mkdir(name, perm)) }

// Remove implements vfs.FS.
func (f *FS) Remove(name string) error { return mapErr(f.root.Remove(name)) }

// Rename implements vfs.FS.
func (f *FS) Rename(oldname, newname string) error { return mapErr(f.root.Rename(oldname, newname)) }

// Chtimes implements vfs.FS.
func (f *FS) Chtimes(name string, atime, mtime time.Time) error {
	if nanoOverflow(atime) || nanoOverflow(mtime) {
		return f.chtimesFar(name, atime, mtime)
	}
	return mapErr(f.root.Chtimes(name, atime, mtime))
}

// nanoOverflow reports a time os.Chtimes would wrap: it counts
// nanoseconds since 1970 in an int64, good until 2262, and 32-bit systems may
// hold the seconds in an int32, good until 2038.
func nanoOverflow(t time.Time) bool {
	if s := t.Unix(); strconv.IntSize == 32 && s != int64(int32(s)) {
		return true
	}
	return t.Year() >= 2262 || t.Year() <= 1677
}

// Chmod implements vfs.FS.
func (f *FS) Chmod(name string, mode fs.FileMode) error { return mapErr(f.root.Chmod(name, mode)) }

// Symlink implements vfs.SymlinkFS. os.Root refuses targets that would
// leave the root only when followed; the server never follows them.
func (f *FS) Symlink(target, name string) error { return mapErr(f.root.Symlink(target, name)) }

// Readlink implements vfs.SymlinkFS.
func (f *FS) Readlink(name string) (string, error) {
	t, err := f.root.Readlink(name)
	return t, mapErr(err)
}

// Link implements vfs.LinkFS.
func (f *FS) Link(oldname, newname string) error { return mapErr(f.root.Link(oldname, newname)) }
