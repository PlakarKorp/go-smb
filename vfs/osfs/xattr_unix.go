//go:build linux || darwin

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

package osfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-smb/vfs"
)

// Linux only lets unprivileged users write the "user." namespace; the
// prefix is hidden from SMB clients.
func xattrName(attr string) string {
	if runtime.GOOS == "linux" {
		return "user." + attr
	}
	return attr
}

// withFd runs fn on a descriptor opened through the root, so a symlink
// swapped in cannot redirect the call outside it.
func (f *FS) withFd(name string, fn func(fd int) error) error {
	fh, err := f.root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0) // a FIFO open would wait for a writer
	if err != nil {
		return mapErr(err)
	}
	defer func() { _ = fh.Close() }() // read-only
	return mapErr(fn(int(fh.Fd())))
}

// ListXattr implements vfs.XattrFS.
func (f *FS) ListXattr(name string) ([]string, error) {
	var names []string
	raw, err := f.listRaw(name)
	for _, s := range raw {
		if !strings.HasPrefix(s, streamPrefix) && s != attrXattr && s != sdXattr {
			names = append(names, s)
		}
	}
	return names, err
}

// listFd lists the xattrs of fd, stripping the Linux "user." prefix and
// skipping other namespaces.
func listFd(fd int) ([]string, error) {
	n, err := unix.Flistxattr(fd, nil)
	if err != nil || n == 0 {
		return nil, err
	}
	buf := make([]byte, n)
	if n, err = unix.Flistxattr(fd, buf); err != nil {
		return nil, err
	}
	var names []string
	for _, a := range bytes.Split(buf[:n], []byte{0}) {
		s := string(a)
		if runtime.GOOS == "linux" {
			var ok bool
			if s, ok = strings.CutPrefix(s, "user."); !ok {
				continue
			}
		}
		if s != "" {
			names = append(names, s)
		}
	}
	return names, nil
}

// writeXattr runs fn like withFd. Linux refuses user xattrs on a file
// without write permission, but the read-only DOS attribute only guards
// the data: the owner gets write permission for the duration of fn.
func (f *FS) writeXattr(name string, fn func(fd int) error) error {
	err := f.withFd(name, fn)
	if !errors.Is(err, unix.EACCES) {
		return err
	}
	fi, serr := f.root.Lstat(name)
	if serr != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o200 != 0 {
		return err
	}
	if f.root.Chmod(name, fi.Mode().Perm()|0o200) != nil {
		return err
	}
	defer func() { _ = f.root.Chmod(name, fi.Mode().Perm()) }() // restores what was readable before
	return f.withFd(name, fn)
}

// chtimesFar sets times os.Chtimes cannot represent.
func (f *FS) chtimesFar(name string, atime, mtime time.Time) error {
	var ts [2]unix.Timespec
	for i, t := range []time.Time{atime, mtime} {
		var err error
		if ts[i], err = unix.TimeToTimespec(t); err != nil {
			return err
		}
	}
	return f.withFd(name, func(fd int) error { return futimens(fd, ts) })
}

// AllocatedRanges implements vfs.SparseFile with SEEK_DATA and SEEK_HOLE.
func (f file) AllocatedRanges(off, length int64) ([]vfs.Range, error) {
	if off < 0 || length < 0 {
		return nil, &os.PathError{Op: "ranges", Path: f.Name(), Err: os.ErrInvalid}
	}
	fi, err := f.File.Stat()
	if err != nil {
		return nil, mapErr(err)
	}
	end := fi.Size()
	if length < end-off {
		end = off + length
	}
	fd := int(f.Fd())
	var out []vfs.Range
	for pos := off; pos < end; {
		data, err := unix.Seek(fd, pos, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) || (err == nil && data >= end) {
			break
		}
		if err != nil {
			return nil, mapErr(err)
		}
		hole, err := unix.Seek(fd, data, unix.SEEK_HOLE)
		if err != nil {
			return nil, mapErr(err)
		}
		hole = min(hole, end)
		out = append(out, vfs.Range{Offset: data, Length: hole - data})
		pos = hole
	}
	return out, nil
}

// GetXattr implements vfs.XattrFS.
func (f *FS) GetXattr(name, attr string) ([]byte, error) {
	var val []byte
	err := f.withFd(name, func(fd int) error {
		n, err := unix.Fgetxattr(fd, xattrName(attr), nil)
		if err != nil {
			return err
		}
		val = make([]byte, n)
		n, err = unix.Fgetxattr(fd, xattrName(attr), val)
		val = val[:max(n, 0)]
		return err
	})
	if errors.Is(err, errNoAttr) {
		return nil, errors.Join(err, os.ErrNotExist)
	}
	return val, err
}

// SetXattr implements vfs.XattrFS.
func (f *FS) SetXattr(name, attr string, value []byte) error {
	return f.writeXattr(name, func(fd int) error { return unix.Fsetxattr(fd, xattrName(attr), value, 0) })
}

// RemoveXattr implements vfs.XattrFS.
func (f *FS) RemoveXattr(name, attr string) error {
	err := f.writeXattr(name, func(fd int) error { return unix.Fremovexattr(fd, xattrName(attr)) })
	if errors.Is(err, errNoAttr) {
		return nil
	}
	return err
}

// attrXattr keeps the DOS attributes the mode bits cannot carry, sdXattr
// the security descriptor.
const (
	attrXattr = "smb.dosattrib"
	sdXattr   = "smb.ntacl"
)

// GetSecurity implements vfs.SecurityFS.
func (f *FS) GetSecurity(name string) ([]byte, error) { return f.GetXattr(name, sdXattr) }

// SetSecurity implements vfs.SecurityFS.
func (f *FS) SetSecurity(name string, sd []byte) error { return f.SetXattr(name, sdXattr, sd) }

// SetAttributes implements vfs.AttrFS.
func (f *FS) SetAttributes(name string, attrs uint32) error {
	if f.attributes(name) == attrs {
		return nil
	}
	if attrs == 0 {
		return f.RemoveXattr(name, attrXattr)
	}
	return f.SetXattr(name, attrXattr, binary.LittleEndian.AppendUint32(nil, attrs))
}

// attributes returns the stored DOS attributes of name, 0 when none.
func (f *FS) attributes(name string) uint32 {
	var attrs uint32
	_ = f.withFd(name, func(fd int) error { attrs = fdAttributes(fd); return nil }) // none when unreadable
	return attrs
}

func fdAttributes(fd int) uint32 {
	var b [4]byte
	if n, err := unix.Fgetxattr(fd, xattrName(attrXattr), b[:]); err != nil || n != len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[:])
}

// Statfs implements vfs.StatFS.
func (f *FS) Statfs() (*vfs.FsInfo, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(f.dir, &st); err != nil {
		return nil, err
	}
	bs := uint64(st.Bsize)
	return &vfs.FsInfo{TotalBytes: st.Blocks * bs, FreeBytes: st.Bfree * bs, AvailableBytes: st.Bavail * bs, BlockSize: uint32(bs)}, nil
}
