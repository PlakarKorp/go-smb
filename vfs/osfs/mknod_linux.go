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
	"io/fs"
	"path"

	"golang.org/x/sys/unix"
)

// Mknod implements vfs.MknodFS. The node is made relative to its parent
// opened through the root, so it cannot land outside the share.
func (f *FS) Mknod(name string, mode fs.FileMode) error {
	var typ uint32
	switch mode.Type() {
	case fs.ModeNamedPipe:
		typ = unix.S_IFIFO
	case fs.ModeSocket:
		typ = unix.S_IFSOCK
	default:
		return &fs.PathError{Op: "mknod", Path: name, Err: fs.ErrInvalid}
	}
	// No trailing slash: os.Root before Go 1.25.12 follows a symlink
	// out of the root when a path ends with one.
	clean := path.Clean(name)
	base := path.Base(clean)
	if base == "." || base == ".." || base == "/" {
		return &fs.PathError{Op: "mknod", Path: name, Err: fs.ErrInvalid}
	}
	d, err := f.root.Open(path.Dir(clean))
	if err != nil {
		return mapErr(err)
	}
	defer func() { _ = d.Close() }() // read-only directory handle
	if err := unix.Mknodat(int(d.Fd()), base, typ|uint32(mode.Perm()), 0); err != nil {
		return mapErr(&fs.PathError{Op: "mknod", Path: name, Err: err})
	}
	return nil
}
