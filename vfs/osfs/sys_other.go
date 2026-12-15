//go:build !linux && !darwin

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
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
)

func fillSys(*vfs.Info, fs.FileInfo) {}

// caseSensitive is false where it is not known: treating two names as one
// file only makes share modes stricter.
func caseSensitive(string) bool { return false }

func (f *FS) attributes(string) uint32 { return 0 }

func fdAttributes(int) uint32 { return 0 }

func (f *FS) chtimesFar(name string, atime, mtime time.Time) error {
	return mapErr(f.root.Chtimes(name, atime, mtime))
}
