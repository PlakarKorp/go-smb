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

package osfs_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/PlakarKorp/go-smb/vfs/osfs"
)

func TestMknod(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	f, err := osfs.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, f) })
	for _, tt := range []struct {
		name string
		mode fs.FileMode
		ok   bool
	}{
		{"fifo", fs.ModeNamedPipe | 0o600, true},
		{"d/sock", fs.ModeSocket | 0o600, true},
		{"dev", fs.ModeDevice | 0o600, false},
		{".", fs.ModeNamedPipe, false},
		{"missing/fifo", fs.ModeNamedPipe, false},
		{"out/fifo", fs.ModeNamedPipe, false},
		{"fifo", fs.ModeNamedPipe, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := f.Mknod(tt.name, tt.mode)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v", err)
			}
			if !tt.ok {
				return
			}
			fi, err := f.Stat(tt.name)
			if err != nil || fi.Mode.Type() != tt.mode.Type() {
				t.Fatalf("%+v %v", fi, err)
			}
		})
	}
	if _, err := os.Lstat(filepath.Join(outside, "fifo")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("made outside the root: %v", err)
	}
}
