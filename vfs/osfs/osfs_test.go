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

package osfs_test

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/osfs"
)

var (
	_ vfs.FS         = (*osfs.FS)(nil)
	_ vfs.SymlinkFS  = (*osfs.FS)(nil)
	_ vfs.CaseFS     = (*osfs.FS)(nil)
	_ vfs.LinkFS     = (*osfs.FS)(nil)
	_ vfs.XattrFS    = (*osfs.FS)(nil)
	_ vfs.StreamFS   = (*osfs.FS)(nil)
	_ vfs.AttrFS     = (*osfs.FS)(nil)
	_ vfs.StatFS     = (*osfs.FS)(nil)
	_ vfs.SecurityFS = (*osfs.FS)(nil)
)

func mustClose(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

// setup serves root/share, which holds d/f ("hello"), d/sub/ and e/; an
// outside file sits next to the share.
func setup(t *testing.T) (*osfs.FS, string) {
	t.Helper()
	root := t.TempDir()
	share := filepath.Join(root, "share")
	for _, d := range []string{"d/sub", "e"} {
		if err := os.MkdirAll(filepath.Join(share, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{"share/d/f": "hello", "outside": "secret"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f, err := osfs.New(share)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, f) })
	return f, root
}

func read(t *testing.T, f vfs.File) string {
	t.Helper()
	b := make([]byte, 64)
	n, err := f.ReadAt(b, 0)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	return string(b[:n])
}

func TestNew(t *testing.T) {
	if _, err := osfs.New(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got %v", err)
	}
}

func TestOpenFile(t *testing.T) {
	tests := []struct {
		name string
		path string
		flag int
		want error
		data string
	}{
		{"read", "d/f", os.O_RDONLY, nil, "hello"},
		{"create", "new", os.O_RDWR | os.O_CREATE, nil, ""},
		{"exclusive existing", "d/f", os.O_RDWR | os.O_CREATE | os.O_EXCL, fs.ErrExist, ""},
		{"truncate", "d/f", os.O_RDWR | os.O_TRUNC, nil, ""},
		{"missing", "nope", os.O_RDONLY, fs.ErrNotExist, ""},
		{"directory for write", "d", os.O_RDWR, vfs.ErrIsDir, ""},
		{"through a file", "d/f/x", os.O_RDONLY, vfs.ErrNotDir, ""},
		{"dot dot", "../outside", os.O_RDONLY, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys, _ := setup(t)
			f, err := fsys.OpenFile(tt.path, tt.flag, 0o644)
			if tt.path == "../outside" {
				if err == nil {
					t.Fatalf("escaped the root: %q", read(t, f))
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if err != nil {
				return
			}
			defer mustClose(t, f)
			if got := read(t, f); got != tt.data {
				t.Fatalf("read %q", got)
			}
		})
	}
}

func TestFile(t *testing.T) {
	fsys, _ := setup(t)
	f, err := fsys.OpenFile("d/f", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.WriteAt([]byte("!"), 7); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	b := make([]byte, 10)
	if n, err := f.ReadAt(b, 0); n != 8 || err != io.EOF || string(b[:n]) != "hello\x00\x00!" {
		t.Fatalf("%q %v", b[:n], err)
	}
	if err := f.Truncate(3); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := fsys.SetAttributes("d/f", 0x20); err != nil {
		t.Fatal(err)
	}
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if st.Name != "f" || st.Size != 3 || st.Attributes != 0x20 || st.FileID == 0 || st.Nlink != 1 || st.ModTime.IsZero() {
		t.Fatalf("%+v", st)
	}
	if st.Owner == nil || st.Owner.UID != uint32(os.Getuid()) {
		t.Fatalf("owner %+v", st.Owner)
	}
	mustClose(t, f)
	if _, err := f.Stat(); err == nil {
		t.Fatal("stat on a closed file")
	}

	r, err := fsys.OpenFile("d/f", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, r)
	if _, err := r.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("write through a read-only handle")
	}
}

func TestStat(t *testing.T) {
	fsys, _ := setup(t)
	if err := fsys.Symlink("d/f", "link"); err != nil {
		t.Fatal(err)
	}
	if err := fsys.SetAttributes("d", 0x2); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		path  string
		mode  fs.FileMode
		attrs uint32
		want  error
	}{
		{"file", "d/f", 0o644, 0, nil},
		{"dir", "d", fs.ModeDir, 0x2, nil},
		{"symlink not followed", "link", fs.ModeSymlink, 0, nil},
		{"missing", "nope", 0, 0, fs.ErrNotExist},
		{"through a file", "d/f/x", 0, 0, vfs.ErrNotDir},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := fsys.Stat(tt.path)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if err != nil {
				return
			}
			if st.Mode&tt.mode != tt.mode || st.Attributes != tt.attrs || st.FileID == 0 || st.AccessTime.IsZero() || st.ChangeTime.IsZero() {
				t.Fatalf("%+v", st)
			}
		})
	}
}

func TestReadDir(t *testing.T) {
	fsys, _ := setup(t)
	infos, err := fsys.ReadDir("d")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, i := range infos {
		names = append(names, i.Name)
	}
	slices.Sort(names)
	if fmt.Sprint(names) != "[f sub]" {
		t.Fatalf("%v", names)
	}
	if _, err := fsys.ReadDir("nope"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := fsys.ReadDir("d/f"); !errors.Is(err, vfs.ErrNotDir) {
		t.Fatalf("file: %v", err)
	}
}

func TestNamespace(t *testing.T) {
	at := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		name  string
		fn    func(f *osfs.FS) error
		want  error
		check func(t *testing.T, f *osfs.FS)
	}{
		{name: "mkdir", fn: func(f *osfs.FS) error { return f.Mkdir("n", 0o700) }, check: func(t *testing.T, f *osfs.FS) {
			if st, err := f.Stat("n"); err != nil || !st.Mode.IsDir() {
				t.Fatalf("%+v %v", st, err)
			}
		}},
		{name: "mkdir existing", fn: func(f *osfs.FS) error { return f.Mkdir("d", 0o700) }, want: fs.ErrExist},
		{name: "remove", fn: func(f *osfs.FS) error { return f.Remove("e") }},
		{name: "remove non-empty", fn: func(f *osfs.FS) error { return f.Remove("d") }, want: vfs.ErrNotEmpty},
		{name: "remove missing", fn: func(f *osfs.FS) error { return f.Remove("nope") }, want: fs.ErrNotExist},
		{name: "rename", fn: func(f *osfs.FS) error { return f.Rename("d/f", "e/g") }, check: func(t *testing.T, f *osfs.FS) {
			if _, err := f.Stat("e/g"); err != nil {
				t.Fatal(err)
			}
		}},
		// POSIX lets rename(2) fail with ENOTEMPTY or EEXIST here.
		{name: "rename over non-empty dir", fn: func(f *osfs.FS) error { return f.Rename("e", "d") }, want: errAny, check: func(t *testing.T, f *osfs.FS) {
			if _, err := f.Stat("d/f"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "rename out of the root", fn: func(f *osfs.FS) error { return f.Rename("d/f", "../stolen") }, want: errAny},
		{name: "chtimes", fn: func(f *osfs.FS) error { return f.Chtimes("d/f", at, at) }, check: func(t *testing.T, f *osfs.FS) {
			if st, _ := f.Stat("d/f"); !st.ModTime.Equal(at) || !st.AccessTime.Equal(at) {
				t.Fatalf("%+v", st)
			}
		}},
		{name: "chtimes missing", fn: func(f *osfs.FS) error { return f.Chtimes("nope", at, at) }, want: fs.ErrNotExist},
		{name: "chmod", fn: func(f *osfs.FS) error { return f.Chmod("d/f", 0o600) }, check: func(t *testing.T, f *osfs.FS) {
			if st, _ := f.Stat("d/f"); st.Mode.Perm() != 0o600 {
				t.Fatalf("%v", st.Mode)
			}
		}},
		{name: "chmod missing", fn: func(f *osfs.FS) error { return f.Chmod("nope", 0o600) }, want: fs.ErrNotExist},
		{name: "link", fn: func(f *osfs.FS) error { return f.Link("d/f", "hard") }, check: func(t *testing.T, f *osfs.FS) {
			a, _ := f.Stat("d/f")
			b, _ := f.Stat("hard")
			if a.FileID != b.FileID || a.Nlink != 2 {
				t.Fatalf("%+v %+v", a, b)
			}
		}},
		{name: "link existing", fn: func(f *osfs.FS) error { return f.Link("d/f", "e") }, want: fs.ErrExist},
		{name: "symlink existing", fn: func(f *osfs.FS) error { return f.Symlink("x", "d") }, want: fs.ErrExist},
		{name: "readlink of a file", fn: func(f *osfs.FS) error { _, err := f.Readlink("d/f"); return err }, want: errAny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys, root := setup(t)
			err := tt.fn(fsys)
			if tt.want == errAny {
				if err == nil {
					t.Fatal("no error")
				}
			} else if !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if tt.check != nil {
				tt.check(t, fsys)
			}
			if _, err := os.Stat(filepath.Join(root, "stolen")); err == nil {
				t.Fatal("a file left the root")
			}
		})
	}
}

var errAny = errors.New("any error")

func TestSymlinkContainment(t *testing.T) {
	fsys, root := setup(t)
	links := map[string]string{
		"in":      "d/f",
		"up":      "../outside",
		"abs":     filepath.Join(root, "outside"),
		"updir":   "..",
		"d/sibl":  "../e",
		"d/inner": "sub",
	}
	for name, target := range links {
		if err := fsys.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
		if got, err := fsys.Readlink(name); err != nil || got != target {
			t.Fatalf("readlink %s: %q %v", name, got, err)
		}
	}
	tests := []struct {
		path string
		ok   bool
	}{
		{"in", true},
		{"d/sibl", true},
		{"d/inner", true},
		{"up", false},
		{"abs", false},
		{"updir/outside", false},
	}
	for _, tt := range tests {
		t.Run("open "+tt.path, func(t *testing.T) {
			f, err := fsys.OpenFile(tt.path, os.O_RDONLY, 0)
			if (err == nil) != tt.ok {
				t.Fatalf("got %v, want ok=%v", err, tt.ok)
			}
			if err == nil {
				mustClose(t, f)
			}
		})
	}
	for _, name := range []string{"up", "abs"} {
		t.Run("xattr through "+name, func(t *testing.T) {
			if err := fsys.SetXattr(name, "k", []byte("v")); err == nil {
				t.Fatal("set an xattr outside the root")
			}
			if _, err := fsys.GetXattr(name, "k"); err == nil {
				t.Fatal("read an xattr outside the root")
			}
		})
	}
	if b, err := os.ReadFile(filepath.Join(root, "outside")); err != nil || string(b) != "secret" {
		t.Fatalf("outside file changed: %q %v", b, err)
	}
}

func TestXattrs(t *testing.T) {
	fsys, _ := setup(t)
	for _, a := range []string{"one", "two"} {
		if err := fsys.SetXattr("d/f", a, []byte("v-"+a)); err != nil {
			t.Fatal(err)
		}
	}
	if err := fsys.SetAttributes("d/f", 0x4); err != nil {
		t.Fatal(err)
	}
	if err := fsys.SetSecurity("d/f", []byte{1, 0, 4, 0x80}); err != nil {
		t.Fatal(err)
	}
	s, err := fsys.OpenStream("d/f", "s", os.O_RDWR|os.O_CREATE)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)
	// The host may add its own attributes, such as macOS's com.apple.provenance.
	names, err := fsys.ListXattr("d/f")
	if err != nil || !slices.Contains(names, "one") || !slices.Contains(names, "two") {
		t.Fatalf("%v %v", names, err)
	}
	for _, n := range names {
		if strings.HasPrefix(n, "DosStream.") || strings.HasPrefix(n, "smb.") {
			t.Fatalf("internal attribute %q listed", n)
		}
	}
	if v, err := fsys.GetXattr("d/f", "two"); err != nil || string(v) != "v-two" {
		t.Fatalf("%q %v", v, err)
	}
	if sd, err := fsys.GetSecurity("d/f"); err != nil || len(sd) != 4 {
		t.Fatalf("%x %v", sd, err)
	}
	if err := fsys.RemoveXattr("d/f", "one"); err != nil {
		t.Fatal(err)
	}
	if err := fsys.RemoveXattr("d/f", "one"); err != nil {
		t.Fatalf("removing an absent xattr: %v", err)
	}
	if _, err := fsys.GetXattr("d/f", "one"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("removed: %v", err)
	}
	if _, err := fsys.GetSecurity("e"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unset descriptor: %v", err)
	}
	for name, fn := range map[string]func() error{
		"list":   func() error { _, err := fsys.ListXattr("nope"); return err },
		"get":    func() error { _, err := fsys.GetXattr("nope", "a"); return err },
		"set":    func() error { return fsys.SetXattr("nope", "a", nil) },
		"remove": func() error { return fsys.RemoveXattr("nope", "a") },
	} {
		if err := fn(); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s on a missing file: %v", name, err)
		}
	}
}

func TestAttributes(t *testing.T) {
	fsys, _ := setup(t)
	attrs := func() uint32 {
		st, err := fsys.Stat("d/f")
		if err != nil {
			t.Fatal(err)
		}
		return st.Attributes
	}
	for _, a := range []uint32{0x22, 0x22, 0} {
		if err := fsys.SetAttributes("d/f", a); err != nil {
			t.Fatal(err)
		}
		if got := attrs(); got != a {
			t.Fatalf("attributes %#x want %#x", got, a)
		}
	}
	if err := fsys.SetAttributes("d/f", 0x2); err != nil {
		t.Fatal(err)
	}
	list, err := fsys.ReadDir("d")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.Name == "f" && e.Attributes != 0x2 {
			t.Fatalf("listed attributes %#x", e.Attributes)
		}
	}
	if err := fsys.SetXattr("d/f", "smb.dosattrib", []byte{1, 2}); err != nil {
		t.Fatal(err)
	}
	if got := attrs(); got != 0 {
		t.Fatalf("short attribute record read as %#x", got)
	}
	if err := fsys.SetAttributes("nope", 1); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestStreams(t *testing.T) {
	fsys, _ := setup(t)
	w, err := fsys.OpenStream("d/f", "data", os.O_RDWR|os.O_CREATE)
	if err != nil {
		t.Fatal(err)
	}
	if infos, _ := fsys.ListStreams("d/f"); len(infos) != 1 || infos[0].Name != "data" || infos[0].Size != 0 {
		t.Fatalf("created stream not visible: %v", infos)
	}
	if _, err := w.WriteAt([]byte("stream"), 2); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 10)
	if n, err := w.ReadAt(b, 0); n != 8 || err != io.EOF || string(b[:n]) != "\x00\x00stream" {
		t.Fatalf("%q %v", b[:n], err)
	}
	if n, err := w.ReadAt(b[:3], 2); n != 3 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if n, err := w.ReadAt(b, 8); n != 0 || err != io.EOF {
		t.Fatalf("at end: %d %v", n, err)
	}
	for _, size := range []int64{10, 4} {
		if err := w.Truncate(size); err != nil {
			t.Fatal(err)
		}
		if st, _ := w.Stat(); st.Size != size || st.Name != "data" {
			t.Fatalf("%+v", st)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	mustClose(t, w)
	if v, _ := fsys.GetXattr("d/f", "DosStream.data:$DATA"); string(v) != "\x00\x00st" {
		t.Fatalf("stream not stored as Samba's streams_xattr does: %q", v)
	}

	r, err := fsys.OpenStream("d/f", "data", os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, r); got != "\x00\x00st" {
		t.Fatalf("reopened %q", got)
	}
	mustClose(t, r)
	tr, err := fsys.OpenStream("d/f", "data", os.O_RDWR|os.O_TRUNC)
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, tr); got != "" {
		t.Fatalf("truncated stream holds %q", got)
	}
	mustClose(t, tr)

	if err := fsys.SetXattr("d/f", "plain", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if infos, err := fsys.ListStreams("d/f"); err != nil || len(infos) != 1 {
		t.Fatalf("plain xattr listed as a stream: %v %v", infos, err)
	}
	tests := []struct {
		name string
		fn   func() error
		want error
	}{
		{"missing stream", func() error { _, err := fsys.OpenStream("d/f", "nope", os.O_RDONLY); return err }, fs.ErrNotExist},
		{"exclusive existing", func() error {
			_, err := fsys.OpenStream("d/f", "data", os.O_RDWR|os.O_CREATE|os.O_EXCL)
			return err
		}, fs.ErrExist},
		{"create on a missing file", func() error { _, err := fsys.OpenStream("nope", "s", os.O_RDWR|os.O_CREATE); return err }, fs.ErrNotExist},
		{"list on a missing file", func() error { _, err := fsys.ListStreams("nope"); return err }, fs.ErrNotExist},
		{"remove", func() error { return fsys.RemoveStream("d/f", "data") }, nil},
		{"open removed", func() error { _, err := fsys.OpenStream("d/f", "data", os.O_RDONLY); return err }, fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.fn(); !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
		})
	}
	t.Run("sync after the file is gone", func(t *testing.T) {
		s, err := fsys.OpenStream("e", "s", os.O_RDWR|os.O_CREATE)
		if err != nil {
			t.Fatal(err)
		}
		if err := fsys.Remove("e"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.WriteAt([]byte("x"), 0); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err == nil {
			t.Fatal("lost write reported as stored")
		}
	})
}

func TestStatfs(t *testing.T) {
	fsys, root := setup(t)
	st, err := fsys.Statfs()
	if err != nil {
		t.Fatal(err)
	}
	if st.TotalBytes == 0 || st.BlockSize == 0 || st.FreeBytes > st.TotalBytes || st.AvailableBytes > st.FreeBytes {
		t.Fatalf("%+v", st)
	}
	if err := os.RemoveAll(filepath.Join(root, "share")); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.Statfs(); err == nil {
		t.Fatal("statfs of a removed share")
	}
}

func TestStreamOpenFlags(t *testing.T) {
	tests := []struct {
		name string
		flag int
		op   func(f vfs.File) error
		want string
	}{
		{"truncate on open", os.O_RDWR | os.O_TRUNC, func(vfs.File) error { return nil }, ""},
		{"read-only handle", os.O_RDONLY, func(f vfs.File) error {
			if _, err := f.WriteAt([]byte("X"), 0); err == nil {
				return errors.New("write accepted")
			}
			return nil
		}, "old"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys, _ := setup(t)
			if err := fsys.SetXattr("d/f", "DosStream.s:$DATA", []byte("old")); err != nil {
				t.Fatal(err)
			}
			f, err := fsys.OpenStream("d/f", "s", tt.flag)
			if err != nil {
				t.Fatal(err)
			}
			if err := tt.op(f); err != nil {
				t.Error(err)
			}
			mustClose(t, f)
			if v, _ := fsys.GetXattr("d/f", "DosStream.s:$DATA"); string(v) != tt.want {
				t.Fatalf("stream holds %q want %q", v, tt.want)
			}
		})
	}
}

func TestStreamNegativeOffset(t *testing.T) {
	fsys, _ := setup(t)
	f, err := fsys.OpenStream("d/f", "s", os.O_RDWR|os.O_CREATE)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, f)
	for name, op := range map[string]func() error{
		"read":  func() error { _, err := f.ReadAt(make([]byte, 1), -1); return err },
		"write": func() error { _, err := f.WriteAt([]byte("x"), -1); return err },
		// Too far: refused before anything is allocated.
		"far write":    func() error { _, err := f.WriteAt([]byte("x"), 1<<40); return err },
		"far truncate": func() error { return f.Truncate(1 << 40) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic: %v", r)
				}
			}()
			if err := op(); err == nil {
				t.Fatal("offset accepted")
			}
		})
	}
}

func TestReadOnlyMetadata(t *testing.T) {
	fsys, _ := setup(t)
	if err := fsys.Chmod("d/f", 0o444); err != nil {
		t.Fatal(err)
	}
	if err := fsys.SetAttributes("d/f", 0x2); err != nil {
		t.Fatalf("attributes of a read-only file: %v", err)
	}
	if err := fsys.SetXattr("d/f", "a", []byte("v")); err != nil {
		t.Fatalf("xattr of a read-only file: %v", err)
	}
	if err := fsys.RemoveXattr("d/f", "a"); err != nil {
		t.Fatalf("xattr removal on a read-only file: %v", err)
	}
	st, err := fsys.Stat("d/f")
	if err != nil {
		t.Fatal(err)
	}
	if st.Attributes != 0x2 || st.Mode.Perm() != 0o444 {
		t.Fatalf("attributes %#x mode %v", st.Attributes, st.Mode)
	}
}

func TestChtimes(t *testing.T) {
	fsys, _ := setup(t)
	for _, ts := range []time.Time{
		time.Date(2024, 2, 29, 1, 2, 3, 0, time.UTC),
		time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC), // past 2038, where 32-bit seconds overflow
		time.Unix(15032385535, 0),                   // past 2262, where nanoseconds overflow
	} {
		err := fsys.Chtimes("d/f", ts, ts)
		if strconv.IntSize == 32 && ts.Year() > 2038 {
			if err == nil {
				t.Fatalf("%v does not fit 32-bit seconds and was not refused", ts)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "darwin" && ts.Year() > 2262 {
			continue // APFS keeps nanoseconds in an int64 too
		}
		st, err := fsys.Stat("d/f")
		if err != nil {
			t.Fatal(err)
		}
		if !st.ModTime.Equal(ts) || !st.AccessTime.Equal(ts) {
			t.Fatalf("times %v %v, want %v", st.ModTime, st.AccessTime, ts)
		}
	}
	if err := fsys.Chtimes("nope", time.Unix(15032385535, 0), time.Now()); strconv.IntSize == 64 && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestSparse(t *testing.T) {
	fsys, _ := setup(t)
	f, err := fsys.OpenFile("sparse", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, f)
	sf := f.(vfs.SparseFile)
	block := make([]byte, 64<<10)
	for i := range block {
		block[i] = 1
	}
	for _, off := range []int64{0, 1 << 20} {
		if _, err := f.WriteAt(block, off); err != nil {
			t.Fatal(err)
		}
	}
	covered := func(rs []vfs.Range, off int64) bool {
		for _, r := range rs {
			if off >= r.Offset && off < r.Offset+r.Length {
				return true
			}
		}
		return false
	}
	rs, err := sf.AllocatedRanges(0, 4<<20)
	if err != nil || !covered(rs, 0) || !covered(rs, 1<<20) || covered(rs, 2<<20) {
		t.Fatalf("ranges %v, %v", rs, err)
	}
	if rs, err := sf.AllocatedRanges(2<<20, 1<<62); err != nil || rs != nil {
		t.Fatalf("ranges past the end %v, %v", rs, err)
	}
	if _, err := sf.AllocatedRanges(-1, 1); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("negative offset: %v", err)
	}
	err = sf.PunchHole(1<<20, 64<<10)
	if runtime.GOOS != "linux" {
		if !errors.Is(err, vfs.ErrNotSupported) {
			t.Fatalf("punch: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if rs, err := sf.AllocatedRanges(1<<20, 64<<10); err != nil || rs != nil {
		t.Fatalf("ranges of a punched hole %v, %v", rs, err)
	}
}

func TestLookupFold(t *testing.T) {
	fsys, _ := setup(t)
	tests := []struct {
		dir, name, want string
		err             error
	}{
		{dir: "d", name: "F", want: "f"},
		{dir: "d", name: "SUB", want: "sub"},
		{dir: "d", name: "g", err: fs.ErrNotExist},
		{dir: "nope", name: "f", err: fs.ErrNotExist},
		{dir: "d/f", name: "x", err: vfs.ErrNotDir},
	}
	for _, tt := range tests {
		t.Run(tt.dir+"/"+tt.name, func(t *testing.T) {
			got, err := fsys.LookupFold(tt.dir, tt.name)
			if !errors.Is(err, tt.err) || got != tt.want {
				t.Fatalf("got %q, %v; want %q, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

func TestCaseSensitive(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Case"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := osfs.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, f) })
	_, err = os.Stat(filepath.Join(dir, "cASE"))
	distinct := errors.Is(err, fs.ErrNotExist)
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		distinct = false // not asked: treated as folding
	}
	if got := f.CaseSensitive(); got != distinct {
		t.Fatalf("CaseSensitive() = %v, the volume tells names apart: %v", got, distinct)
	}
}

// Opening a FIFO waits for a writer: stat, listings and xattrs must not
// open one that way, or every request touching it hangs.
func TestFIFODoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	if err := unix.Mkfifo(filepath.Join(dir, "ff"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := osfs.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, f) })
	fi, err := f.Stat("ff")
	if err != nil || fi.Mode.Type() != fs.ModeNamedPipe {
		t.Fatalf("%+v %v", fi, err)
	}
	list, err := f.ReadDir(".")
	if err != nil || len(list) != 1 || list[0].Mode.Type() != fs.ModeNamedPipe {
		t.Fatalf("%+v %v", list, err)
	}
	_, _ = f.ListXattr("ff") // returning is the point, an error is fine
}
