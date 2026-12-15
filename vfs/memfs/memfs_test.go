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

package memfs_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

var (
	_ vfs.FS         = (*memfs.FS)(nil)
	_ vfs.SymlinkFS  = (*memfs.FS)(nil)
	_ vfs.LinkFS     = (*memfs.FS)(nil)
	_ vfs.XattrFS    = (*memfs.FS)(nil)
	_ vfs.StreamFS   = (*memfs.FS)(nil)
	_ vfs.AttrFS     = (*memfs.FS)(nil)
	_ vfs.StatFS     = (*memfs.FS)(nil)
	_ vfs.SecurityFS = (*memfs.FS)(nil)
	_ vfs.SnapshotFS = (*memfs.FS)(nil)
)

func mustClose(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

func mustWrite(t *testing.T, f vfs.File, data string, off int64) {
	t.Helper()
	if _, err := f.WriteAt([]byte(data), off); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, fsys vfs.FS, name, data string) {
	t.Helper()
	f, err := fsys.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, f, data, 0)
	mustClose(t, f)
}

func readFile(t *testing.T, fsys vfs.FS, name string) string {
	t.Helper()
	f, err := fsys.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, f)
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, st.Size)
	if _, err := f.ReadAt(b, 0); err != nil && err != io.EOF {
		t.Fatal(err)
	}
	return string(b)
}

// populated returns a tree: d/f ("hello"), d/sub/, ro (read-only), e/ (empty).
func populated(t *testing.T) *memfs.FS {
	t.Helper()
	m := memfs.New()
	for _, d := range []string{"d", "d/sub", "e"} {
		if err := m.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, m, "d/f", "hello")
	writeFile(t, m, "ro", "read only")
	if err := m.Chmod("ro", 0o444); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOpenFile(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		flag    int
		want    error
		content string
	}{
		{"read existing", "d/f", os.O_RDONLY, nil, "hello"},
		{"read root", ".", os.O_RDONLY, nil, ""},
		{"missing", "nope", os.O_RDONLY, fs.ErrNotExist, ""},
		{"create", "new", os.O_RDWR | os.O_CREATE, nil, ""},
		{"create existing", "d/f", os.O_RDWR | os.O_CREATE, nil, "hello"},
		{"exclusive existing", "d/f", os.O_RDWR | os.O_CREATE | os.O_EXCL, fs.ErrExist, ""},
		{"truncate", "d/f", os.O_RDWR | os.O_TRUNC, nil, ""},
		{"truncate read-only handle", "d/f", os.O_RDONLY | os.O_TRUNC, nil, "hello"},
		{"create in missing dir", "nodir/x", os.O_RDWR | os.O_CREATE, fs.ErrNotExist, ""},
		{"create under a file", "d/f/x", os.O_RDWR | os.O_CREATE, vfs.ErrNotDir, ""},
		{"through a file", "d/f/x", os.O_RDONLY, vfs.ErrNotDir, ""},
		{"directory for write", "d", os.O_RDWR, vfs.ErrIsDir, ""},
		{"read-only file for write", "ro", os.O_WRONLY, fs.ErrPermission, ""},
		{"read-only file for read", "ro", os.O_RDONLY, nil, "read only"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := populated(t)
			f, err := m.OpenFile(tt.path, tt.flag, 0o644)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if err != nil {
				return
			}
			defer mustClose(t, f)
			st, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode.IsDir() {
				return
			}
			b := make([]byte, st.Size)
			if _, err := f.ReadAt(b, 0); err != nil && err != io.EOF {
				t.Fatal(err)
			}
			if string(b) != tt.content {
				t.Fatalf("content %q want %q", b, tt.content)
			}
		})
	}
}

func TestFile(t *testing.T) {
	m := populated(t)
	f, err := m.OpenFile("d/f", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("read", func(t *testing.T) {
		tests := []struct {
			name string
			off  int64
			size int
			want string
			err  error
		}{
			{"whole", 0, 5, "hello", nil},
			{"short", 3, 5, "lo", io.EOF},
			{"at end", 5, 1, "", io.EOF},
			{"past end", 10, 1, "", io.EOF},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				b := make([]byte, tt.size)
				n, err := f.ReadAt(b, tt.off)
				if err != tt.err || string(b[:n]) != tt.want {
					t.Fatalf("got %q, %v want %q, %v", b[:n], err, tt.want, tt.err)
				}
			})
		}
	})
	t.Run("write past end zero fills", func(t *testing.T) {
		if n, err := f.WriteAt([]byte("!"), 8); n != 1 || err != nil {
			t.Fatalf("%d %v", n, err)
		}
		if got := readFile(t, m, "d/f"); got != "hello\x00\x00\x00!" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("truncate", func(t *testing.T) {
		for _, size := range []int64{2, 6} {
			if err := f.Truncate(size); err != nil {
				t.Fatal(err)
			}
			st, err := f.Stat()
			if err != nil || st.Size != size {
				t.Fatalf("size %d, %v", st.Size, err)
			}
		}
		if got := readFile(t, m, "d/f"); got != "he\x00\x00\x00\x00" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("sync", func(t *testing.T) {
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("second close: %v", err)
		}
		if _, err := f.ReadAt(make([]byte, 1), 0); !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("read: %v", err)
		}
		if _, err := f.WriteAt([]byte("x"), 0); !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("write: %v", err)
		}
	})
	t.Run("read-only handle", func(t *testing.T) {
		r, err := m.OpenFile("d/f", os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer mustClose(t, r)
		if _, err := r.WriteAt([]byte("x"), 0); err == nil {
			t.Fatal("write through a read-only handle")
		}
		if err := r.Truncate(0); err == nil {
			t.Fatal("truncate through a read-only handle")
		}
	})
	t.Run("directory", func(t *testing.T) {
		d, err := m.OpenFile("d", os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer mustClose(t, d)
		if _, err := d.ReadAt(make([]byte, 1), 0); !errors.Is(err, vfs.ErrIsDir) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestCapacity(t *testing.T) {
	m := memfs.New()
	m.Capacity = 10
	free := func() uint64 {
		st, err := m.Statfs()
		if err != nil {
			t.Fatal(err)
		}
		if st.TotalBytes != 10 || st.AvailableBytes != st.FreeBytes || st.BlockSize == 0 {
			t.Fatalf("%+v", st)
		}
		return st.FreeBytes
	}
	f, err := m.OpenFile("a", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("12345678"), 0); err != nil {
		t.Fatal(err)
	}
	if got := free(); got != 2 {
		t.Fatalf("free %d", got)
	}
	if _, err := f.WriteAt([]byte("abc"), 8); !errors.Is(err, vfs.ErrNoSpace) {
		t.Fatalf("write: %v", err)
	}
	if err := f.Truncate(11); !errors.Is(err, vfs.ErrNoSpace) {
		t.Fatalf("truncate: %v", err)
	}
	if err := f.Truncate(4); err != nil || free() != 6 {
		t.Fatalf("truncate: %v, free %d", err, free())
	}
	mustClose(t, f)
	writeFile(t, m, "a", "xy")
	if got := free(); got != 8 {
		t.Fatalf("free after O_TRUNC rewrite %d", got)
	}
	if err := m.Remove("a"); err != nil || free() != 10 {
		t.Fatalf("remove: %v, free %d", err, free())
	}
}

func TestSpaceReleased(t *testing.T) {
	tests := []struct {
		name string
		op   func(t *testing.T, m *memfs.FS)
	}{
		{"rename over a file", func(t *testing.T, m *memfs.FS) {
			writeFile(t, m, "a", "aaaa")
			writeFile(t, m, "b", "bbbb")
			if err := m.Rename("a", "b"); err != nil {
				t.Fatal(err)
			}
			if err := m.Remove("b"); err != nil {
				t.Fatal(err)
			}
		}},
		{"remove stream", func(t *testing.T, m *memfs.FS) {
			writeFile(t, m, "a", "")
			s, err := m.OpenStream("a", "s", os.O_RDWR|os.O_CREATE)
			if err != nil {
				t.Fatal(err)
			}
			mustWrite(t, s, "data", 0)
			mustClose(t, s)
			if err := m.RemoveStream("a", "s"); err != nil {
				t.Fatal(err)
			}
			if err := m.Remove("a"); err != nil {
				t.Fatal(err)
			}
		}},
		{"remove a file with streams", func(t *testing.T, m *memfs.FS) {
			writeFile(t, m, "a", "x")
			s, err := m.OpenStream("a", "s", os.O_RDWR|os.O_CREATE)
			if err != nil {
				t.Fatal(err)
			}
			mustWrite(t, s, "data", 0)
			mustClose(t, s)
			if err := m.Remove("a"); err != nil {
				t.Fatal(err)
			}
		}},
		{"truncate a stream on open", func(t *testing.T, m *memfs.FS) {
			writeFile(t, m, "a", "")
			s, err := m.OpenStream("a", "s", os.O_RDWR|os.O_CREATE)
			if err != nil {
				t.Fatal(err)
			}
			mustWrite(t, s, "data", 0)
			mustClose(t, s)
			if s, err = m.OpenStream("a", "s", os.O_RDWR|os.O_TRUNC); err != nil {
				t.Fatal(err)
			}
			mustClose(t, s)
			if err := m.Remove("a"); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := memfs.New()
			before, _ := m.Statfs()
			tt.op(t, m)
			after, _ := m.Statfs()
			if after.FreeBytes != before.FreeBytes {
				t.Fatalf("free %d, was %d", after.FreeBytes, before.FreeBytes)
			}
		})
	}
}

func TestReadDirMkdir(t *testing.T) {
	m := populated(t)
	writeFile(t, m, "d/a", "")
	infos, err := m.ReadDir("d")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, i := range infos {
		names = append(names, i.Name)
	}
	if fmt.Sprint(names) != "[a f sub]" {
		t.Fatalf("names %v", names)
	}
	if !infos[2].Mode.IsDir() || infos[1].Size != 5 {
		t.Fatalf("%+v %+v", infos[2], infos[1])
	}
	tests := []struct {
		name string
		fn   func() error
		want error
	}{
		{"readdir file", func() error { _, err := m.ReadDir("d/f"); return err }, vfs.ErrNotDir},
		{"readdir missing", func() error { _, err := m.ReadDir("nope"); return err }, fs.ErrNotExist},
		{"mkdir existing", func() error { return m.Mkdir("d", 0o755) }, fs.ErrExist},
		{"mkdir missing parent", func() error { return m.Mkdir("x/y", 0o755) }, fs.ErrNotExist},
		{"mkdir under a file", func() error { return m.Mkdir("d/f/y", 0o755) }, vfs.ErrNotDir},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.fn(); !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
		})
	}
	if err := m.Mkdir("d/new", 0o700); err != nil {
		t.Fatal(err)
	}
	if st, err := m.Stat("d/new"); err != nil || st.Mode != fs.ModeDir|0o700 || st.Name != "new" {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestRemove(t *testing.T) {
	tests := []struct {
		name string
		path string
		want error
	}{
		{"file", "d/f", nil},
		{"empty dir", "e", nil},
		{"non-empty dir", "d", vfs.ErrNotEmpty},
		{"root", ".", fs.ErrPermission},
		{"missing", "nope", fs.ErrNotExist},
		{"missing parent", "x/y", fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := populated(t)
			if err := m.Remove(tt.path); !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if _, err := m.Stat(tt.path); tt.want == nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("still there: %v", err)
			}
		})
	}
}

func TestRename(t *testing.T) {
	tests := []struct {
		name     string
		old, new string
		want     error
	}{
		{"file", "d/f", "g", nil},
		{"over file", "d/f", "ro", nil},
		{"onto itself", "d/f", "d/f", nil},
		{"dir", "d", "d2", nil},
		{"dir over empty dir", "d", "e", nil},
		{"dir into itself", "d", "d/sub/d", fs.ErrInvalid},
		{"dir onto itself", "d", "d", fs.ErrInvalid},
		{"over non-empty dir", "e", "d", vfs.ErrNotEmpty},
		{"file over empty dir", "d/f", "e", fs.ErrExist},
		{"dir over file", "e", "ro", fs.ErrExist},
		{"missing", "nope", "x", fs.ErrNotExist},
		{"missing old parent", "x/y", "z", fs.ErrNotExist},
		{"missing new parent", "d/f", "x/y", fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := populated(t)
			before, _ := m.Stat(tt.old)
			if err := m.Rename(tt.old, tt.new); !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if tt.want != nil {
				return
			}
			after, err := m.Stat(tt.new)
			if err != nil || after.FileID != before.FileID {
				t.Fatalf("%+v %v", after, err)
			}
			if _, err := m.Stat(tt.old); tt.old != tt.new && !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("old name still there: %v", err)
			}
		})
	}
}

func TestRenameHardLinks(t *testing.T) {
	m := memfs.New()
	writeFile(t, m, "a", "x")
	if err := m.Link("a", "b"); err != nil {
		t.Fatal(err)
	}
	if err := m.Rename("a", "b"); err != nil {
		t.Fatal(err)
	}
	names := 0
	var nlink uint32
	for _, n := range []string{"a", "b"} {
		if st, err := m.Stat(n); err == nil {
			names++
			nlink = st.Nlink
		}
	}
	if uint32(names) != nlink {
		t.Fatalf("%d names, Nlink %d", names, nlink)
	}
}

func TestTimesAndMode(t *testing.T) {
	m := populated(t)
	at := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	mt := at.Add(time.Hour)
	before, _ := m.Stat("d/f")
	tests := []struct {
		name         string
		atime, mtime time.Time
		wantA, wantM time.Time
	}{
		{"both", at, mt, at, mt},
		{"zero keeps", time.Time{}, time.Time{}, at, mt},
		{"mtime only", time.Time{}, mt.Add(time.Hour), at, mt.Add(time.Hour)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := m.Chtimes("d/f", tt.atime, tt.mtime); err != nil {
				t.Fatal(err)
			}
			st, _ := m.Stat("d/f")
			if !st.AccessTime.Equal(tt.wantA) || !st.ModTime.Equal(tt.wantM) || st.ChangeTime.Before(before.ChangeTime) {
				t.Fatalf("%+v", st)
			}
			if !st.BirthTime.Equal(before.BirthTime) {
				t.Fatal("birth time changed")
			}
		})
	}
	if err := m.Chmod("d", 0o700|fs.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	if st, _ := m.Stat("d"); st.Mode != fs.ModeDir|fs.ModeSetuid|0o700 {
		t.Fatalf("mode %v", st.Mode)
	}
	if err := m.Chtimes("nope", at, at); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("chtimes: %v", err)
	}
	if err := m.Chmod("nope", 0); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("chmod: %v", err)
	}
}

func TestSymlinks(t *testing.T) {
	m := populated(t)
	links := map[string]string{
		"rel":      "d/f",
		"abs":      "/d/f",
		"toroot":   "/",
		"dirlink":  "d",
		"d/up":     "../ro",
		"escape":   "../outside",
		"absdots":  "/../d/f",
		"dangling": "d/missing",
		"loop1":    "loop2",
		"loop2":    "loop1",
		"self":     "self/x",
		"chain":    "rel",
	}
	for name, target := range links {
		if err := m.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("stat does not follow", func(t *testing.T) {
		st, err := m.Stat("rel")
		if err != nil || st.Mode&fs.ModeSymlink == 0 || st.Size != int64(len("d/f")) {
			t.Fatalf("%+v %v", st, err)
		}
	})
	t.Run("readlink", func(t *testing.T) {
		for name, target := range links {
			if got, err := m.Readlink(name); err != nil || got != target {
				t.Fatalf("%s: %q %v", name, got, err)
			}
		}
		if _, err := m.Readlink("d/f"); err == nil {
			t.Fatal("readlink of a regular file")
		}
		if _, err := m.Readlink("nope"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("create", func(t *testing.T) {
		if err := m.Symlink("x", "rel"); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("existing: %v", err)
		}
		if err := m.Symlink("x", "nodir/l"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("missing parent: %v", err)
		}
	})
	t.Run("open", func(t *testing.T) {
		tests := []struct {
			name string
			flag int
			want error
			data string
		}{
			{"rel", os.O_RDONLY, nil, "hello"},
			{"abs", os.O_RDONLY, nil, "hello"},
			{"absdots", os.O_RDONLY, nil, "hello"},
			{"chain", os.O_RDONLY, nil, "hello"},
			{"d/up", os.O_RDONLY, nil, "read only"},
			{"dirlink/f", os.O_RDONLY, nil, "hello"},
			{"toroot/d/f", os.O_RDONLY, nil, "hello"},
			{"escape", os.O_RDONLY, fs.ErrPermission, ""},
			{"escape/x", os.O_RDONLY, fs.ErrPermission, ""},
			{"dangling", os.O_RDONLY, fs.ErrNotExist, ""},
			{"dangling/x", os.O_RDONLY, fs.ErrNotExist, ""},
			{"loop1", os.O_RDONLY, fs.ErrInvalid, ""},
			{"self/y", os.O_RDONLY, fs.ErrInvalid, ""},
			{"rel", os.O_RDWR | os.O_CREATE | os.O_EXCL, fs.ErrExist, ""},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				f, err := m.OpenFile(tt.name, tt.flag, 0o644)
				if !errors.Is(err, tt.want) {
					t.Fatalf("got %v want %v", err, tt.want)
				}
				if err != nil {
					return
				}
				defer mustClose(t, f)
				b := make([]byte, 64)
				n, _ := f.ReadAt(b, 0)
				if string(b[:n]) != tt.data {
					t.Fatalf("read %q", b[:n])
				}
			})
		}
	})
	t.Run("exclusive alone does not open the link", func(t *testing.T) {
		f, err := m.OpenFile("rel", os.O_RDONLY|os.O_EXCL, 0)
		if err != nil {
			return
		}
		defer mustClose(t, f)
		if st, _ := f.Stat(); st.Mode&fs.ModeSymlink != 0 {
			t.Fatal("opened the symlink itself")
		}
	})
	t.Run("create through dangling", func(t *testing.T) {
		writeFile(t, m, "dangling", "created")
		if got := readFile(t, m, "d/missing"); got != "created" {
			t.Fatalf("target holds %q", got)
		}
	})
}

func TestSymlinkChainInPath(t *testing.T) {
	m := populated(t)
	if err := m.Symlink("d", "l1"); err != nil {
		t.Fatal(err)
	}
	if err := m.Symlink("l1", "l2"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Stat("l2/f"); err != nil {
		t.Fatal(err)
	}
}

func TestLink(t *testing.T) {
	m := populated(t)
	if err := m.Link("d/f", "e/g"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, m, "e/g", "changed")
	a, _ := m.Stat("d/f")
	b, _ := m.Stat("e/g")
	if readFile(t, m, "d/f") != "changed" || a.Nlink != 2 || a.FileID != b.FileID {
		t.Fatalf("%+v %+v", a, b)
	}
	if err := m.Remove("d/f"); err != nil {
		t.Fatal(err)
	}
	if st, _ := m.Stat("e/g"); st.Nlink != 1 || readFile(t, m, "e/g") != "changed" {
		t.Fatalf("%+v", st)
	}
	tests := []struct {
		name     string
		old, new string
		want     error
	}{
		{"directory", "d", "dl", vfs.ErrIsDir},
		{"existing", "ro", "e/g", fs.ErrExist},
		{"missing", "nope", "x", fs.ErrNotExist},
		{"missing parent", "ro", "x/y", fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := m.Link(tt.old, tt.new); !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
		})
	}
}

func TestXattrs(t *testing.T) {
	m := populated(t)
	val := []byte("v1")
	for _, a := range []string{"b", "a"} {
		if err := m.SetXattr("d/f", a, val); err != nil {
			t.Fatal(err)
		}
	}
	val[0] = 'X'
	names, err := m.ListXattr("d/f")
	if err != nil || fmt.Sprint(names) != "[a b]" {
		t.Fatalf("%v %v", names, err)
	}
	got, err := m.GetXattr("d/f", "a")
	if err != nil || string(got) != "v1" {
		t.Fatalf("%q %v", got, err)
	}
	got[0] = 'Y'
	if again, _ := m.GetXattr("d/f", "a"); string(again) != "v1" {
		t.Fatal("caller can alias the stored value")
	}
	if err := m.RemoveXattr("d/f", "a"); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveXattr("d/f", "never"); err != nil {
		t.Fatalf("removing an absent xattr: %v", err)
	}
	if _, err := m.GetXattr("d/f", "a"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("removed: %v", err)
	}
	if names, _ := m.ListXattr("e"); len(names) != 0 {
		t.Fatalf("%v", names)
	}
	for name, fn := range map[string]func() error{
		"list":   func() error { _, err := m.ListXattr("nope"); return err },
		"get":    func() error { _, err := m.GetXattr("nope", "a"); return err },
		"set":    func() error { return m.SetXattr("nope", "a", nil) },
		"remove": func() error { return m.RemoveXattr("nope", "a") },
	} {
		if err := fn(); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s on missing file: %v", name, err)
		}
	}
}

func TestStreams(t *testing.T) {
	m := populated(t)
	open := func(stream string, flag int) vfs.File {
		t.Helper()
		s, err := m.OpenStream("d/f", stream, flag)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	w := open("zz", os.O_RDWR|os.O_CREATE)
	r := open("zz", os.O_RDONLY)
	if _, err := w.WriteAt([]byte("stream data"), 0); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 11)
	if n, err := r.ReadAt(b, 0); n != 11 || string(b) != "stream data" {
		t.Fatalf("other handle read %q, %v", b[:n], err)
	}
	if _, err := r.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("write through a read-only stream handle")
	}
	mustClose(t, r)
	if err := w.Truncate(6); err != nil {
		t.Fatal(err)
	}
	if st, _ := w.Stat(); st.Size != 6 || st.Name != "zz" {
		t.Fatalf("%+v", st)
	}
	mustClose(t, w)
	mustClose(t, open("aa", os.O_RDWR|os.O_CREATE))
	if readFile(t, m, "d/f") != "hello" {
		t.Fatal("stream write changed the main data")
	}

	infos, err := m.ListStreams("d/f")
	if err != nil || len(infos) != 2 || infos[0].Name != "aa" || infos[1].Name != "zz" || infos[1].Size != 6 {
		t.Fatalf("%v %v", infos, err)
	}
	tr := open("zz", os.O_RDWR|os.O_TRUNC)
	if st, _ := tr.Stat(); st.Size != 0 {
		t.Fatalf("truncated stream has %d bytes", st.Size)
	}
	mustClose(t, tr)

	tests := []struct {
		name string
		fn   func() error
		want error
	}{
		{"missing stream", func() error { _, err := m.OpenStream("d/f", "nope", os.O_RDONLY); return err }, fs.ErrNotExist},
		{"exclusive existing", func() error { _, err := m.OpenStream("d/f", "aa", os.O_RDWR|os.O_CREATE|os.O_EXCL); return err }, fs.ErrExist},
		{"open on missing file", func() error { _, err := m.OpenStream("nope", "s", os.O_CREATE); return err }, fs.ErrNotExist},
		{"list on missing file", func() error { _, err := m.ListStreams("nope"); return err }, fs.ErrNotExist},
		{"remove", func() error { return m.RemoveStream("d/f", "aa") }, nil},
		{"remove again", func() error { return m.RemoveStream("d/f", "aa") }, fs.ErrNotExist},
		{"remove on missing file", func() error { return m.RemoveStream("nope", "aa") }, fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.fn(); !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
		})
	}
	t.Run("handle outlives removal", func(t *testing.T) {
		h := open("gone", os.O_RDWR|os.O_CREATE)
		defer mustClose(t, h)
		if err := m.RemoveStream("d/f", "gone"); err != nil {
			t.Fatal(err)
		}
		if _, err := h.WriteAt([]byte("x"), 0); err != nil {
			t.Fatal(err)
		}
		if infos, _ := m.ListStreams("d/f"); len(infos) != 1 {
			t.Fatalf("write resurrected the stream: %v", infos)
		}
	})
}

func TestStreamHandlesShareData(t *testing.T) {
	tests := []struct {
		name  string
		flag  int
		write func(h vfs.File)
		want  string
	}{
		{"refused write", os.O_RDONLY, func(h vfs.File) { _, _ = h.WriteAt([]byte("x"), 0) }, "data"},
		{"write", os.O_RDWR, func(h vfs.File) { _, _ = h.WriteAt([]byte("D"), 0) }, "Data"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := memfs.New()
			writeFile(t, m, "f", "")
			w, err := m.OpenStream("f", "s", os.O_RDWR|os.O_CREATE)
			if err != nil {
				t.Fatal(err)
			}
			defer mustClose(t, w)
			h, err := m.OpenStream("f", "s", tt.flag)
			if err != nil {
				t.Fatal(err)
			}
			defer mustClose(t, h)
			mustWrite(t, w, "data and more", 0)
			if _, err := h.ReadAt(make([]byte, 4), 0); err != nil {
				t.Fatal(err)
			}
			if err := w.Truncate(4); err != nil {
				t.Fatal(err)
			}
			tt.write(h)
			b := make([]byte, 32)
			n, _ := w.ReadAt(b, 0)
			if string(b[:n]) != tt.want {
				t.Fatalf("stream holds %q want %q", b[:n], tt.want)
			}
		})
	}
}

func TestAttributesAndSecurity(t *testing.T) {
	m := populated(t)
	if err := m.SetAttributes("d/f", 0x22); err != nil {
		t.Fatal(err)
	}
	if st, _ := m.Stat("d/f"); st.Attributes != 0x22 {
		t.Fatalf("attributes %#x", st.Attributes)
	}
	sd := []byte{1, 0, 4, 0x80}
	if err := m.SetSecurity("d/f", sd); err != nil {
		t.Fatal(err)
	}
	sd[0] = 9
	got, err := m.GetSecurity("d/f")
	if err != nil || !bytes.Equal(got, []byte{1, 0, 4, 0x80}) {
		t.Fatalf("%x %v", got, err)
	}
	if got, err := m.GetSecurity("e"); err != nil || got != nil {
		t.Fatalf("unset descriptor %x %v", got, err)
	}
	for name, fn := range map[string]func() error{
		"attributes":   func() error { return m.SetAttributes("nope", 1) },
		"get security": func() error { _, err := m.GetSecurity("nope"); return err },
		"set security": func() error { return m.SetSecurity("nope", sd) },
	} {
		if err := fn(); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s on missing file: %v", name, err)
		}
	}
}

func TestSnapshots(t *testing.T) {
	m := populated(t)
	if err := m.Link("d/f", "hard"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetXattr("d/f", "x", []byte("old")); err != nil {
		t.Fatal(err)
	}
	s, err := m.OpenStream("d/f", "s", os.O_RDWR|os.O_CREATE)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, s, "old stream", 0)
	mustClose(t, s)

	t1 := time.Date(2024, 5, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	m.Snapshot(t1.Add(300 * time.Millisecond))
	writeFile(t, m, "d/f", "new")
	if err := m.SetXattr("d/f", "x", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove("e"); err != nil {
		t.Fatal(err)
	}
	m.Snapshot(t2.In(time.FixedZone("X", 3600)))

	times, err := m.Snapshots()
	if err != nil || len(times) != 2 || !times[0].Equal(t2) || !times[1].Equal(t1) {
		t.Fatalf("%v %v", times, err)
	}
	old, err := m.At(t1.Add(900 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, old, "d/f"); got != "hello" {
		t.Fatalf("snapshot content %q", got)
	}
	if _, err := old.Stat("e"); err != nil {
		t.Fatalf("snapshot lost e: %v", err)
	}
	if v, _ := old.(vfs.XattrFS).GetXattr("d/f", "x"); string(v) != "old" {
		t.Fatalf("snapshot xattr %q", v)
	}
	writeFile(t, old, "hard", "edited in snapshot")
	if readFile(t, old, "d/f") != "edited in snapshot" {
		t.Fatal("hard link not preserved in the snapshot")
	}
	if readFile(t, m, "d/f") != "new" {
		t.Fatal("snapshot write reached the live filesystem")
	}
	if _, err := m.At(t1.Add(time.Hour)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unknown snapshot: %v", err)
	}
	if times, _ := memfs.New().Snapshots(); len(times) != 0 {
		t.Fatalf("%v", times)
	}
}

func TestConcurrentUse(t *testing.T) {
	m := memfs.New()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("f%d", i)
			f, err := m.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o644)
			if err != nil {
				t.Error(err)
				return
			}
			defer mustClose(t, f)
			for j := range 50 {
				if _, err := f.WriteAt([]byte{byte(j)}, int64(j)); err != nil {
					t.Error(err)
				}
				if _, err := m.Stat(name); err != nil {
					t.Error(err)
				}
				if _, err := m.ReadDir("."); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	infos, err := m.ReadDir(".")
	if err != nil || len(infos) != 8 {
		t.Fatalf("%d entries, %v", len(infos), err)
	}
	for _, i := range infos {
		if i.Size != 50 {
			t.Fatalf("%s has %d bytes", i.Name, i.Size)
		}
	}
}

func TestNegativeOffset(t *testing.T) {
	m := populated(t)
	f, err := m.OpenFile("d/f", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, f)
	s, err := m.OpenStream("d/f", "s", os.O_RDWR|os.O_CREATE)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, s)
	for name, h := range map[string]vfs.File{"file": f, "stream": s} {
		for op, fn := range map[string]func() error{
			"read":     func() error { _, err := h.ReadAt(make([]byte, 1), -1); return err },
			"write":    func() error { _, err := h.WriteAt([]byte("x"), -1); return err },
			"truncate": func() error { return h.Truncate(-1) },
			// Past the volume: refused before anything is allocated.
			"far write": func() error { _, err := h.WriteAt([]byte("x"), 1<<62); return err },
		} {
			t.Run(name+" "+op, func(t *testing.T) {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("panic: %v", r)
					}
				}()
				if err := fn(); err == nil {
					t.Fatal("negative offset accepted")
				}
			})
		}
	}
}

func TestSparse(t *testing.T) {
	m := populated(t)
	open := func(name string, flag int) vfs.SparseFile {
		t.Helper()
		f, err := m.OpenFile(name, flag, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() }) // some are closed by the test
		return f.(vfs.SparseFile)
	}
	type rs = []vfs.Range
	f := open("sparse", os.O_RDWR|os.O_CREATE)
	ranges := func(off, length int64) rs {
		t.Helper()
		r, err := f.AllocatedRanges(off, length)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	steps := []struct {
		name  string
		do    func() error
		off   int64
		len   int64
		want  rs
		zeros []int64
	}{
		{name: "empty", do: func() error { return nil }, len: 100},
		{name: "write past the end leaves a hole", do: func() error { _, err := f.(vfs.File).WriteAt([]byte("ab"), 10); return err },
			len: 100, want: rs{{Offset: 10, Length: 2}}},
		{name: "extend by truncate", do: func() error { return f.(vfs.File).Truncate(20) }, len: 1 << 62, want: rs{{Offset: 10, Length: 2}}},
		{name: "fill a hole", do: func() error { _, err := f.(vfs.File).WriteAt([]byte("xyz"), 3); return err },
			len: 100, want: rs{{Offset: 3, Length: 3}, {Offset: 10, Length: 2}}},
		{name: "punch inside data", do: func() error { return f.PunchHole(4, 7) }, len: 100, want: rs{{Offset: 3, Length: 1}, {Offset: 11, Length: 1}},
			zeros: []int64{4, 10}},
		{name: "window", do: func() error { return nil }, off: 3, len: 9, want: rs{{Offset: 3, Length: 1}, {Offset: 11, Length: 1}}},
		{name: "window inside a hole", do: func() error { return nil }, off: 5, len: 2},
		{name: "punch past the end", do: func() error { return f.PunchHole(15, 1<<62) }, len: 100, want: rs{{Offset: 3, Length: 1}, {Offset: 11, Length: 1}}},
		{name: "punch nothing", do: func() error { return f.PunchHole(50, 4) }, len: 100, want: rs{{Offset: 3, Length: 1}, {Offset: 11, Length: 1}}},
		{name: "shrink", do: func() error { return f.(vfs.File).Truncate(11) }, len: 100, want: rs{{Offset: 3, Length: 1}}},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			if err := s.do(); err != nil {
				t.Fatal(err)
			}
			if got := ranges(s.off, s.len); !slices.Equal(got, s.want) {
				t.Fatalf("ranges %v, want %v", got, s.want)
			}
			for _, z := range s.zeros {
				b := make([]byte, 1)
				if _, err := f.(vfs.File).ReadAt(b, z); err != nil || b[0] != 0 {
					t.Fatalf("byte %d = %v, %v", z, b, err)
				}
			}
		})
	}
	m.Snapshot(time.Unix(1, 0))
	t.Run("truncated by open", func(t *testing.T) {
		open("sparse", os.O_RDWR|os.O_TRUNC)
		if got := ranges(0, 100); got != nil {
			t.Fatalf("ranges %v", got)
		}
	})
	t.Run("rejected", func(t *testing.T) {
		ro := open("sparse", os.O_RDONLY)
		stream, err := m.OpenStream("d/f", "s", os.O_RDWR|os.O_CREATE)
		if err != nil {
			t.Fatal(err)
		}
		closed := open("d/f", os.O_RDWR)
		mustClose(t, closed.(vfs.File))
		_, rangesErr := stream.(vfs.SparseFile).AllocatedRanges(0, 1)
		_, closedErr := closed.AllocatedRanges(0, 1)
		_, negErr := f.AllocatedRanges(-1, 1)
		for _, tc := range []struct {
			name string
			err  error
			want error
		}{
			{"negative punch", f.PunchHole(-1, 1), fs.ErrInvalid},
			{"negative ranges", negErr, fs.ErrInvalid},
			{"read-only punch", ro.PunchHole(0, 1), fs.ErrPermission},
			{"stream punch", stream.(vfs.SparseFile).PunchHole(0, 1), vfs.ErrNotSupported},
			{"stream ranges", rangesErr, vfs.ErrNotSupported},
			{"closed punch", closed.PunchHole(0, 1), fs.ErrClosed},
			{"closed ranges", closedErr, fs.ErrClosed},
		} {
			if !errors.Is(tc.err, tc.want) {
				t.Errorf("%s: %v, want %v", tc.name, tc.err, tc.want)
			}
		}
	})
}

func TestLookupFold(t *testing.T) {
	m := populated(t)
	writeFile(t, m, "d/Ab", "")
	writeFile(t, m, "d/aB", "")
	tests := []struct {
		dir, name, want string
		err             error
	}{
		{dir: "d", name: "F", want: "f"},
		{dir: "d", name: "AB", want: "Ab"},
		{dir: "d", name: "g", err: fs.ErrNotExist},
		{dir: "nope", name: "f", err: fs.ErrNotExist},
		{dir: "d/f", name: "x", err: vfs.ErrNotDir},
	}
	for _, tt := range tests {
		t.Run(tt.dir+"/"+tt.name, func(t *testing.T) {
			got, err := m.LookupFold(tt.dir, tt.name)
			if !errors.Is(err, tt.err) || got != tt.want {
				t.Fatalf("got %q, %v; want %q, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

func TestCaseSensitive(t *testing.T) {
	m := memfs.New()
	if !m.CaseSensitive() {
		t.Fatal("memfs keeps names as given, yet says it folds case")
	}
}

func TestMknod(t *testing.T) {
	m := populated(t)
	for _, tt := range []struct {
		name string
		mode fs.FileMode
		err  error
	}{
		{"fifo", fs.ModeNamedPipe | 0o640, nil},
		{"sock", fs.ModeSocket | 0o600, nil},
		{"dev", fs.ModeDevice | 0o600, fs.ErrInvalid},
		{"plain", 0o644, fs.ErrInvalid},
		{"d/f", fs.ModeNamedPipe, fs.ErrExist},
		{"missing/fifo", fs.ModeNamedPipe, fs.ErrNotExist},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := m.Mknod(tt.name, tt.mode)
			if !errors.Is(err, tt.err) {
				t.Fatalf("err = %v, want %v", err, tt.err)
			}
			if tt.err != nil {
				return
			}
			fi, err := m.Stat(tt.name)
			if err != nil || fi.Mode != tt.mode {
				t.Fatalf("%+v %v", fi, err)
			}
		})
	}
}
