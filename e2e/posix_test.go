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

package e2e

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"

	"github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
	"github.com/PlakarKorp/go-smb/vfs/osfs"
)

func TestPosixSelf(t *testing.T) {
	dir := t.TempDir()
	root, err := osfs.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "A"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(dir, "a"))
	folds := err == nil
	if err := os.Remove(filepath.Join(dir, "A")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		fs    vfs.FS
		uid   int
		folds bool
	}{{"memfs", memfs.New(), -1, false}, {"osfs", root, os.Getuid(), folds}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &server.Server{Accounts: accounts, Logf: t.Logf, POSIX: true, Shares: []*server.Share{{Name: "data", FS: tc.fs}}}
			runPosix(t, &target{addr: serve(t, srv), user: "testuser", pass: "testpass", share: "data"}, tc.uid, tc.folds, true)
		})
	}
}

// TestPosixSamba needs the e2e/samba container, which turns on
// "smb3 unix extensions"; its posix share does not mangle names.
func TestPosixSamba(t *testing.T) {
	addr := os.Getenv("SMB_E2E_SAMBA")
	if addr == "" {
		t.Skip("SMB_E2E_SAMBA not set")
	}
	runPosix(t, &target{addr: addr, user: "testuser", pass: "testpass", share: "posix"}, -1, false, false)
}

// runPosix checks the POSIX extensions; uid is the owner files get, -1
// when unknown; folds says the backend folds case; self is our server.
func runPosix(t *testing.T, tg *target, uid int, folds, self bool) {
	s := dial(t, tg, &client.Dialer{POSIX: true})
	if !s.POSIX() {
		t.Fatal("POSIX extensions not negotiated")
	}
	sh := mount(t, s, tg.share)
	ctx := ctxT(t)
	dir := scratch(t, sh)

	t.Run("mode", func(t *testing.T) {
		name := path.Join(dir, "mode")
		f, err := sh.OpenFile(ctx, name, os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		modes := []fs.FileMode{0o640, 0o751, 0o600 | fs.ModeSetgid}
		if !self {
			// The kernel drops setgid: the share user is not in the
			// file's group in the container.
			modes = modes[:2]
		}
		for _, m := range modes {
			if err := sh.Chmod(ctx, name, m); err != nil {
				t.Fatalf("chmod %v: %v", m, err)
			}
			st, err := sh.Stat(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode() != m {
				t.Fatalf("mode %v, want %v", st.Mode(), m)
			}
			p := st.(*client.FileInfo).Posix()
			if p.NumberOfLinks != 1 {
				t.Fatalf("nlinks %d", p.NumberOfLinks)
			}
			if got, ok := p.UID(); uid >= 0 && (!ok || got != uint32(uid)) {
				t.Fatalf("owner %s, want uid %d", smb2.SIDString(p.Owner), uid)
			}
		}
		if err := sh.Mkdir(ctx, path.Join(dir, "d"), 0o710); err != nil {
			t.Fatal(err)
		}
		st, err := sh.Stat(ctx, path.Join(dir, "d"))
		if err != nil || st.Mode() != fs.ModeDir|0o710 {
			t.Fatalf("dir mode %v %v", st, err)
		}
	})

	t.Run("names", func(t *testing.T) {
		names := []string{"Case", "co:lon", "trail.", "aux", "q?*<>|"}
		if !folds {
			names = append(names, "case")
		}
		if !self {
			// Samba takes a backslash as a character; ours refuses it, a
			// backend may not.
			names = append(names, `back\slash`)
		}
		if err := sh.Mkdir(ctx, path.Join(dir, "names"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if err := sh.WriteFile(ctx, path.Join(dir, "names", n), []byte(n), 0o644); err != nil {
				t.Fatalf("write %q: %v", n, err)
			}
			b, err := sh.ReadFile(ctx, path.Join(dir, "names", n))
			if err != nil || string(b) != n {
				t.Fatalf("read %q: %q %v", n, b, err)
			}
		}
		entries, err := sh.ReadDir(ctx, path.Join(dir, "names"))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range entries {
			got = append(got, e.Name())
			fi, _ := e.Info()
			if fi.(*client.FileInfo).Posix() == nil || fi.Mode() != 0o644 {
				t.Fatalf("%s: mode %v", e.Name(), fi.Mode())
			}
		}
		if !slices.Contains(got, "Case") || slices.Contains(got, "case") == folds || !slices.Contains(got, "co:lon") {
			t.Fatalf("entries %q", got)
		}
	})

	t.Run("unlink open", func(t *testing.T) {
		name := path.Join(dir, "unlink")
		if err := sh.WriteFile(ctx, name, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := sh.Open(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := sh.Remove(ctx, name); err != nil {
			t.Fatalf("remove while open: %v", err)
		}
		if _, err := sh.Stat(ctx, name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("stat after unlink: %v", err)
		}
		if err := sh.WriteFile(ctx, name, []byte("new"), 0o644); err != nil {
			t.Fatalf("recreate: %v", err)
		}
		b, err := io.ReadAll(f)
		if err != nil || string(b) != "old" {
			t.Fatalf("read unlinked: %q %v", b, err)
		}
	})

	t.Run("rename over open", func(t *testing.T) {
		if !self {
			t.Skip("Samba 4.21 refuses to replace an open file, POSIX or not")
		}
		a, b := path.Join(dir, "ra"), path.Join(dir, "rb")
		if err := sh.WriteFile(ctx, a, []byte("a"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := sh.WriteFile(ctx, b, []byte("b"), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := sh.Open(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := sh.Rename(ctx, a, b); err != nil {
			t.Fatalf("rename over open: %v", err)
		}
		got, err := sh.ReadFile(ctx, b)
		if err != nil || string(got) != "a" {
			t.Fatalf("target %q %v", got, err)
		}
		old, err := io.ReadAll(f)
		if err != nil || string(old) != "b" {
			t.Fatalf("replaced file %q %v", old, err)
		}
	})

	t.Run("rename dir with open child", func(t *testing.T) {
		d := path.Join(dir, "rd")
		if err := sh.Mkdir(ctx, d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := sh.WriteFile(ctx, path.Join(d, "f"), []byte("f"), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := sh.Open(ctx, path.Join(d, "f"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := sh.Rename(ctx, d, d+"2"); err != nil {
			t.Fatalf("rename: %v", err)
		}
		if _, err := sh.Stat(ctx, path.Join(d+"2", "f")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("fs info", func(t *testing.T) {
		if !self {
			t.Skip("Samba 4.21 compares posix_flags to FSP_POSIX_FLAGS_OPEN exactly, never true")
		}
		f, err := sh.Open(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		b, err := f.QueryInfo(context.Background(), smb2.InfoFilesystem, smb2.FileFsPosixInformation, 0, nil, 4096)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := smb2.DecodeFsPosixInfo(b)
		if err != nil || fi.BlockSize == 0 || fi.TotalBlocks == 0 {
			t.Fatalf("fs info %+v %v", fi, err)
		}
	})
}
