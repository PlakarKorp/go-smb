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

package client

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"testing"

	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func servePosix(t *testing.T, posix bool) string {
	t.Helper()
	srv := &server.Server{Shares: []*server.Share{{Name: "data", FS: memfs.New()}}, Logf: func(string, ...any) {}, POSIX: posix,
		Accounts: func(u, _ string) ([]byte, bool) { return ntlm.NTHash(poolPass), u == poolUser }}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		_ = srv.Close() // Serve reports the shutdown
		<-done
	})
	return l.Addr().String()
}

func posixSession(t *testing.T, addr string, posix bool) *Session {
	t.Helper()
	d := &Dialer{POSIX: posix, Auth: &NTLM{User: poolUser, Password: poolPass}}
	s, err := d.Dial(ctxT(t), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestPosixNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name          string
		server, asked bool
	}{{"agreed", true, true}, {"not asked", true, false}, {"refused", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := posixSession(t, servePosix(t, tc.server), tc.asked)
			if s.POSIX() != (tc.server && tc.asked) {
				t.Fatalf("POSIX %v", s.POSIX())
			}
		})
	}
}

func TestPosixShare(t *testing.T) {
	sh, err := posixSession(t, servePosix(t, true), true).Mount(ctxT(t), "data")
	if err != nil {
		t.Fatal(err)
	}
	ctx := ctxT(t)
	mode := func(name string) fs.FileMode {
		t.Helper()
		st, err := sh.Stat(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := st.Sys().(*smb2.FilePosixInfo); !ok || st.(*FileInfo).Posix().NumberOfLinks == 0 {
			t.Fatalf("%s: sys %T", name, st.Sys())
		}
		return st.Mode()
	}

	f, err := sh.OpenFile(ctx, "Case", os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := f.Stat(); err != nil || st.Mode() != 0o640 {
		t.Fatalf("handle stat %v %v", st, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sh.WriteFile(ctx, "case", nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := sh.Mkdir(ctx, "d", 0o750); err != nil {
		t.Fatal(err)
	}
	dir, err := sh.Create(ctx, "e", &OpenOptions{DesiredAccess: smb2.FileReadAttributes, CreateDisposition: smb2.FileCreate,
		CreateOptions: smb2.FileDirectoryFile})
	if err != nil {
		t.Fatal(err)
	}
	_ = dir.Close()
	for _, tc := range []struct {
		name string
		mode fs.FileMode
	}{{"Case", 0o640}, {"case", 0o644}, {"d", fs.ModeDir | 0o750}, {"e", fs.ModeDir | 0o755}, {".", fs.ModeDir | 0o755}} {
		if got := mode(tc.name); got != tc.mode {
			t.Fatalf("%s: mode %v, want %v", tc.name, got, tc.mode)
		}
	}

	if err := sh.Chmod(ctx, "./Case", 0o600|fs.ModeSetuid|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if got := mode("Case"); got != 0o600|fs.ModeSetuid|fs.ModeSticky {
		t.Fatalf("chmod: %v", got)
	}
	if err := sh.Chmod(ctx, "nope", 0o600); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("chmod missing: %v", err)
	}

	if err := sh.Rename(ctx, "case", "d/co:lon"); err != nil {
		t.Fatal(err)
	}
	if err := sh.Link(ctx, "d/co:lon", "e/link"); err != nil {
		t.Fatal(err)
	}
	entries, err := sh.ReadDir(ctx, "d")
	if err != nil || len(entries) != 1 || entries[0].Name() != "co:lon" {
		t.Fatalf("entries %v %v", entries, err)
	}
	fi, _ := entries[0].Info()
	if fi.Mode() != 0o644 || fi.(*FileInfo).Posix() == nil {
		t.Fatalf("entry mode %v", fi.Mode())
	}
}

func TestPosixStatErrors(t *testing.T) {
	sh := fakeShare(t, with(script{smb2.QueryInfo: ok(buffer([]byte{1}))}))
	sh.s.c.posix = true
	if _, err := sh.Stat(ctxT(t), "f"); err == nil {
		t.Fatal("short POSIX info decoded")
	}
	f, err := sh.Open(ctxT(t), "f")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat(); err == nil {
		t.Fatal("short POSIX info decoded")
	}
}
