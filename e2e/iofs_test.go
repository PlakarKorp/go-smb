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
	"bytes"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/vfs/iofs"
)

// An io/fs.FS served read-only: clients read, list and follow symlinks,
// and every write is refused.
func TestSelfIOFS(t *testing.T) {
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB, several READs
	fsys := fstest.MapFS{
		"readme.txt":  {Data: []byte("hello"), Mode: 0o644},
		"sub/big.bin": {Data: big, Mode: 0o644},
		"link":        {Data: []byte("readme.txt"), Mode: fs.ModeSymlink | 0o777},
	}
	srv := &server.Server{Accounts: accounts, Logf: t.Logf,
		Shares: []*server.Share{{Name: "ro", FS: iofs.New(fsys), ReadOnly: true}}}
	tg := &target{addr: serve(t, srv), user: "testuser", pass: "testpass"}
	sh := mount(t, dial(t, tg, &client.Dialer{}), "ro")
	ctx := ctxT(t)

	for name, want := range map[string][]byte{"readme.txt": []byte("hello"), "sub/big.bin": big, "link": []byte("hello")} {
		got, err := sh.ReadFile(ctx, name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %d bytes, %v", name, len(got), err)
		}
	}
	entries, err := sh.ReadDir(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 3 || names[0] != "link" || names[1] != "readme.txt" || names[2] != "sub" {
		t.Fatalf("listing %v", names)
	}
	if target, err := sh.Readlink(ctx, "link"); err != nil || target != "readme.txt" {
		t.Fatalf("readlink %q %v", target, err)
	}
	if err := sh.WriteFile(ctx, "new.txt", []byte("x"), 0o644); err == nil {
		t.Fatal("write accepted")
	}
	if err := sh.Remove(ctx, "readme.txt"); err == nil {
		t.Fatal("remove accepted")
	}
	if err := sh.Mkdir(ctx, "dir", 0o755); err == nil {
		t.Fatal("mkdir accepted")
	}
}
