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
	"context"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func memWith(t *testing.T, files map[string]string) vfs.FS {
	t.Helper()
	m := memfs.New()
	for name, data := range files {
		if dir, _, ok := strings.Cut(name, "/"); ok {
			_ = m.Mkdir(dir, 0o755) // several files may share it
		}
		f, err := m.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o666)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte(data), 0); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// TestDFSSelf runs the DFS checks against a go-smb DFS root laid out like
// the [dfs] share of e2e/samba.
func TestDFSSelf(t *testing.T) {
	srv := &server.Server{Accounts: accounts, Logf: t.Logf, Shares: []*server.Share{
		{Name: "data", FS: memfs.New()},
		{Name: "dfs", FS: memWith(t, map[string]string{"top": "root\n"}), DFS: map[string][]string{
			"link": {`\\sambahost\data`},
			"away": {`\\gosmb\data\sub`},
		}},
	}}
	runDFS(t, serve(t, srv))
}

// TestDFSSamba runs them against the e2e/samba container, whose [dfs]
// share links into [data] and into the test's own server. Samba only
// answers referrals for its own name, hence --hostname:
//
//	docker run -d --name go-smb-samba --hostname sambahost -p 14450:445 go-smb-samba:e2e
//	SMB_E2E_SAMBA=127.0.0.1:14450 go test ./e2e -run TestDFSSamba
func TestDFSSamba(t *testing.T) {
	addr := os.Getenv("SMB_E2E_SAMBA")
	if addr == "" {
		t.Skip("SMB_E2E_SAMBA not set")
	}
	runDFS(t, addr)
}

// runDFS walks \\sambahost\dfs, served at root, through a pool: its link
// leads back into \\sambahost\data, its away link to \\gosmb\data\sub,
// an in-process server.
func runDFS(t *testing.T, root string) {
	gosmb := serve(t, &server.Server{Accounts: accounts, Logf: t.Logf, Shares: []*server.Share{
		{Name: "data", FS: memWith(t, map[string]string{"sub/hello": "from gosmb"})}}})
	var mu sync.Mutex
	dials := map[string]int{}
	p := client.NewPool(client.PoolOptions{
		Credentials: func(_ context.Context, server string) (client.Authenticator, error) {
			mu.Lock()
			dials[server]++
			mu.Unlock()
			return &client.NTLM{User: "testuser", Password: "testpass"}, nil
		},
		Addr: func(server string) string {
			if strings.EqualFold(server, "gosmb") {
				return gosmb
			}
			return root
		},
	})
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	ctx := ctxT(t)
	name := "dfs-" + strings.NewReplacer("/", "-").Replace(t.Name())
	data := random(100 << 10)

	if got, err := p.ReadFile(ctx, `\\sambahost\dfs\top`); err != nil || string(got) != "root\n" {
		t.Fatalf("root file: %q, %v", got, err)
	}
	if err := p.WriteFile(ctx, `\\sambahost\dfs\link\`+name, data, 0o644); err != nil {
		t.Fatalf("write through link: %v", err)
	}
	t.Cleanup(func() { _ = p.Remove(context.Background(), `//sambahost/data/`+name) })
	if got, err := p.ReadFile(ctx, `//sambahost/data/`+name); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read back from the target: %d bytes, %v", len(got), err)
	}
	if fi, err := p.Stat(ctx, `\\SAMBAHOST\DFS\LINK\`+name); err != nil || fi.Size() != int64(len(data)) {
		t.Fatalf("stat through link: %v, %v", fi, err)
	}
	sh, rel, err := p.Resolve(ctx, `\\sambahost\dfs\link\`+name)
	if err != nil || !strings.EqualFold(sh.Name(), `\\sambahost\data`) || rel != name {
		t.Fatalf("resolve: %v %q, %v", sh, rel, err)
	}

	checkLinks(t, p, `\\sambahost\dfs`, "link", "away")

	ents, err := p.ReadDir(ctx, `\\sambahost\dfs\away`)
	if err != nil {
		t.Fatalf("list across servers: %v", err)
	}
	if !slices.ContainsFunc(ents, func(e os.DirEntry) bool { return e.Name() == "hello" }) {
		t.Fatalf("listing %v lacks hello", ents)
	}
	if got, err := p.ReadFile(ctx, `\\sambahost\dfs\away\hello`); err != nil || string(got) != "from gosmb" {
		t.Fatalf("read across servers: %q, %v", got, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if dials["sambahost"] != 1 || dials["gosmb"] != 1 {
		t.Fatalf("dials %v, want one session per server", dials)
	}
}

// checkLinks checks that the listing of the DFS root dir shows links as
// Windows does: directories tagged IO_REPARSE_TAG_DFS.
func checkLinks(t *testing.T, p *client.Pool, dir string, links ...string) {
	t.Helper()
	ents, err := p.ReadDir(ctxT(t), dir)
	if err != nil {
		t.Fatalf("list %s: %v", dir, err)
	}
	for _, l := range links {
		i := slices.IndexFunc(ents, func(e os.DirEntry) bool { return e.Name() == l })
		if i < 0 {
			t.Fatalf("listing of %s lacks %s", dir, l)
		}
		fi, err := ents[i].Info()
		if err != nil {
			t.Fatal(err)
		}
		e := fi.Sys().(*smb2.DirEntry)
		const attrs = smb2.FileAttributeDirectory | smb2.FileAttributeReparsePoint
		if !fi.IsDir() || e.FileAttributes&attrs != attrs || e.EaSize != 0x8000000A {
			t.Errorf("%s: attributes %#x, reparse tag %#x", l, e.FileAttributes, e.EaSize)
		}
	}
}

// domainPool returns a pool asking dc for domain referrals, with every
// server name served at addr, and the count of dials per server.
func domainPool(t *testing.T, dc, addr string, auth client.Authenticator) (*client.Pool, func() map[string]int) {
	var mu sync.Mutex
	dials := map[string]int{}
	p := client.NewPool(client.PoolOptions{
		DC: dc,
		Credentials: func(_ context.Context, server string) (client.Authenticator, error) {
			mu.Lock()
			defer mu.Unlock()
			dials[strings.ToLower(server)]++
			return auth, nil
		},
		Addr: func(string) string { return addr },
	})
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return p, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(dials)
	}
}

// TestDFSDomainSelf resolves a domain-based namespace through a go-smb
// server answering as the domain's DC and holding the namespace root.
func TestDFSDomainSelf(t *testing.T) {
	addr := serve(t, &server.Server{Accounts: accounts, Logf: t.Logf,
		DFSDomain: &server.DFSDomain{Names: []string{"CORP", "corp.test"}, DCs: []string{"dc.corp.test"},
			Namespaces: map[string][]string{"ns": {`\\fs\dfs`}}},
		Shares: []*server.Share{
			{Name: "data", FS: memWith(t, map[string]string{"sub/hello": "hello"})},
			{Name: "dfs", FS: memWith(t, map[string]string{"top": "root\n"}), DFS: map[string][]string{"link": {`\\fs\data\sub`}}},
		}})
	p, dials := domainPool(t, "dc", addr, &client.NTLM{User: "testuser", Password: "testpass"})
	ctx := ctxT(t)
	for path, want := range map[string]string{`\\corp.test\ns\top`: "root\n", `\\CORP\NS\link\hello`: "hello"} {
		if got, err := p.ReadFile(ctx, path); err != nil || string(got) != want {
			t.Fatalf("%s: %q, %v", path, got, err)
		}
	}
	checkLinks(t, p, `\\corp\ns`, "link")
	if got := dials(); !maps.Equal(got, map[string]int{"dc": 1, "dc.corp.test": 1, "fs": 1}) {
		t.Fatalf("dials %v", got)
	}
}

// TestDFSSambaAD resolves the sysvol and netlogon namespaces of the
// e2e/samba-ad domain controller, which answers domain and DC referrals
// (see TestSambaAD).
func TestDFSSambaAD(t *testing.T) {
	addr := os.Getenv("SMB_E2E_SAMBA_AD")
	if addr == "" {
		t.Skip("SMB_E2E_SAMBA_AD not set")
	}
	p, dials := domainPool(t, "dc", addr, &client.NTLM{User: "testuser", Password: "Testpass1!", Domain: "GOSMBAD"})
	ctx := ctxT(t)
	ents, err := p.ReadDir(ctx, `\\gosmbad.test\sysvol`)
	if err != nil {
		t.Fatalf("list sysvol: %v", err)
	}
	if !slices.ContainsFunc(ents, func(e os.DirEntry) bool { return strings.EqualFold(e.Name(), "gosmbad.test") }) {
		t.Fatalf("sysvol lists %v", ents)
	}
	sh, rel, err := p.Resolve(ctx, `\\gosmbad.test\sysvol\gosmbad.test\Policies`)
	if err != nil || !strings.EqualFold(sh.Name(), `\\dc.gosmbad.test\sysvol`) || rel != "gosmbad.test/Policies" {
		t.Fatalf("resolve: %v %q, %v", sh, rel, err)
	}
	if _, err := p.ReadDir(ctx, `\\GOSMBAD\netlogon`); err != nil {
		t.Fatalf("list netlogon: %v", err)
	}
	if got := dials(); !maps.Equal(got, map[string]int{"dc": 1, "dc.gosmbad.test": 1}) {
		t.Fatalf("dials %v", got)
	}
}
