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
	"cmp"
	"context"
	"io/fs"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func TestSplitUNC(t *testing.T) {
	tests := []struct {
		in                  string
		server, share, rest string
		err                 error
	}{
		{in: `\\srv\data`, server: "srv", share: "data"},
		{in: `\\srv\data\a\b`, server: "srv", share: "data", rest: `a\b`},
		{in: `//srv/data/a//b/`, server: "srv", share: "data", rest: `a\b`},
		{in: `\\srv`, err: ErrBadPath},
		{in: `\\\data`, err: ErrBadPath},
		{in: `\\srv\`, err: ErrBadPath},
		{in: `srv\data`, err: ErrBadPath},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			server, share, rest, err := splitUNC(tc.in)
			checkErr(t, err, tc.err)
			if server != tc.server || share != tc.share || rest != tc.rest {
				t.Fatalf("got %q %q %q", server, share, rest)
			}
		})
	}
}

func TestNewReferral(t *testing.T) {
	now := time.Unix(1e9, 0)
	link := []smb2.DFSReferral{{TTL: 60, Target: `\b\data\sub\`}, {Target: `\bad`}, {Target: ""}, {Target: `\c\x`}}
	tests := []struct {
		name     string
		path     string
		consumed int
		refs     []smb2.DFSReferral
		prefix   string
		targets  []string
		rewrite  string
		err      error
	}{
		{name: "link", path: `\\a\dfs\link\x\y`, consumed: 11, refs: link, prefix: `\\a\dfs\link`,
			targets: []string{`\\b\data\sub`, `\\c\x`}, rewrite: `\\b\data\sub\x\y`},
		{name: "whole path", path: `\\a\dfs\link`, consumed: 11, refs: link, prefix: `\\a\dfs\link`,
			targets: []string{`\\b\data\sub`, `\\c\x`}, rewrite: `\\b\data\sub`},
		{name: "non-ascii", path: `\\a\dfs\lïnk\é`, consumed: 11, refs: link, prefix: `\\a\dfs\lïnk`,
			targets: []string{`\\b\data\sub`, `\\c\x`}, rewrite: `\\b\data\sub\é`},
		{name: "nothing consumed", path: `\\a\dfs\link`, refs: link, err: ErrNoReferral},
		{name: "too much consumed", path: `\\a\dfs\link`, consumed: 12, refs: link, err: ErrNoReferral},
		{name: "mid component", path: `\\a\dfs\link`, consumed: 9, refs: link, err: ErrNoReferral},
		{name: "no usable target", path: `\\a\dfs\link`, consumed: 11, refs: link[1:3], err: ErrNoReferral},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := newReferral(tc.path, tc.consumed, tc.refs, now)
			checkErr(t, err, tc.err)
			if err != nil {
				return
			}
			if r.prefix != tc.prefix || !slices.Equal(r.targets, tc.targets) || !r.expires.Equal(now.Add(time.Minute)) {
				t.Fatalf("got %+v", r)
			}
			if got := r.rewrite(tc.path); got != tc.rewrite {
				t.Fatalf("rewrite %q, want %q", got, tc.rewrite)
			}
		})
	}
}

func TestCacheKeys(t *testing.T) {
	got := cacheKeys(`\\Srv\Data\A\b`)
	want := []string{`\\srv\data\a\b`, `\\srv\data\a`, `\\srv\data`}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestCreateName(t *testing.T) {
	tests := []struct {
		flags, caps uint32
		name, want  string
	}{
		{name: "a/b", want: `a\b`},
		{flags: smb2.ShareFlagDFS, name: "a/b", want: `srv\data\a\b`},
		{caps: smb2.ShareCapDFS, name: ".", want: `srv\data`},
	}
	for _, tc := range tests {
		sh := &Share{name: `\\srv\data`, flags: tc.flags, capabilities: tc.caps}
		if got := sh.createName(tc.name); got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc, got, tc.want)
		}
		r := sh.req(smb2.Create, nil)
		if dfs := r.flags&smb2.FlagDFSOperations != 0; dfs != sh.isDFS() {
			t.Errorf("%+v: DFS flag %v", tc, dfs)
		}
	}
}

func TestSessionReferral(t *testing.T) {
	refs := []smb2.DFSReferral{{Version: 3, Path: `\srv\dfs\l`, Target: `\other\share`}}
	tests := []struct {
		name     string
		sc       script
		consumed int
		err      error
	}{
		{name: "answer", consumed: 10, sc: script{smb2.Ioctl: ioctls(map[uint32]responder{
			smb2.FSCTLDfsGetReferrals: referralOut(10, refs...)})}},
		{name: "IPC$ refused", sc: script{smb2.TreeConnect: fail(smb2.StatusAccessDenied)}, err: smb2.StatusAccessDenied},
		{name: "refused", err: smb2.StatusNotSupported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := dialFake(t, &Dialer{Auth: keyed}, with(tc.sc))
			consumed, _, err := s.referral(context.Background(), `\srv\dfs\l`)
			checkErr(t, err, tc.err)
			if consumed != tc.consumed {
				t.Fatalf("consumed %d", consumed)
			}
		})
	}
}

// corp is the domain of the domain tests: its namespace ns is the DFS root
// of srva, and dc1 answers its referrals.
func corp(dcs ...string) *server.DFSDomain {
	return &server.DFSDomain{Names: []string{"CORP", "corp.test"}, DCs: dcs,
		Namespaces: map[string][]string{"ns": {`\\srva\dfs`}, "gone": {`\\down\dfs`}}}
}

func TestPoolDomain(t *testing.T) {
	tests := []struct {
		name   string
		domain *server.DFSDomain // dc1's; nil is corp("dc1")
		dc     string            // PoolOptions.DC; "" is dc1
		path   string
		want   string
		err    error
	}{
		{name: "namespace root", path: `\\corp.test\ns\top`, want: "root file"},
		{name: "link under a namespace", path: `\\CORP\NS\link\file`, want: "on b"},
		{name: "server", path: `\\srvb\data\g`, want: "b root"},
		{name: "dc failover", domain: corp("down", "dc1"), path: `\\corp\ns\top`, want: "root file"},
		{name: "namespace target down", path: `\\corp\gone\x`, err: errMsg("down")},
		{name: "unknown namespace", path: `\\corp\nope\x`, err: errMsg("referral for")},
		{name: "every dc down", domain: corp("down", "down2"), path: `\\corp\ns\top`, err: errMsg("down2")},
		{name: "no dcs", domain: corp(), path: `\\corp\ns\top`, err: ErrNoReferral},
		{name: "no domains", domain: &server.DFSDomain{}, path: `\\srvb\data\g`, err: ErrNoReferral},
		{name: "dc down", dc: "down", path: `\\srvb\data\g`, err: errMsg("down")},
		{name: "dc without dfs", dc: "srvb", path: `\\srvb\data\g`, err: errMsg("referral for")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.add("dc1", serveServer(t, &server.Server{DFSDomain: cmp.Or(tc.domain, corp("dc1"))}))
			got, err := w.pool(t, func(o *PoolOptions) { o.DC = cmp.Or(tc.dc, "dc1") }).ReadFile(ctxT(t), tc.path)
			checkErr(t, err, tc.err)
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPoolDomainCache(t *testing.T) {
	w := newWorld(t)
	w.add("dc1", serveServer(t, &server.Server{DFSDomain: corp("dc1")}))
	clock := &fakeClock{t: time.Unix(1e9, 0)}
	o := w.opts()
	o.DC = "dc1"
	p := newPool(o, clock.now, nil, nil)
	defer func() { _ = p.Close() }()
	read := func() {
		t.Helper()
		if got, err := p.ReadFile(ctxT(t), `\\corp\ns\link\file`); err != nil || string(got) != "on b" {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	lists := func() map[string]*nameList {
		p.mu.Lock()
		defer p.mu.Unlock()
		return maps.Clone(p.lists)
	}

	read()
	first := lists()
	if len(first) != 2 || first[""] == nil || first[`\\corp`] == nil || p.refs[`\\corp\ns`] == nil {
		t.Fatalf("lists %v, referrals %v", first, p.refs)
	}
	read()
	if !maps.Equal(lists(), first) {
		t.Fatal("live name lists asked again")
	}
	clock.add(301 * time.Second)
	read()
	if again := lists(); again[""] == first[""] || again[`\\corp`] == first[`\\corp`] {
		t.Fatal("expired name lists used")
	}
	if got := w.dialed(); got["dc1"] != 1 || got["srva"] != 1 || got["srvb"] != 1 {
		t.Fatalf("dials %v", got)
	}
	clock.add(301 * time.Second)
	p.reap()
	if len(lists()) != 0 || len(p.refs) != 0 {
		t.Fatalf("expired entries kept: %v %v", lists(), p.refs)
	}
}

func TestNewNameList(t *testing.T) {
	now := time.Unix(1e9, 0)
	list := smb2.DFSReferral{Flags: smb2.DFSReferralNameList, TTL: 60, Path: "CORP", Names: []string{`\dc1`, `\`, `dc2\`}}
	tests := []struct {
		name     string
		refs     []smb2.DFSReferral
		expanded bool
		want     []string
		err      error
	}{
		{name: "special names", refs: []smb2.DFSReferral{{Path: `\skipped`}, list, {Flags: 2, TTL: 1, Path: `\corp.test`}},
			want: []string{"CORP", "corp.test"}},
		{name: "expanded names", refs: []smb2.DFSReferral{list}, expanded: true, want: []string{"dc1", "dc2"}},
		{name: "none", refs: []smb2.DFSReferral{{Path: `\x`}}, err: ErrNoReferral},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, err := newNameList(tc.refs, tc.expanded, now)
			checkErr(t, err, tc.err)
			if err == nil && (!slices.Equal(l.names, tc.want) || !l.expires.Equal(now.Add(time.Minute))) {
				t.Fatalf("got %+v", l)
			}
		})
	}
}

func TestDFSLinksListed(t *testing.T) {
	sh := memShare(t, "dfs", map[string]string{"top": "x"}, map[string][]string{"link": {`\\b\data`}})
	if err := sh.FS.(*memfs.FS).Symlink("top", "sym"); err != nil {
		t.Fatal(err)
	}
	w := &world{addrs: map[string]string{"a": serveShares(t, sh)}, dials: map[string]int{}}
	entries, err := w.pool(t, nil).ReadDir(ctxT(t), `\\a\dfs`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]fs.FileMode{}
	for _, e := range entries {
		got[e.Name()] = e.Type()
	}
	want := map[string]fs.FileMode{"top": 0, "link": fs.ModeDir, "sym": fs.ModeSymlink}
	if !maps.Equal(got, want) {
		t.Fatalf("listed %v, want %v", got, want)
	}
}
