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

package server_test

import (
	"reflect"
	"testing"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

// dfsServer serves "data" plus a DFS root "dfs" with links.
func dfsServer(t *testing.T) string {
	t.Helper()
	m := memfs.New()
	seed(t, m, "file", "x")
	seed(t, m, "linkx", "y")
	_, addr := newServer(t, func(s *server.Server) {
		s.Shares = append(s.Shares, &server.Share{Name: "dfs", FS: m, DFS: map[string][]string{
			"link":     {`\\b\data\sub`, `//c/data`},
			"/a/b/":    {`\\d\x`},
			"a":        {`\\e\y`},
			"empty":    nil,
			`\`:        {`\\f\z`},
			"deep/one": {`\\g\w`},
		}})
		s.DFSDomain = &server.DFSDomain{Names: []string{"CORP", "corp.test"}, DCs: []string{"dc1", `\dc2`},
			Namespaces: map[string][]string{"ns": {`\\h\dfs`, `//i/dfs`}, "none": nil}}
	})
	return addr
}

func TestDFSTreeConnect(t *testing.T) {
	addr := dfsServer(t)
	for _, tc := range []struct {
		share string
		flags uint32
		caps  uint32
	}{
		{"dfs", smb2.ShareFlagDFS | smb2.ShareFlagDFSRoot, smb2.ShareCapDFS},
		{"data", 0, 0},
	} {
		t.Run(tc.share, func(t *testing.T) {
			c := dial(t, addr)
			want(t, c.negotiate(c.negReq()), 0)
			if c.neg.Capabilities&smb2.CapDFS == 0 {
				t.Error("negotiate does not advertise CAP_DFS")
			}
			want(t, c.login(ntlmUser(testUser, testPass)), 0)
			h, resp := c.call(smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\127.0.0.1\` + tc.share}).Encode())
			want(t, h.Status, 0)
			tr, err := smb2.DecodeTreeConnectResponse(resp)
			if err != nil {
				t.Fatal(err)
			}
			if tr.ShareFlags != tc.flags || tr.Capabilities != tc.caps {
				t.Errorf("flags %#x caps %#x, want %#x %#x", tr.ShareFlags, tr.Capabilities, tc.flags, tc.caps)
			}
		})
	}
}

func TestDFSCapability(t *testing.T) {
	for _, tc := range []struct {
		name   string
		domain *server.DFSDomain
		want   bool
	}{
		{name: "no DFS"},
		{name: "domain only", domain: &server.DFSDomain{Names: []string{"corp"}}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.DFSDomain = tc.domain })
			c := dial(t, addr)
			want(t, c.negotiate(c.negReq()), 0)
			if got := c.neg.Capabilities&smb2.CapDFS != 0; got != tc.want {
				t.Errorf("CAP_DFS %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDFSCreate(t *testing.T) {
	addr := dfsServer(t)
	c := dial(t, addr)
	want(t, c.negotiate(c.negReq()), 0)
	want(t, c.login(ntlmUser(testUser, testPass)), 0)
	want(t, c.treeConnect("dfs"), 0)
	dfsFlag := func(h *smb2.Header) { h.Flags |= smb2.FlagDFSOperations }
	for _, tc := range []struct {
		name   string
		dfs    bool
		dir    bool
		status smb2.Status
	}{
		{name: `host\dfs\file`, dfs: true},
		{name: `\host\dfs\file`, dfs: true},
		{name: `host\dfs`, dfs: true, dir: true},
		{name: `host\dfs\`, dfs: true, dir: true},
		{name: `file`, dfs: true, status: smb2.StatusObjectPathNotFound},
		{name: `file`},
		{name: `linkx`},
		{name: `host\dfs\linkx`, dfs: true},
		{name: `host\dfs\link`, dfs: true, status: smb2.StatusPathNotCovered},
		{name: `host\dfs\LINK\x\y`, dfs: true, status: smb2.StatusPathNotCovered},
		{name: `link`, status: smb2.StatusPathNotCovered},
		{name: `a\b\c`, status: smb2.StatusPathNotCovered},
		{name: `a`, status: smb2.StatusPathNotCovered},
		{name: `deep`, dir: true, status: smb2.StatusObjectNameNotFound},
		{name: `deep\one`, status: smb2.StatusPathNotCovered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := createReq(tc.name)
			req.CreateDisposition = smb2.FileOpen
			if tc.dir {
				req = dirReq(tc.name)
				req.CreateDisposition = smb2.FileOpen
			}
			var mods []func(*smb2.Header)
			if tc.dfs {
				mods = append(mods, dfsFlag)
			}
			h, resp := c.call(smb2.Create, req.Encode(), mods...)
			want(t, h.Status, tc.status)
			if h.Status == 0 {
				cr, err := smb2.DecodeCreateResponse(resp)
				if err != nil {
					t.Fatal(err)
				}
				want(t, c.closeFile(cr.FileID), 0)
			}
		})
	}
}

func TestDFSReferral(t *testing.T) {
	addr := dfsServer(t)
	c := connect(t, addr)
	ex := func(path string) []byte {
		name := smb2.EncodeUTF16(path)
		b := le.AppendUint16(nil, 4)
		b = le.AppendUint16(b, 0)
		b = le.AppendUint32(b, uint32(2+len(name)))
		b = le.AppendUint16(b, uint16(len(name)))
		return append(b, name...)
	}
	req := smb2.EncodeDFSReferralRequest
	root := []smb2.DFSReferral{{Version: 3, ServerType: 1, TTL: 300, Path: `\h\dfs`, Target: `\h\dfs`}}
	for _, tc := range []struct {
		name     string
		code     uint32
		in       []byte
		status   smb2.Status
		consumed int
		refs     []smb2.DFSReferral
	}{
		{name: "root", in: req(`\h\dfs`), consumed: 6, refs: root},
		{name: "root trailing", in: req(`\h\dfs\`), consumed: 6, refs: root},
		{name: "link", in: req(`\h\dfs\Link\x\y`), consumed: 11, refs: []smb2.DFSReferral{
			{Version: 3, TTL: 300, Path: `\h\dfs\Link`, Target: `\b\data\sub`},
			{Version: 3, TTL: 300, Path: `\h\dfs\Link`, Target: `\c\data`}}},
		{name: "nested link", in: req(`\h\dfs\a\b\c`), consumed: 10, refs: []smb2.DFSReferral{
			{Version: 3, TTL: 300, Path: `\h\dfs\a\b`, Target: `\d\x`}}},
		{name: "ex", code: smb2.FSCTLDfsGetReferralsEx, in: ex(`\h\dfs`), consumed: 6, refs: root},
		{name: "ex short", code: smb2.FSCTLDfsGetReferralsEx, in: []byte{4, 0}, status: smb2.StatusInvalidParameter},
		{name: "ex name overflows", code: smb2.FSCTLDfsGetReferralsEx, in: append(ex(`\h\dfs`)[:8], 0xff, 0, 0, 0),
			status: smb2.StatusInvalidParameter},
		{name: "malformed", in: []byte{4}, status: smb2.StatusInvalidParameter},
		{name: "server only", in: req(`\h`), status: smb2.StatusNotFound},
		{name: "unknown share", in: req(`\h\nope\x`), status: smb2.StatusNotFound},
		{name: "not a dfs share", in: req(`\h\data\x`), status: smb2.StatusNotFound},
		{name: "not a link", in: req(`\h\dfs\file`), status: smb2.StatusNotFound},
		{name: "link without targets", in: req(`\h\dfs\empty`), status: smb2.StatusNotFound},
		{name: "domains", in: req(``), refs: []smb2.DFSReferral{
			{Version: 3, Flags: 2, TTL: 300, Path: `\CORP`}, {Version: 3, Flags: 2, TTL: 300, Path: `\corp.test`}}},
		{name: "dcs", in: req(`\corp`), refs: []smb2.DFSReferral{
			{Version: 3, Flags: 2, TTL: 300, Path: `\corp`, Names: []string{`\dc1`, `\dc2`}}}},
		{name: "domain root", in: req(`\CORP.TEST\NS\x`), consumed: 13, refs: []smb2.DFSReferral{
			{Version: 3, ServerType: 1, TTL: 300, Path: `\CORP.TEST\NS`, Target: `\h\dfs`},
			{Version: 3, ServerType: 1, TTL: 300, Path: `\CORP.TEST\NS`, Target: `\i\dfs`}}},
		{name: "unknown namespace", in: req(`\corp\nope`), status: smb2.StatusNotFound},
		{name: "namespace without targets", in: req(`\corp\none`), status: smb2.StatusNotFound},
		{name: "domain share", in: req(`\corp\dfs`), consumed: 9, refs: []smb2.DFSReferral{
			{Version: 3, ServerType: 1, TTL: 300, Path: `\corp\dfs`, Target: `\corp\dfs`}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := tc.code
			if code == 0 {
				code = smb2.FSCTLDfsGetReferrals
			}
			h, resp := c.ioctl(smb2.AnyFileID, code, tc.in, 4096)
			want(t, h.Status, tc.status)
			if h.Status != 0 {
				return
			}
			ir, err := smb2.DecodeIoctlResponse(resp)
			if err != nil {
				t.Fatal(err)
			}
			consumed, refs, err := smb2.DecodeDFSReferralResponse(ir.Output)
			if err != nil {
				t.Fatal(err)
			}
			if consumed != tc.consumed || !reflect.DeepEqual(refs, tc.refs) {
				t.Errorf("got %d %+v, want %d %+v", consumed, refs, tc.consumed, tc.refs)
			}
		})
	}
}

func TestDFSListing(t *testing.T) {
	m := memfs.New()
	seed(t, m, "file", "data")
	seed(t, m, "link", "shadowed by the link")
	if err := m.Mkdir("sub", 0o755); err != nil {
		t.Fatal(err)
	}
	_, addr := newServer(t, func(s *server.Server) {
		s.Shares = append(s.Shares, &server.Share{Name: "dfs", FS: m, DFS: map[string][]string{
			"link":      {`\\b\data`},
			"away":      {`\\c\data`},
			"zed":       {`\\c\data`},
			`sub\inner`: {`\\d\data`},
			`\`:         {`\\e\data`},
		}})
	})
	c := connect(t, addr)
	want(t, c.treeConnect("dfs"), 0)
	const linkAttrs = smb2.FileAttributeDirectory | smb2.FileAttributeReparsePoint
	for _, tc := range []struct {
		dir, pattern string
		want         map[string]uint32 // name -> attributes
	}{
		{dir: "", want: map[string]uint32{".": smb2.FileAttributeDirectory, "..": smb2.FileAttributeDirectory,
			"away": linkAttrs, "file": smb2.FileAttributeNormal, "link": linkAttrs, "sub": smb2.FileAttributeDirectory,
			"zed": linkAttrs}},
		{dir: "", pattern: "a*", want: map[string]uint32{"away": linkAttrs}},
		{dir: "SUB", want: map[string]uint32{".": smb2.FileAttributeDirectory, "..": smb2.FileAttributeDirectory,
			"inner": linkAttrs}},
	} {
		t.Run(tc.dir+"/"+tc.pattern, func(t *testing.T) {
			fid := c.mustOpen(dirReq(tc.dir))
			got := map[string]uint32{}
			// One entry at a time, so that continuations recheck the
			// links, which the backend does not have.
			for {
				h, resp := c.call(smb2.QueryDirectory, (&smb2.QueryDirectoryRequest{
					FileInformationClass: smb2.FileIdBothDirectoryInformation, Flags: smb2.ReturnSingleEntry,
					FileID: fid, FileName: tc.pattern, OutputBufferLength: 4096}).Encode())
				if h.Status == smb2.StatusNoMoreFiles {
					break
				}
				want(t, h.Status, 0)
				br, err := smb2.DecodeBufferResponse(resp)
				if err != nil {
					t.Fatal(err)
				}
				ents, err := smb2.DecodeDirEntries(smb2.FileIdBothDirectoryInformation, br.Buffer)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range ents {
					got[e.Name] = e.FileAttributes
					isLink := e.FileAttributes == linkAttrs
					if tag := e.EaSize == 0x8000000A; tag != isLink || isLink && (e.EndOfFile != 0 || e.AllocationSize != 0) {
						t.Errorf("%s: attrs %#x ea %#x size %d", e.Name, e.FileAttributes, e.EaSize, e.EndOfFile)
					}
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %#x, want %#x", got, tc.want)
			}
			want(t, c.closeFile(fid), 0)
		})
	}
	// Without a DFSDomain, referrals are the shares' alone.
	for path, st := range map[string]smb2.Status{`\h\dfs\zed`: 0, ``: smb2.StatusNotFound} {
		h, _ := c.ioctl(smb2.AnyFileID, smb2.FSCTLDfsGetReferrals, smb2.EncodeDFSReferralRequest(path), 4096)
		want(t, h.Status, st)
	}
}
