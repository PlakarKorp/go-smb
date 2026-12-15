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

package server

import (
	"io/fs"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
)

const (
	// dfsTTL is how long, in seconds, clients may cache our referrals.
	dfsTTL = 300
	// reparseTagDFS marks DFS links in directory listings, MS-FSCC 2.1.2.1.
	reparseTagDFS = smb2.ReparseTagDFS
)

// DFSDomain describes a domain-based DFS namespace for a server to answer
// referrals as one of the domain's controllers, MS-DFSC 3.2.5.
type DFSDomain struct {
	// Names are the domain's names, NetBIOS and DNS, listed by domain
	// referrals.
	Names []string
	// DCs name the domain's controllers, listed by DC referrals.
	DCs []string
	// Namespaces maps each namespace to its root targets, \\server\share,
	// in the order clients should try them.
	Namespaces map[string][]string
}

// referral answers the domain referral (empty path), the DC referral
// (\domain) and the root referral (\domain\namespace[\...]); false leaves
// path to the shares.
func (d *DFSDomain) referral(path string) ([]byte, bool) {
	if d == nil {
		return nil, false
	}
	parts := strings.SplitN(strings.Trim(path, `\`), `\`, 3)
	if parts[0] == "" {
		refs := make([]smb2.DFSReferral, 0, len(d.Names))
		for _, n := range d.Names {
			refs = append(refs, smb2.DFSReferral{Flags: smb2.DFSReferralNameList, TTL: dfsTTL, Path: `\` + n})
		}
		return smb2.EncodeDFSReferralResponse(0, refs), true
	}
	if !slices.ContainsFunc(d.Names, func(n string) bool { return strings.EqualFold(n, parts[0]) }) {
		return nil, false
	}
	domain := `\` + parts[0]
	if len(parts) == 1 {
		dcs := make([]string, 0, len(d.DCs))
		for _, dc := range d.DCs {
			dcs = append(dcs, `\`+strings.TrimLeft(dc, `\`))
		}
		return smb2.EncodeDFSReferralResponse(0, []smb2.DFSReferral{
			{Flags: smb2.DFSReferralNameList, TTL: dfsTTL, Path: domain, Names: dcs}}), true
	}
	for ns, targets := range d.Namespaces {
		if !strings.EqualFold(ns, parts[1]) || len(targets) == 0 {
			continue
		}
		root := domain + `\` + parts[1]
		refs := make([]smb2.DFSReferral, 0, len(targets))
		for _, t := range targets {
			refs = append(refs, smb2.DFSReferral{ServerType: 1, TTL: dfsTTL, Path: root,
				Target: `\` + strings.TrimLeft(strings.ReplaceAll(t, "/", `\`), `\`)})
		}
		return smb2.EncodeDFSReferralResponse(units(root), refs), true
	}
	return nil, false
}

func (s *Server) hasDFS() bool {
	if s.DFSDomain != nil {
		return true
	}
	for _, sh := range s.Shares {
		if len(sh.DFS) > 0 {
			return true
		}
	}
	return false
}

// dfsLink returns the prefix of name, relative to the share and
// backslash-separated, that names a link, and the link's targets. Links do
// not nest, but the longest match wins so that a bad map stays predictable.
func (sh *Share) dfsLink(name string) (string, []string) {
	var link string
	var targets []string
	for k, v := range sh.DFS {
		l := strings.Trim(strings.ReplaceAll(k, "/", `\`), `\`)
		if l == "" || len(l) > len(name) || len(l) <= len(link) || !strings.EqualFold(name[:len(l)], l) {
			continue
		}
		if len(name) == len(l) || name[len(l)] == '\\' {
			link, targets = name[:len(l)], v
		}
	}
	return link, targets
}

// dfsName strips the server\share prefix that a client puts in CREATE names
// with SMB2_FLAGS_DFS_OPERATIONS, and refuses names under a link: the
// client resolves those with a referral, MS-SMB2 3.3.5.9.
func dfsName(r *request, req *smb2.CreateRequest) smb2.Status {
	if r.tree.ipc {
		return 0
	}
	if r.hdr.Flags&smb2.FlagDFSOperations != 0 {
		parts := strings.SplitN(strings.TrimLeft(req.Name, `\`), `\`, 3)
		if len(parts) < 2 {
			return smb2.StatusObjectPathNotFound
		}
		req.Name = ""
		if len(parts) == 3 {
			req.Name = parts[2]
		}
	}
	if link, _ := r.tree.share.dfsLink(strings.Trim(req.Name, `\`)); link != "" {
		return smb2.StatusPathNotCovered
	}
	return 0
}

// isDFSLink reports whether full, a vfs path of the share, is a link.
func (sh *Share) isDFSLink(full string) bool {
	name := winName(full)
	link, _ := sh.dfsLink(name)
	return link != "" && len(link) == len(name)
}

// dfsLinksIn returns the links directly under dir, a vfs directory of the
// share, that list lacks: listings show links as directories, like Windows
// and Samba do, with self's times.
func (sh *Share) dfsLinksIn(dir string, list []*vfs.Info, self *vfs.Info) []*vfs.Info {
	var out []*vfs.Info
	has := func(name string) bool {
		eq := func(fi *vfs.Info) bool { return strings.EqualFold(fi.Name, name) }
		return slices.ContainsFunc(list, eq) || slices.ContainsFunc(out, eq)
	}
	for k := range sh.DFS {
		l := strings.Trim(strings.ReplaceAll(k, `\`, "/"), "/")
		parent, name := ".", l
		if i := strings.LastIndexByte(l, '/'); i >= 0 {
			parent, name = l[:i], l[i+1:]
		}
		if name == "" || !strings.EqualFold(parent, dir) || has(name) {
			continue
		}
		out = append(out, &vfs.Info{Name: name, Mode: fs.ModeDir | 0o755, ModTime: self.ModTime,
			AccessTime: self.AccessTime, ChangeTime: self.ChangeTime, BirthTime: self.BirthTime})
	}
	slices.SortFunc(out, func(a, b *vfs.Info) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// dfsLinkEntry makes a listing's entry for a link look like Windows': a
// directory reparse point tagged IO_REPARSE_TAG_DFS.
func dfsLinkEntry(e *smb2.DirEntry) {
	e.FileAttributes = smb2.FileAttributeDirectory | smb2.FileAttributeReparsePoint
	e.EaSize = reparseTagDFS
	e.EndOfFile, e.AllocationSize = 0, 0
}

// referral answers FSCTL_DFS_GET_REFERRALS(_EX) for \server\share[\path]:
// a root referral to ourselves for a DFS share, a link referral listing
// the link's targets for a path under a link.
func (c *conn) referral(code uint32, in []byte) ([]byte, smb2.Status) {
	if !c.srv.hasDFS() {
		return nil, smb2.StatusFsDriverRequired
	}
	path, ok := referralPath(code, in)
	if !ok {
		return nil, smb2.StatusInvalidParameter
	}
	if b, ok := c.srv.DFSDomain.referral(path); ok {
		return b, 0
	}
	parts := strings.SplitN(strings.TrimLeft(path, `\`), `\`, 3)
	if len(parts) < 2 {
		return nil, smb2.StatusNotFound
	}
	sh := c.srv.share(parts[1])
	if sh == nil || len(sh.DFS) == 0 {
		return nil, smb2.StatusNotFound
	}
	root := `\` + parts[0] + `\` + parts[1]
	if len(parts) == 2 || strings.Trim(parts[2], `\`) == "" {
		return smb2.EncodeDFSReferralResponse(units(root), []smb2.DFSReferral{
			{ServerType: 1, TTL: dfsTTL, Path: root, Target: root}}), 0
	}
	link, targets := sh.dfsLink(strings.Trim(parts[2], `\`))
	if link == "" || len(targets) == 0 {
		return nil, smb2.StatusNotFound
	}
	prefix := root + `\` + link
	refs := make([]smb2.DFSReferral, 0, len(targets))
	for _, t := range targets {
		refs = append(refs, smb2.DFSReferral{TTL: dfsTTL, Path: prefix,
			Target: `\` + strings.TrimLeft(strings.ReplaceAll(t, "/", `\`), `\`)})
	}
	return smb2.EncodeDFSReferralResponse(units(prefix), refs), 0
}

// referralPath decodes REQ_GET_DFS_REFERRAL or, for the _EX control,
// REQ_GET_DFS_REFERRAL_EX, MS-DFSC 2.2.3.
func referralPath(code uint32, in []byte) (string, bool) {
	if code == smb2.FSCTLDfsGetReferrals {
		_, path, err := smb2.DecodeDFSReferralRequest(in)
		return strings.TrimRight(path, "\x00"), err == nil
	}
	if len(in) < 10 {
		return "", false
	}
	n := int(le.Uint16(in[8:]))
	if n > len(in)-10 {
		return "", false
	}
	return strings.TrimRight(smb2.DecodeUTF16(in[10:10+n]), "\x00"), true
}

// units counts UTF-16 code units, the unit of PathConsumed.
func units(s string) int { return len(utf16.Encode([]rune(s))) }
