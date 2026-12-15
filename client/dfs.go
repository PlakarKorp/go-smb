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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/PlakarKorp/go-smb/smb2"
)

// DFS errors.
var (
	// ErrBadPath is returned for paths that are not \\server\share[\path].
	ErrBadPath = errors.New(`smb: want \\server\share[\path]`)
	// ErrDFSLoop is returned when resolving a path takes more referrals
	// than allowed, or a referral leads back to the path it was asked for.
	ErrDFSLoop = errors.New("smb: too many DFS referrals")
	// ErrNoReferral is returned when a server's referral cannot be used.
	ErrNoReferral = errors.New("smb: unusable DFS referral")
)

// isDFS reports whether the tree is part of a DFS namespace, MS-SMB2
// 3.2.5.5: CREATE names on it are full DFS paths.
func (sh *Share) isDFS() bool {
	return sh.flags&smb2.ShareFlagDFS != 0 || sh.capabilities&smb2.ShareCapDFS != 0
}

// createName is the CREATE name of a path relative to the share: on DFS
// trees the full server\share\path, MS-SMB2 3.2.4.3.
func (sh *Share) createName(name string) string {
	p := winPath(name)
	if !sh.isDFS() {
		return p
	}
	full := strings.TrimLeft(sh.name, `\`)
	if p != "" {
		full += `\` + p
	}
	return full
}

// referral asks for the referrals of a DFS path, \server\share[\path], and
// returns how many UTF-16 units of it the answer covers.
func (s *Session) referral(ctx context.Context, path string) (int, []smb2.DFSReferral, error) {
	ipc, err := s.mountIPC(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = ipc.Umount(ctx) }() // IPC$ is only a means here
	out, err := ipc.ioctl(ctx, smb2.AnyFileID, smb2.FSCTLDfsGetReferrals, smb2.EncodeDFSReferralRequest(path), 64<<10)
	if err != nil {
		return 0, nil, err
	}
	return smb2.DecodeDFSReferralResponse(out)
}

// splitUNC splits \\server\share\path, with either separator, dropping
// empty components of path.
func splitUNC(p string) (server, share, rest string, err error) {
	p, ok := strings.CutPrefix(strings.ReplaceAll(p, "/", `\`), `\\`)
	parts := strings.Split(p, `\`)
	if !ok || len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", fmt.Errorf("%q: %w", p, ErrBadPath)
	}
	var comps []string
	for _, c := range parts[2:] {
		if c != "" {
			comps = append(comps, c)
		}
	}
	return parts[0], parts[1], strings.Join(comps, `\`), nil
}

func joinUNC(server, share, rest string) string {
	p := `\\` + server + `\` + share
	if rest != "" {
		p += `\` + rest
	}
	return p
}

// referral is a cached answer: paths under prefix lead to targets.
type referral struct {
	prefix  string   // \\server\share[\link]
	targets []string // \\server\share[\path]
	pick    int      // the target in use, moved on when one fails
	expires time.Time
}

// newReferral makes a cache entry of an answer for path, a UNC path.
func newReferral(path string, consumed int, refs []smb2.DFSReferral, now time.Time) (*referral, error) {
	u := utf16.Encode([]rune(path[1:]))
	if consumed <= 0 || consumed > len(u) || consumed < len(u) && u[consumed] != '\\' {
		return nil, fmt.Errorf("%w: %d units of %s consumed", ErrNoReferral, consumed, path)
	}
	r := &referral{prefix: `\` + string(utf16.Decode(u[:consumed]))}
	for _, ref := range refs {
		srv, share, rest, err := splitUNC(`\` + ref.Target)
		if err == nil && ref.Target != "" {
			r.targets = append(r.targets, joinUNC(srv, share, rest))
		}
	}
	if len(r.targets) == 0 {
		return nil, fmt.Errorf("%w: no target for %s", ErrNoReferral, path)
	}
	r.expires = now.Add(time.Duration(refs[0].TTL) * time.Second)
	return r, nil
}

// rewrite replaces the prefix of path, which it covers, with the current
// target. Prefix and path differ at most in case, so components are
// counted rather than bytes.
func (r *referral) rewrite(path string) string {
	n := strings.Count(r.prefix, `\`) - 1
	tail := strings.Split(path[2:], `\`)[n:]
	return strings.Join(append([]string{r.targets[r.pick]}, tail...), `\`)
}

// cacheKeys lists the lookup keys of path, longest first, down to
// \\server\share.
func cacheKeys(path string) []string {
	parts := strings.Split(strings.ToLower(path[2:]), `\`)
	keys := make([]string, 0, len(parts)-1)
	for n := len(parts); n >= 2; n-- {
		keys = append(keys, `\\`+strings.Join(parts[:n], `\`))
	}
	return keys
}

// nameList is a cached name list referral: the trusted domains, or the DCs
// of a domain.
type nameList struct {
	names   []string // without their leading backslash
	pick    int      // the DC in use, moved on when one fails
	expires time.Time
}

// newNameList collects the SpecialNames of a domain referral or, expanded,
// the ExpandedNames of a DC referral, MS-DFSC 2.2.5.3.2.
func newNameList(refs []smb2.DFSReferral, expanded bool, now time.Time) (*nameList, error) {
	l := &nameList{}
	for _, r := range refs {
		if r.Flags&smb2.DFSReferralNameList == 0 {
			continue
		}
		names := []string{r.Path}
		if expanded {
			names = r.Names
		}
		for _, n := range names {
			if n = strings.Trim(n, `\`); n != "" {
				l.names = append(l.names, n)
			}
		}
		if l.expires.IsZero() {
			l.expires = now.Add(time.Duration(r.TTL) * time.Second)
		}
	}
	if len(l.names) == 0 {
		return nil, fmt.Errorf("%w: empty name list", ErrNoReferral)
	}
	return l, nil
}

// names returns the live name list under key, asking server for the
// referral of path when there is none.
func (p *Pool) names(ctx context.Context, key, server, path string, expanded bool) (*nameList, error) {
	now := p.now()
	p.mu.Lock()
	l := p.lists[key]
	p.mu.Unlock()
	if l != nil && now.Before(l.expires) {
		return l, nil
	}
	e, err := p.acquire(ctx, server)
	if err != nil {
		return nil, err
	}
	_, refs, err := e.s.referral(ctx, path)
	p.release(e, err)
	if err != nil {
		return nil, fmt.Errorf("referral for %q: %w", path, err)
	}
	if l, err = newNameList(refs, expanded, now); err != nil {
		return nil, fmt.Errorf("referral for %q: %w", path, err)
	}
	p.mu.Lock()
	p.lists[key] = l
	p.mu.Unlock()
	return l, nil
}

// domainRoot resolves \\domain\ns, when domain is one the DC trusts, with
// a root referral from one of the domain's DCs, and caches it.
func (p *Pool) domainRoot(ctx context.Context, domain, ns string) (bool, error) {
	if p.opts.DC == "" {
		return false, nil
	}
	domains, err := p.names(ctx, "", p.opts.DC, "", false)
	if err != nil {
		return false, err
	}
	if !slices.ContainsFunc(domains.names, func(n string) bool { return strings.EqualFold(n, domain) }) {
		return false, nil
	}
	dcs, err := p.names(ctx, `\\`+strings.ToLower(domain), p.opts.DC, `\`+domain, true)
	if err != nil {
		return true, err
	}
	var errs []error
	for range dcs.names {
		p.mu.Lock()
		dc := dcs.names[dcs.pick]
		p.mu.Unlock()
		e, err := p.acquire(ctx, dc)
		if err != nil {
			errs = append(errs, err)
			p.mu.Lock()
			dcs.pick = (dcs.pick + 1) % len(dcs.names)
			p.mu.Unlock()
			continue
		}
		_, _, err = p.refer(ctx, e.s, joinUNC(domain, ns, ""))
		p.release(e, err)
		return true, err
	}
	return true, errors.Join(errs...)
}
