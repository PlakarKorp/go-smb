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
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
)

func makeSID(auth byte, subs ...uint32) []byte {
	b := []byte{1, byte(len(subs)), 0, 0, 0, 0, 0, auth}
	for _, s := range subs {
		b = le.AppendUint32(b, s)
	}
	return b
}

// Well-known SIDs, MS-DTYP 2.4.2.4.
var (
	sidEveryone      = makeSID(1, 0)
	sidCreatorOwner  = makeSID(3, 0)
	sidCreatorGroup  = makeSID(3, 1)
	sidAnonymous     = makeSID(5, 7)
	sidAuthenticated = makeSID(5, 11)
	sidUsers         = makeSID(5, 32, 545)
	sidGuests        = makeSID(5, 32, 546)
)

// userRID gives every user name a stable RID, so that ACLs naming a user
// keep their meaning across restarts.
func userRID(user string) uint32 {
	h := sha256.Sum256([]byte(strings.ToLower(user)))
	return 1000 + le.Uint32(h[12:])%0x7fff0000
}

// userSID is the built-in SID of a user: its RID in the machine domain,
// as samr names it.
func (s *Server) userSID(user string) []byte { return withRID(s.machine().sid, userRID(user)) }

// sids is the token of the session: its own SID first, then its groups.
func (s *session) sids() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.anon:
		return [][]byte{sidAnonymous, sidEveryone}
	case s.guest:
		return [][]byte{s.srv.userSID(s.user), sidGuests, sidEveryone}
	case s.token != nil:
		return s.token
	}
	return [][]byte{s.srv.userSID(s.user), sidUsers, sidAuthenticated, sidEveryone}
}

// tokenOf parses the SIDs Server.Token gives and adds the groups every
// authenticated user has; none gives a nil token.
func tokenOf(strs []string) ([][]byte, error) {
	if len(strs) == 0 {
		return nil, nil
	}
	var t [][]byte
	for _, str := range strs {
		sid, err := parseSID(str)
		if err != nil {
			return nil, err
		}
		t = append(t, sid)
	}
	return append(t, sidUsers, sidAuthenticated, sidEveryone), nil
}

// parseSID parses the string form of a SID, MS-DTYP 2.4.2.1.
func parseSID(str string) ([]byte, error) {
	f := strings.Split(str, "-")
	if len(f) < 3 || len(f) > 18 || !strings.EqualFold(f[0], "S") || f[1] != "1" {
		return nil, fmt.Errorf("invalid SID %q", str)
	}
	auth, err := strconv.ParseUint(f[2], 10, 48)
	if err != nil {
		return nil, fmt.Errorf("invalid SID %q: %w", str, err)
	}
	b := []byte{1, byte(len(f) - 3), byte(auth >> 40), byte(auth >> 32), byte(auth >> 24), byte(auth >> 16), byte(auth >> 8), byte(auth)}
	for _, sub := range f[3:] {
		n, err := strconv.ParseUint(sub, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid SID %q: %w", str, err)
		}
		b = le.AppendUint32(b, uint32(n))
	}
	return b, nil
}

func sidLen(b []byte) int {
	if len(b) < 8 || len(b) < 8+4*int(b[1]) {
		return 0
	}
	return 8 + 4*int(b[1])
}

func hasSID(sids [][]byte, s []byte) bool {
	n := sidLen(s)
	if n == 0 {
		return false
	}
	for _, t := range sids {
		if bytes.Equal(t, s[:n]) {
			return true
		}
	}
	return false
}

// ACE types and flags, MS-DTYP 2.4.4.1.
const (
	aceAllowed = 0
	aceDenied  = 1

	aceObjectInherit    = 0x01
	aceContainerInherit = 0x02
	aceNoPropagate      = 0x04
	aceInheritOnly      = 0x08
	aceInherited        = 0x10
	aceInheritFlags     = aceObjectInherit | aceContainerInherit | aceNoPropagate | aceInheritOnly

	seDACLPresent       = 0x0004
	seDACLAutoInherited = 0x0400
)

// aces splits an ACL into its ACEs, stopping at the first one that
// overruns it.
func aces(acl []byte) [][]byte {
	if len(acl) < 8 {
		return nil
	}
	var out [][]byte
	for n, off := int(le.Uint16(acl[4:])), 8; n > 0 && off+4 <= len(acl); n-- {
		size := int(le.Uint16(acl[off+2:]))
		if size < 4 || off+size > len(acl) {
			break
		}
		out = append(out, acl[off:off+size])
		off += size
	}
	return out
}

func encodeACL(list [][]byte) []byte {
	b := []byte{2, 0, 0, 0}
	b = le.AppendUint16(b, uint16(len(list)))
	b = le.AppendUint16(b, 0)
	for _, a := range list {
		b = append(b, a...)
	}
	le.PutUint16(b[2:], uint16(len(b)))
	return b
}

// granted is the access d grants the token, MS-DTYP 2.5.3.2: everything
// without a DACL, and always READ_CONTROL and WRITE_DAC to the owner.
func (d *sd) granted(sids [][]byte) uint32 {
	if d.control&seDACLPresent == 0 || d.dacl == nil {
		return allBits
	}
	var allow, deny uint32
	if hasSID(sids, d.owner) {
		allow = smb2.ReadControl | smb2.WriteDAC
	}
	for _, a := range aces(d.dacl) {
		if len(a) < 8 || a[1]&aceInheritOnly != 0 || !hasSID(sids, a[8:]) {
			continue
		}
		m := mapAccess(le.Uint32(a[4:]), false)
		switch a[0] {
		case aceAllowed:
			allow |= m &^ deny
		case aceDenied:
			deny |= m &^ allow
		}
	}
	return allow
}

// inherit is the descriptor a new child of d gets, MS-DTYP 2.5.3.4, or
// nil when d passes nothing down.
func (d *sd) inherit(owner []byte, dir bool) *sd {
	var list [][]byte
	for _, a := range aces(d.dacl) {
		f := a[1]
		eff := retag(a, f&^aceInheritFlags|aceInherited, owner, d.group)
		switch {
		case !dir && f&aceObjectInherit != 0:
			list = append(list, eff)
		case dir && f&aceContainerInherit != 0 && f&aceNoPropagate != 0:
			list = append(list, eff)
		case dir && f&aceContainerInherit != 0:
			if !bytes.Equal(eff, retag(a, f&^aceInheritFlags|aceInherited, nil, nil)) {
				// CREATOR OWNER: the child gets it resolved, its own
				// children the original.
				list = append(list, eff, retag(a, f|aceInheritOnly|aceInherited, nil, nil))
				continue
			}
			list = append(list, retag(a, f&^aceInheritOnly|aceInherited, nil, nil))
		case dir && f&aceObjectInherit != 0 && f&aceNoPropagate == 0:
			list = append(list, retag(a, f|aceInheritOnly|aceInherited, nil, nil))
		}
	}
	if list == nil {
		return nil
	}
	return &sd{control: seDACLPresent | seDACLAutoInherited, owner: owner, group: d.group, dacl: encodeACL(list)}
}

// retag copies an ACE with new flags, resolving CREATOR OWNER and
// CREATOR GROUP when owner and group are given.
func retag(a []byte, flags byte, owner, group []byte) []byte {
	out := append([]byte(nil), a...)
	out[1] = flags
	if len(a) < 8 || a[0] > aceDenied {
		return out
	}
	var sub []byte
	switch n := sidLen(a[8:]); {
	case n > 0 && owner != nil && bytes.Equal(a[8:8+n], sidCreatorOwner):
		sub = owner
	case n > 0 && group != nil && bytes.Equal(a[8:8+n], sidCreatorGroup):
		sub = group
	default:
		return out
	}
	out = append(out[:8:8], sub...)
	le.PutUint16(out[2:], uint16(len(out)))
	return out
}

// loadSD reads the descriptor stored for name, nil when there is none.
func loadSD(sfs vfs.SecurityFS, name string) (*sd, error) {
	b, err := sfs.GetSecurity(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d, ok := parseSD(b)
	if !ok {
		return nil, nil
	}
	return d, nil
}

// grantedOn is what the DACL stored for name grants the token.
func grantedOn(sfs vfs.SecurityFS, name string, sids [][]byte) (uint32, error) {
	d, err := loadSD(sfs, name)
	if err != nil || d == nil {
		return allBits, err
	}
	return d.granted(sids), nil
}

// authorize checks a CREATE against the stored DACLs, MS-FSA 2.1.5.1: a
// new object needs the right to be added to its parent and its creator
// gets what it asks for; an existing one needs every right asked, DELETE
// also coming from FILE_DELETE_CHILD on the parent. MAXIMUM_ALLOWED adds
// whatever else is granted. It returns the access the open gets and, for
// a new object, the descriptor it inherits. Nil sids skip the check.
func authorize(fsys vfs.FS, name string, sids [][]byte, need uint32, max, ro, exists, dir bool) (uint32, *sd, smb2.Status) {
	sfs, ok := fsys.(vfs.SecurityFS)
	if !ok || sids == nil {
		a, st := grant(allBits, need, max, ro)
		return a, nil, st
	}
	if !exists {
		parent, err := loadSD(sfs, parentOf(name))
		if err != nil {
			return 0, nil, statusOf(err)
		}
		var inherited *sd
		if parent != nil {
			add := smb2.FileAddFile
			if dir {
				add = smb2.FileAddSubdirectory
			}
			if parent.granted(sids)&add == 0 {
				return 0, nil, smb2.StatusAccessDenied
			}
			inherited = parent.inherit(sids[0], dir)
		}
		a, st := grant(allBits, need, max, ro)
		return a, inherited, st
	}
	g, err := grantedOn(sfs, name, sids)
	if err != nil {
		return 0, nil, statusOf(err)
	}
	if g&smb2.Delete == 0 && name != "." {
		pg, err := grantedOn(sfs, parentOf(name), sids)
		if err != nil {
			return 0, nil, statusOf(err)
		}
		if pg&smb2.FileDeleteChild != 0 {
			g |= smb2.Delete
		}
	}
	a, st := grant(g, need, max, ro)
	return a, nil, st
}

func grant(g, need uint32, max, ro bool) (uint32, smb2.Status) {
	if need&allBits&^g != 0 {
		return 0, smb2.StatusAccessDenied
	}
	if !max {
		return need, 0
	}
	if ro {
		g &^= writeBits
	}
	if need|g == 0 {
		return 0, smb2.StatusAccessDenied
	}
	return need | g, 0
}
