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
	"encoding/binary"

	"github.com/PlakarKorp/go-smb/smb2"
)

// Security descriptor control bits, MS-DTYP 2.4.6.
const (
	seOwnerDefaulted = 0x0001
	seGroupDefaulted = 0x0002
	seDACLMask       = 0x0004 | 0x0008 | 0x0100 | 0x0400 | 0x1000
	seSACLMask       = 0x0010 | 0x0020 | 0x0200 | 0x0800 | 0x2000
	seSelfRelative   = 0x8000
)

// sd is a self-relative security descriptor split into its parts.
type sd struct {
	control                  uint16
	owner, group, sacl, dacl []byte
}

// parseSD splits b; it refuses descriptors whose parts overrun it.
func parseSD(b []byte) (*sd, bool) {
	if len(b) < 20 || b[0] != 1 {
		return nil, false
	}
	le := binary.LittleEndian
	s := &sd{control: le.Uint16(b[2:])}
	part := func(off uint32, acl bool) ([]byte, bool) {
		if off == 0 {
			return nil, true
		}
		if off < 20 || uint64(off)+8 > uint64(len(b)) {
			return nil, false
		}
		n := 8 + 4*int(b[off+1]) // SID
		if acl {
			n = int(le.Uint16(b[off+2:]))
		}
		if n < 8 || int(off)+n > len(b) {
			return nil, false
		}
		return b[off : int(off)+n], true
	}
	var ok [4]bool
	s.owner, ok[0] = part(le.Uint32(b[4:]), false)
	s.group, ok[1] = part(le.Uint32(b[8:]), false)
	s.sacl, ok[2] = part(le.Uint32(b[12:]), true)
	s.dacl, ok[3] = part(le.Uint32(b[16:]), true)
	return s, ok == [4]bool{true, true, true, true}
}

func (s *sd) encode() []byte {
	b := make([]byte, 20, 20+len(s.owner)+len(s.group)+len(s.sacl)+len(s.dacl))
	b[0] = 1
	ctl := s.control | seSelfRelative
	le := binary.LittleEndian
	for i, p := range [][]byte{s.owner, s.group, s.sacl, s.dacl} {
		if p != nil {
			le.PutUint32(b[4+4*i:], uint32(len(b)))
			b = append(b, p...)
		}
	}
	le.PutUint16(b[2:], ctl)
	return b
}

// filter keeps the parts info asks for, MS-SMB2 3.3.5.20.3.
func (s *sd) filter(info uint32) *sd {
	out := &sd{control: s.control}
	if info&smb2.OwnerSecurityInformation != 0 {
		out.owner = s.owner
	}
	if info&smb2.GroupSecurityInformation != 0 {
		out.group = s.group
	}
	if info&smb2.DACLSecurityInformation != 0 {
		out.dacl = s.dacl
	} else {
		out.control &^= seDACLMask
	}
	if info&smb2.SACLSecurityInformation != 0 {
		out.sacl = s.sacl
	} else {
		out.control &^= seSACLMask
	}
	return out
}

// merge replaces the parts of s that info names with those of u.
func (s *sd) merge(u *sd, info uint32) {
	if info&smb2.OwnerSecurityInformation != 0 {
		s.owner = u.owner
		s.control = s.control&^seOwnerDefaulted | u.control&seOwnerDefaulted
	}
	if info&smb2.GroupSecurityInformation != 0 {
		s.group = u.group
		s.control = s.control&^seGroupDefaulted | u.control&seGroupDefaulted
	}
	if info&smb2.DACLSecurityInformation != 0 {
		s.dacl = u.dacl
		s.control = s.control&^seDACLMask | u.control&seDACLMask
	}
	if info&smb2.SACLSecurityInformation != 0 {
		s.sacl = u.sacl
		s.control = s.control&^seSACLMask | u.control&seSACLMask
	}
}
