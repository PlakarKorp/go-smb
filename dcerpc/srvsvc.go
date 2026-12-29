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

package dcerpc

// srvsvc opnums.
const (
	OpNetrShareEnum     = 15
	OpNetrShareGetInfo  = 16
	OpNetrServerGetInfo = 21
	OpNetrWkstaGetInfo  = 0
)

// Share types, MS-SRVS 2.2.2.4.
const (
	STypeDisktree = 0x00000000
	STypePrintq   = 0x00000001
	STypeDevice   = 0x00000002
	STypeIPC      = 0x00000003
	STypeSpecial  = 0x80000000
)

// ShareInfo is a SHARE_INFO_1.
type ShareInfo struct {
	Name    string
	Type    uint32
	Comment string
}

// EncodeShareEnumRequest returns the NetrShareEnum stub for level 1.
func EncodeShareEnumRequest(server string) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.str(server)
	w.u32(1) // Level
	w.u32(1) // union discriminant
	w.ptr(true)
	w.u32(0) // EntriesRead
	w.ptr(false)
	w.u32(0xffffffff) // PreferedMaximumLength
	w.ptr(true)
	w.u32(0) // ResumeHandle
	return w.b
}

// ParseShareEnumRequest returns the level the client asked for.
func ParseShareEnumRequest(stub []byte) (uint32, error) {
	r := &ndrReader{b: stub}
	if r.u32() != 0 {
		r.str()
	}
	level := r.u32()
	return level, r.err()
}

// EncodeShareEnumResponse returns the NetrShareEnum response stub for
// level 0 or 1.
func EncodeShareEnumResponse(level uint32, shares []ShareInfo) []byte {
	w := &ndrWriter{}
	w.u32(level)
	w.u32(level)
	w.ptr(true)
	w.u32(uint32(len(shares)))
	w.ptr(len(shares) > 0)
	if len(shares) > 0 {
		w.u32(uint32(len(shares)))
		for _, s := range shares {
			w.ptr(true)
			if level == 1 {
				w.u32(s.Type)
				w.ptr(true)
			}
		}
		for _, s := range shares {
			w.str(s.Name)
			if level == 1 {
				w.str(s.Comment)
			}
		}
	}
	w.u32(uint32(len(shares))) // TotalEntries
	w.ptr(true)
	w.u32(0) // ResumeHandle
	w.u32(0) // WERROR
	return w.b
}

// ParseShareEnumResponse decodes a level 1 NetrShareEnum response.
func ParseShareEnumResponse(stub []byte) ([]ShareInfo, error) {
	r := &ndrReader{b: stub}
	level := r.u32()
	r.u32()
	if r.u32() == 0 {
		return nil, r.err()
	}
	n := int(r.u32())
	if r.u32() == 0 || level != 1 {
		return nil, r.err()
	}
	count := int(r.u32())
	if count != n || count < 0 || count > len(stub)/12 {
		return nil, ErrMalformed
	}
	shares := make([]ShareInfo, count)
	hasName := make([]bool, count)
	hasComment := make([]bool, count)
	for i := range shares {
		hasName[i] = r.u32() != 0
		shares[i].Type = r.u32()
		hasComment[i] = r.u32() != 0
	}
	for i := range shares {
		if hasName[i] {
			shares[i].Name = r.str()
		}
		if hasComment[i] {
			shares[i].Comment = r.str()
		}
	}
	r.u32() // TotalEntries
	if r.u32() != 0 {
		r.u32()
	}
	if werr := r.u32(); werr != 0 && !r.bad {
		return nil, &FaultError{Status: werr}
	}
	return shares, r.err()
}

// EncodeShareGetInfoRequest returns the NetrShareGetInfo stub.
func EncodeShareGetInfoRequest(server, share string, level uint32) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.str(server)
	w.str(share)
	w.u32(level)
	return w.b
}

// ParseShareGetInfoRequest returns the share name and level asked for.
func ParseShareGetInfoRequest(stub []byte) (string, uint32, error) {
	r := &ndrReader{b: stub}
	if r.u32() != 0 {
		r.str()
	}
	name := r.str()
	level := r.u32()
	return name, level, r.err()
}

// EncodeShareGetInfoResponse returns a level 0 or 1 NetrShareGetInfo
// response, or WERROR werr with an empty union when werr is non-zero.
func EncodeShareGetInfoResponse(level uint32, s *ShareInfo, werr uint32) []byte {
	w := &ndrWriter{}
	w.u32(level)
	w.ptr(s != nil)
	if s != nil {
		w.ptr(true)
		if level == 1 {
			w.u32(s.Type)
			w.ptr(true)
		}
		w.str(s.Name)
		if level == 1 {
			w.str(s.Comment)
		}
	}
	w.u32(werr)
	return w.b
}

// ParseShareGetInfoResponse decodes a level 1 NetrShareGetInfo response.
func ParseShareGetInfoResponse(stub []byte) (*ShareInfo, error) {
	r := &ndrReader{b: stub}
	level := r.u32()
	if r.u32() == 0 {
		if werr := r.u32(); werr != 0 {
			return nil, &FaultError{Status: werr}
		}
		return nil, ErrMalformed
	}
	s := &ShareInfo{}
	hasName := r.u32() != 0
	hasComment := false
	if level == 1 {
		s.Type = r.u32()
		hasComment = r.u32() != 0
	}
	if hasName {
		s.Name = r.str()
	}
	if hasComment {
		s.Comment = r.str()
	}
	if werr := r.u32(); werr != 0 && !r.bad {
		return nil, &FaultError{Status: werr}
	}
	return s, r.err()
}

// ServerInfo is a SERVER_INFO_101.
type ServerInfo struct {
	PlatformID   uint32
	Name         string
	VersionMajor uint32
	VersionMinor uint32
	Type         uint32
	Comment      string
}

// EncodeServerGetInfoResponse returns a level 101 NetrServerGetInfo response.
func EncodeServerGetInfoResponse(si *ServerInfo) []byte {
	w := &ndrWriter{}
	w.u32(101)
	w.ptr(true)
	w.u32(si.PlatformID)
	w.ptr(true)
	w.u32(si.VersionMajor)
	w.u32(si.VersionMinor)
	w.u32(si.Type)
	w.ptr(true)
	w.str(si.Name)
	w.str(si.Comment)
	w.u32(0)
	return w.b
}

// EncodeServerGetInfoRequest returns the NetrServerGetInfo stub for level 101.
func EncodeServerGetInfoRequest(server string) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.str(server)
	w.u32(101)
	return w.b
}

// ParseServerGetInfoResponse decodes a level 101 NetrServerGetInfo response.
func ParseServerGetInfoResponse(stub []byte) (*ServerInfo, error) {
	r := &ndrReader{b: stub}
	r.u32()
	if r.u32() == 0 {
		return nil, ErrMalformed
	}
	si := &ServerInfo{PlatformID: r.u32()}
	hasName := r.u32() != 0
	si.VersionMajor, si.VersionMinor, si.Type = r.u32(), r.u32(), r.u32()
	hasComment := r.u32() != 0
	if hasName {
		si.Name = r.str()
	}
	if hasComment {
		si.Comment = r.str()
	}
	if werr := r.u32(); werr != 0 && !r.bad {
		return nil, &FaultError{Status: werr}
	}
	return si, r.err()
}
