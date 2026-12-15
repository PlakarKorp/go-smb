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

package smb2

// ValidateNegotiateInfo is the FSCTL_VALIDATE_NEGOTIATE_INFO request,
// MS-SMB2 2.2.31.4, and response, 2.2.32.6 (Dialects then holds one entry).
type ValidateNegotiateInfo struct {
	Capabilities uint32
	GUID         GUID
	SecurityMode uint16
	Dialects     []Dialect
}

// EncodeRequest returns the request input.
func (v *ValidateNegotiateInfo) EncodeRequest() []byte {
	b := le.AppendUint32(nil, v.Capabilities)
	b = append(b, v.GUID[:]...)
	b = le.AppendUint16(b, v.SecurityMode)
	b = le.AppendUint16(b, uint16(len(v.Dialects)))
	for _, d := range v.Dialects {
		b = le.AppendUint16(b, uint16(d))
	}
	return b
}

// EncodeResponse returns the response output.
func (v *ValidateNegotiateInfo) EncodeResponse() []byte {
	b := le.AppendUint32(nil, v.Capabilities)
	b = append(b, v.GUID[:]...)
	b = le.AppendUint16(b, v.SecurityMode)
	return le.AppendUint16(b, uint16(v.Dialects[0]))
}

// DecodeValidateNegotiateRequest decodes the request input.
func DecodeValidateNegotiateRequest(b []byte) (*ValidateNegotiateInfo, error) {
	d := &decoder{b: b}
	v := &ValidateNegotiateInfo{Capabilities: d.u32(), GUID: d.guid(), SecurityMode: d.u16()}
	n := int(d.u16())
	for i := 0; i < n && !d.bad; i++ {
		v.Dialects = append(v.Dialects, Dialect(d.u16()))
	}
	return v, d.err()
}

// DecodeValidateNegotiateResponse decodes the response output.
func DecodeValidateNegotiateResponse(b []byte) (*ValidateNegotiateInfo, error) {
	d := &decoder{b: b}
	v := &ValidateNegotiateInfo{Capabilities: d.u32(), GUID: d.guid(), SecurityMode: d.u16()}
	v.Dialects = []Dialect{Dialect(d.u16())}
	return v, d.err()
}

// Chunk is one SRV_COPYCHUNK range, MS-SMB2 2.2.31.1.1.
type Chunk struct {
	SourceOffset, TargetOffset uint64
	Length                     uint32
}

// CopychunkRequest is SRV_COPYCHUNK_COPY, MS-SMB2 2.2.31.1.
type CopychunkRequest struct {
	SourceKey [24]byte
	Chunks    []Chunk
}

// Encode returns the IOCTL input.
func (c *CopychunkRequest) Encode() []byte {
	b := append([]byte(nil), c.SourceKey[:]...)
	b = le.AppendUint32(b, uint32(len(c.Chunks)))
	b = le.AppendUint32(b, 0)
	for _, ch := range c.Chunks {
		b = le.AppendUint64(b, ch.SourceOffset)
		b = le.AppendUint64(b, ch.TargetOffset)
		b = le.AppendUint32(b, ch.Length)
		b = le.AppendUint32(b, 0)
	}
	return b
}

// DecodeCopychunkRequest decodes the IOCTL input.
func DecodeCopychunkRequest(b []byte) (*CopychunkRequest, error) {
	d := &decoder{b: b}
	c := &CopychunkRequest{}
	copy(c.SourceKey[:], d.take(24))
	n := int(d.u32())
	d.skip(4)
	for i := 0; i < n && !d.bad; i++ {
		ch := Chunk{SourceOffset: d.u64(), TargetOffset: d.u64(), Length: d.u32()}
		d.skip(4)
		c.Chunks = append(c.Chunks, ch)
	}
	return c, d.err()
}

// CopychunkResponse is SRV_COPYCHUNK_RESPONSE, MS-SMB2 2.2.32.1.
type CopychunkResponse struct {
	ChunksWritten, ChunkBytesWritten, TotalBytesWritten uint32
}

// Encode returns the IOCTL output.
func (c *CopychunkResponse) Encode() []byte {
	b := le.AppendUint32(nil, c.ChunksWritten)
	b = le.AppendUint32(b, c.ChunkBytesWritten)
	return le.AppendUint32(b, c.TotalBytesWritten)
}

// DecodeCopychunkResponse decodes the IOCTL output.
func DecodeCopychunkResponse(b []byte) (*CopychunkResponse, error) {
	d := &decoder{b: b}
	c := &CopychunkResponse{d.u32(), d.u32(), d.u32()}
	return c, d.err()
}

// Reparse tags.
const (
	ReparseTagSymlink    uint32 = 0xA000000C
	ReparseTagMountPoint uint32 = 0xA0000003
	ReparseTagNFS        uint32 = 0x80000014
	ReparseTagDFS        uint32 = 0x8000000A
)

// SymlinkReparse is a symbolic link REPARSE_DATA_BUFFER, MS-FSCC 2.1.2.4.
type SymlinkReparse struct {
	SubstituteName string
	PrintName      string
	Relative       bool
}

// Encode returns the reparse buffer.
func (s *SymlinkReparse) Encode() []byte {
	sub, prn := EncodeUTF16(s.SubstituteName), EncodeUTF16(s.PrintName)
	b := le.AppendUint32(nil, ReparseTagSymlink)
	b = le.AppendUint16(b, uint16(12+len(sub)+len(prn)))
	b = le.AppendUint16(b, 0)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint16(b, uint16(len(sub)))
	b = le.AppendUint16(b, uint16(len(sub)))
	b = le.AppendUint16(b, uint16(len(prn)))
	flags := uint32(0)
	if s.Relative {
		flags = SymlinkFlagRelative
	}
	b = le.AppendUint32(b, flags)
	b = append(b, sub...)
	return append(b, prn...)
}

// DecodeSymlinkReparse decodes a symbolic link reparse buffer.
func DecodeSymlinkReparse(b []byte) (*SymlinkReparse, error) {
	d := &decoder{b: b}
	if d.u32() != ReparseTagSymlink {
		return nil, ErrMalformed
	}
	d.skip(4)
	subOff, subLen := int(d.u16()), int(d.u16())
	prnOff, prnLen := int(d.u16()), int(d.u16())
	s := &SymlinkReparse{Relative: d.u32()&SymlinkFlagRelative != 0}
	s.SubstituteName = DecodeUTF16(d.at(20+subOff, subLen))
	s.PrintName = DecodeUTF16(d.at(20+prnOff, prnLen))
	return s, d.err()
}

// NFS special file types, MS-FSCC 2.1.2.6.
const (
	NFSSpecFileLnk  uint64 = 0x014B4E4C
	NFSSpecFileChr  uint64 = 0x00524843
	NFSSpecFileBlk  uint64 = 0x004B4C42
	NFSSpecFileFIFO uint64 = 0x4F464946
	NFSSpecFileSock uint64 = 0x4B434F53
)

// NFSReparse is an NFS reparse buffer, MS-FSCC 2.1.2.6, as Linux clients
// make special files: a type and its data, a UTF-16 target for a symlink
// and major and minor numbers for a device.
type NFSReparse struct {
	Type uint64
	Data []byte
}

// Encode returns the reparse buffer.
func (n *NFSReparse) Encode() []byte {
	b := le.AppendUint32(nil, ReparseTagNFS)
	b = le.AppendUint16(b, uint16(8+len(n.Data)))
	b = le.AppendUint16(b, 0)
	b = le.AppendUint64(b, n.Type)
	return append(b, n.Data...)
}

// DecodeNFSReparse decodes an NFS reparse buffer.
func DecodeNFSReparse(b []byte) (*NFSReparse, error) {
	d := &decoder{b: b}
	if d.u32() != ReparseTagNFS {
		return nil, ErrMalformed
	}
	n := int(d.u16())
	d.skip(2)
	if n < 8 {
		return nil, ErrMalformed
	}
	r := &NFSReparse{Type: d.u64()}
	r.Data = d.take(n - 8)
	return r, d.err()
}

// NetworkInterface is NETWORK_INTERFACE_INFO, MS-SMB2 2.2.32.5.
type NetworkInterface struct {
	IfIndex    uint32
	Capability uint32 // 1 = RSS capable, 2 = RDMA capable.
	LinkSpeed  uint64
	// Family is 2 (IPv4) or 23 (IPv6); IP is 4 or 16 bytes.
	Family uint16
	IP     []byte
}

// EncodeInterfaces returns the IOCTL output.
func EncodeInterfaces(ifs []NetworkInterface) []byte {
	var b []byte
	for i, f := range ifs {
		next := uint32(152)
		if i == len(ifs)-1 {
			next = 0
		}
		b = le.AppendUint32(b, next)
		b = le.AppendUint32(b, f.IfIndex)
		b = le.AppendUint32(b, f.Capability)
		b = le.AppendUint32(b, 0)
		b = le.AppendUint64(b, f.LinkSpeed)
		sa := make([]byte, 128)
		le.PutUint16(sa, f.Family)
		if f.Family == 2 {
			copy(sa[4:], f.IP)
		} else {
			copy(sa[8:], f.IP)
		}
		b = append(b, sa...)
	}
	return b
}

// DecodeInterfaces decodes the IOCTL output.
func DecodeInterfaces(b []byte) ([]NetworkInterface, error) {
	var out []NetworkInterface
	for off := 0; off < len(b); {
		d := &decoder{b: b, off: off}
		next := int(d.u32())
		f := NetworkInterface{IfIndex: d.u32(), Capability: d.u32()}
		d.skip(4)
		f.LinkSpeed = d.u64()
		sa := d.take(128)
		if err := d.err(); err != nil {
			return nil, err
		}
		f.Family = le.Uint16(sa)
		if f.Family == 2 {
			f.IP = append([]byte(nil), sa[4:8]...)
		} else {
			f.IP = append([]byte(nil), sa[8:24]...)
		}
		out = append(out, f)
		if next == 0 {
			break
		}
		off += next
	}
	return out, nil
}

// EncodeSnapshots returns SRV_SNAPSHOT_ARRAY, MS-SMB2 2.2.32.2, holding as
// many @GMT tokens as fit in max bytes.
func EncodeSnapshots(tokens []string, max int) []byte {
	var arr []byte
	for _, t := range tokens {
		arr = append(arr, EncodeUTF16(t)...)
		arr = append(arr, 0, 0)
	}
	arr = append(arr, 0, 0)
	b := le.AppendUint32(nil, uint32(len(tokens)))
	if 12+len(arr) > max {
		// Windows pads the size-only answer to 16 bytes; Samba requires it.
		b = le.AppendUint32(b, 0)
		b = le.AppendUint32(b, uint32(len(arr)))
		return append(b, 0, 0, 0, 0)
	}
	b = le.AppendUint32(b, uint32(len(tokens)))
	b = le.AppendUint32(b, uint32(len(arr)))
	b = append(b, arr...)
	for len(b) < 16 && len(b) < max { // no snapshots: padded the same way
		b = append(b, 0)
	}
	return b
}

// DecodeSnapshots decodes SRV_SNAPSHOT_ARRAY. It also returns the total
// count and the array size the server needs when the buffer was too small.
func DecodeSnapshots(b []byte) (tokens []string, total int, need int, err error) {
	d := &decoder{b: b}
	total = int(d.u32())
	returned := int(d.u32())
	need = int(d.u32())
	arr := d.take(min(need, len(b)-12))
	if err := d.err(); err != nil {
		return nil, 0, 0, err
	}
	for i := 0; i < returned && len(arr) >= 2; i++ {
		end := 0
		for end+1 < len(arr) && (arr[end] != 0 || arr[end+1] != 0) {
			end += 2
		}
		tokens = append(tokens, DecodeUTF16(arr[:end]))
		arr = arr[min(end+2, len(arr)):]
	}
	return tokens, total, need, nil
}

// Range is a FILE_ALLOCATED_RANGE_BUFFER or FILE_ZERO_DATA_INFORMATION.
type Range struct{ Offset, Length uint64 }

// EncodeRanges encodes ranges as offset/length pairs. FILE_ZERO_DATA uses
// offset/beyond-final-zero, the caller passes it as Length.
func EncodeRanges(rs []Range) []byte {
	var b []byte
	for _, r := range rs {
		b = le.AppendUint64(b, r.Offset)
		b = le.AppendUint64(b, r.Length)
	}
	return b
}

// DecodeRanges decodes offset/length pairs.
func DecodeRanges(b []byte) ([]Range, error) {
	if len(b)%16 != 0 {
		return nil, ErrMalformed
	}
	var rs []Range
	for i := 0; i < len(b); i += 16 {
		rs = append(rs, Range{le.Uint64(b[i:]), le.Uint64(b[i+8:])})
	}
	return rs, nil
}

// DFSReferral is one referral entry, simplified to what clients use.
type DFSReferral struct {
	Version    uint16
	ServerType uint16 // 1 = root target.
	Flags      uint16
	TTL        uint32
	Path       string // DFS path the entry is for; SpecialName of a name list.
	Target     string // Network address, \server\share[\path].
	// Names are the ExpandedNames of a NameListReferral entry: a domain's
	// DCs in a DC referral, MS-DFSC 2.2.5.3.2.
	Names []string
}

// DFSReferralNameList flags a NameListReferral entry, MS-DFSC 2.2.5.3.
const DFSReferralNameList = 0x0002

// EncodeDFSReferralRequest returns REQ_GET_DFS_REFERRAL, MS-DFSC 2.2.2.
func EncodeDFSReferralRequest(path string) []byte {
	b := le.AppendUint16(nil, 4)
	b = append(b, EncodeUTF16(path)...)
	return append(b, 0, 0)
}

// DecodeDFSReferralRequest decodes REQ_GET_DFS_REFERRAL.
func DecodeDFSReferralRequest(b []byte) (uint16, string, error) {
	if len(b) < 2 {
		return 0, "", ErrMalformed
	}
	return le.Uint16(b), DecodeUTF16(b[2:]), nil
}

// EncodeDFSReferralResponse returns RESP_GET_DFS_REFERRAL with version 3
// entries, MS-DFSC 2.2.4.
func EncodeDFSReferralResponse(consumed int, refs []DFSReferral) []byte {
	b := le.AppendUint16(nil, uint16(consumed*2))
	b = le.AppendUint16(b, uint16(len(refs)))
	flags := uint32(0x00000003) // ReferralServers | StorageServers
	b = le.AppendUint32(b, flags)
	const entry = 34
	strOff := len(b) + entry*len(refs)
	var strs []byte
	for _, r := range refs {
		pos := len(b)
		b = le.AppendUint16(b, 3)
		b = le.AppendUint16(b, entry)
		b = le.AppendUint16(b, r.ServerType)
		b = le.AppendUint16(b, r.Flags)
		b = le.AppendUint32(b, r.TTL)
		if r.Flags&DFSReferralNameList != 0 {
			b = le.AppendUint16(b, uint16(strOff+len(strs)-pos))
			strs = append(append(strs, EncodeUTF16(r.Path)...), 0, 0)
			b = le.AppendUint16(b, uint16(len(r.Names)))
			b = le.AppendUint16(b, uint16(strOff+len(strs)-pos))
			for _, n := range r.Names {
				strs = append(append(strs, EncodeUTF16(n)...), 0, 0)
			}
			b = append(b, make([]byte, 16)...) // Padding
			continue
		}
		p := strOff + len(strs) - pos
		strs = append(append(strs, EncodeUTF16(r.Path)...), 0, 0)
		alt := strOff + len(strs) - pos
		strs = append(append(strs, EncodeUTF16(r.Path)...), 0, 0)
		t := strOff + len(strs) - pos
		strs = append(append(strs, EncodeUTF16(r.Target)...), 0, 0)
		b = le.AppendUint16(b, uint16(p))
		b = le.AppendUint16(b, uint16(alt))
		b = le.AppendUint16(b, uint16(t))
		b = append(b, make([]byte, 16)...) // ServiceSiteGuid
	}
	return append(b, strs...)
}

// DecodeDFSReferralResponse decodes RESP_GET_DFS_REFERRAL entries of
// versions 2 to 4.
func DecodeDFSReferralResponse(b []byte) (int, []DFSReferral, error) {
	d := &decoder{b: b}
	consumed := int(d.u16()) / 2
	n := int(d.u16())
	d.skip(4)
	var refs []DFSReferral
	for i := 0; i < n && !d.bad; i++ {
		pos := d.off
		r := DFSReferral{Version: d.u16()}
		size := int(d.u16())
		r.ServerType = d.u16()
		r.Flags = d.u16()
		if r.Version < 2 || r.Version > 4 {
			return 0, nil, ErrMalformed
		}
		if r.Version == 2 {
			d.skip(4) // Proximity
		}
		r.TTL = d.u32()
		if r.Flags&DFSReferralNameList != 0 {
			s, n, e := int(d.u16()), int(d.u16()), int(d.u16())
			r.Path = cstring16(b, pos+s)
			r.Names = cstrings16(b, pos+e, n)
		} else {
			p, _, t := int(d.u16()), int(d.u16()), int(d.u16())
			r.Path = cstring16(b, pos+p)
			r.Target = cstring16(b, pos+t)
		}
		d.off = pos + size
		refs = append(refs, r)
	}
	return consumed, refs, d.err()
}

func cstring16(b []byte, off int) string {
	if off < 0 || off > len(b) {
		return ""
	}
	return DecodeUTF16(b[off:])
}

// cstrings16 decodes n consecutive NUL-terminated UTF-16 strings at off,
// stopping at the end of b.
func cstrings16(b []byte, off, n int) []string {
	var out []string
	for ; n > 0 && off >= 0 && off+1 < len(b); n-- {
		end := off
		for end+1 < len(b) && (b[end] != 0 || b[end+1] != 0) {
			end += 2
		}
		out = append(out, DecodeUTF16(b[off:end]))
		off = end + 2
	}
	return out
}
