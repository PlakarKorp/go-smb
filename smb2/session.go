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

// SessionSetupRequest is MS-SMB2 2.2.5.
type SessionSetupRequest struct {
	Flags             uint8
	SecurityMode      uint8
	Capabilities      uint32
	Channel           uint32
	PreviousSessionID uint64
	SecurityBuffer    []byte
}

// Encode returns the request body.
func (r *SessionSetupRequest) Encode() []byte {
	b := le.AppendUint16(nil, 25)
	b = append(b, r.Flags, r.SecurityMode)
	b = le.AppendUint32(b, r.Capabilities)
	b = le.AppendUint32(b, r.Channel)
	b = le.AppendUint16(b, HeaderSize+24)
	b = le.AppendUint16(b, uint16(len(r.SecurityBuffer)))
	b = le.AppendUint64(b, r.PreviousSessionID)
	return appendBuffer(b, r.SecurityBuffer)
}

// appendBuffer appends the variable part of a message, which is at least one
// byte long because StructureSize counts it.
func appendBuffer(b, buf []byte) []byte {
	if len(buf) == 0 {
		return append(b, 0)
	}
	return append(b, buf...)
}

// DecodeSessionSetupRequest decodes msg, header included.
func DecodeSessionSetupRequest(msg []byte) (*SessionSetupRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 25 {
		return nil, ErrMalformed
	}
	r := &SessionSetupRequest{Flags: d.u8(), SecurityMode: d.u8()}
	r.Capabilities = d.u32()
	r.Channel = d.u32()
	off, n := int(d.u16()), int(d.u16())
	r.PreviousSessionID = d.u64()
	r.SecurityBuffer = d.at(off, n)
	return r, d.err()
}

// SessionSetupResponse is MS-SMB2 2.2.6.
type SessionSetupResponse struct {
	SessionFlags   uint16
	SecurityBuffer []byte
}

// Encode returns the response body.
func (r *SessionSetupResponse) Encode() []byte {
	b := le.AppendUint16(nil, 9)
	b = le.AppendUint16(b, r.SessionFlags)
	b = le.AppendUint16(b, HeaderSize+8)
	b = le.AppendUint16(b, uint16(len(r.SecurityBuffer)))
	return appendBuffer(b, r.SecurityBuffer)
}

// DecodeSessionSetupResponse decodes msg, header included.
func DecodeSessionSetupResponse(msg []byte) (*SessionSetupResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 9 {
		return nil, ErrMalformed
	}
	r := &SessionSetupResponse{SessionFlags: d.u16()}
	off, n := int(d.u16()), int(d.u16())
	r.SecurityBuffer = d.at(off, n)
	return r, d.err()
}

// EncodeEmpty returns the four-byte body shared by LOGOFF, TREE_DISCONNECT,
// ECHO, CANCEL and the FLUSH and LOCK responses.
func EncodeEmpty() []byte { return []byte{4, 0, 0, 0} }

// DecodeEmpty checks a four-byte body.
func DecodeEmpty(msg []byte) error {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 4 {
		return ErrMalformed
	}
	return d.err()
}

// TreeConnectRequest is MS-SMB2 2.2.9.
type TreeConnectRequest struct {
	Flags uint16
	Path  string
}

// Tree connect flags.
const (
	TreeConnectFlagClusterReconnect uint16 = 0x0001
	TreeConnectFlagRedirectToOwner  uint16 = 0x0002
	TreeConnectFlagExtensionPresent uint16 = 0x0004
)

// Encode returns the request body.
func (r *TreeConnectRequest) Encode() []byte {
	p := EncodeUTF16(r.Path)
	b := le.AppendUint16(nil, 9)
	b = le.AppendUint16(b, r.Flags)
	b = le.AppendUint16(b, HeaderSize+8)
	b = le.AppendUint16(b, uint16(len(p)))
	return appendBuffer(b, p)
}

// DecodeTreeConnectRequest decodes msg, header included.
func DecodeTreeConnectRequest(msg []byte) (*TreeConnectRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 9 {
		return nil, ErrMalformed
	}
	r := &TreeConnectRequest{Flags: d.u16()}
	// PathOffset is from the header even past an extension, MS-SMB2 2.2.9.
	off, n := int(d.u16()), int(d.u16())
	r.Path = DecodeUTF16(d.at(off, n))
	return r, d.err()
}

// TreeConnectResponse is MS-SMB2 2.2.10.
type TreeConnectResponse struct {
	ShareType     uint8
	ShareFlags    uint32
	Capabilities  uint32
	MaximalAccess uint32
}

// Encode returns the response body.
func (r *TreeConnectResponse) Encode() []byte {
	b := le.AppendUint16(nil, 16)
	b = append(b, r.ShareType, 0)
	b = le.AppendUint32(b, r.ShareFlags)
	b = le.AppendUint32(b, r.Capabilities)
	return le.AppendUint32(b, r.MaximalAccess)
}

// DecodeTreeConnectResponse decodes msg, header included.
func DecodeTreeConnectResponse(msg []byte) (*TreeConnectResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 16 {
		return nil, ErrMalformed
	}
	r := &TreeConnectResponse{ShareType: d.u8()}
	d.skip(1)
	r.ShareFlags = d.u32()
	r.Capabilities = d.u32()
	r.MaximalAccess = d.u32()
	return r, d.err()
}

// ErrorResponse is MS-SMB2 2.2.2.
type ErrorResponse struct {
	ErrorContextCount uint8
	ErrorData         []byte
}

// Encode returns the response body.
func (r *ErrorResponse) Encode() []byte {
	b := le.AppendUint16(nil, 9)
	b = append(b, r.ErrorContextCount, 0)
	b = le.AppendUint32(b, uint32(len(r.ErrorData)))
	return appendBuffer(b, r.ErrorData)
}

// DecodeErrorResponse decodes msg, header included.
func DecodeErrorResponse(msg []byte) (*ErrorResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 9 {
		return nil, ErrMalformed
	}
	r := &ErrorResponse{ErrorContextCount: d.u8()}
	d.skip(1)
	n := int(d.u32())
	r.ErrorData = d.at(d.off, n)
	return r, d.err()
}

// SymlinkError is the Symbolic Link Error Response, MS-SMB2 2.2.2.2.1.
type SymlinkError struct {
	UnparsedPathLength uint16
	SubstituteName     string
	PrintName          string
	Flags              uint32
}

// SymlinkFlagRelative marks a relative symlink target.
const SymlinkFlagRelative uint32 = 0x00000001

// Encode returns the ErrorData of a STATUS_STOPPED_ON_SYMLINK response.
func (s *SymlinkError) Encode() []byte {
	sub, prn := EncodeUTF16(s.SubstituteName), EncodeUTF16(s.PrintName)
	reparse := le.AppendUint32(nil, 0xA000000C)
	reparse = le.AppendUint16(reparse, uint16(12+len(sub)+len(prn)))
	reparse = le.AppendUint16(reparse, s.UnparsedPathLength)
	reparse = le.AppendUint16(reparse, 0)
	reparse = le.AppendUint16(reparse, uint16(len(sub)))
	reparse = le.AppendUint16(reparse, uint16(len(sub)))
	reparse = le.AppendUint16(reparse, uint16(len(prn)))
	reparse = le.AppendUint32(reparse, s.Flags)
	reparse = append(reparse, sub...)
	reparse = append(reparse, prn...)
	b := le.AppendUint32(nil, uint32(4+len(reparse))) // excludes itself
	b = le.AppendUint32(b, 0x4C4D5953)                // "SYML"
	return append(b, reparse...)
}

// DecodeSymlinkError decodes the ErrorData of a STATUS_STOPPED_ON_SYMLINK
// response. SMB 3.1.1 servers wrap it in an error context, which is skipped.
func DecodeSymlinkError(data []byte, contexts uint8) (*SymlinkError, error) {
	if contexts > 0 {
		d := &decoder{b: data}
		n := int(d.u32())
		d.skip(4)
		data = d.take(n)
		if err := d.err(); err != nil {
			return nil, err
		}
	}
	d := &decoder{b: data}
	d.skip(4)
	if d.u32() != 0x4C4D5953 || d.u32() != 0xA000000C {
		return nil, ErrMalformed
	}
	d.skip(2)
	s := &SymlinkError{UnparsedPathLength: d.u16()}
	subOff, subLen := int(d.u16()), int(d.u16())
	prnOff, prnLen := int(d.u16()), int(d.u16())
	s.Flags = d.u32()
	base := d.off
	s.SubstituteName = DecodeUTF16(d.at(base+subOff, subLen))
	s.PrintName = DecodeUTF16(d.at(base+prnOff, prnLen))
	return s, d.err()
}
