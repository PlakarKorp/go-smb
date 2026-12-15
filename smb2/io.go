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

// ReadRequest is MS-SMB2 2.2.19.
type ReadRequest struct {
	Padding        uint8
	Flags          uint8
	Length         uint32
	Offset         uint64
	FileID         FileID
	MinimumCount   uint32
	Channel        uint32
	RemainingBytes uint32
}

// Encode returns the request body.
func (r *ReadRequest) Encode() []byte {
	b := le.AppendUint16(nil, 49)
	b = append(b, r.Padding, r.Flags)
	b = le.AppendUint32(b, r.Length)
	b = le.AppendUint64(b, r.Offset)
	b = append(b, r.FileID[:]...)
	b = le.AppendUint32(b, r.MinimumCount)
	b = le.AppendUint32(b, r.Channel)
	b = le.AppendUint32(b, r.RemainingBytes)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint16(b, 0)
	return append(b, 0)
}

// DecodeReadRequest decodes msg, header included.
func DecodeReadRequest(msg []byte) (*ReadRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 49 {
		return nil, ErrMalformed
	}
	r := &ReadRequest{Padding: d.u8(), Flags: d.u8()}
	r.Length = d.u32()
	r.Offset = d.u64()
	r.FileID = d.fileID()
	r.MinimumCount = d.u32()
	r.Channel = d.u32()
	r.RemainingBytes = d.u32()
	d.skip(4)
	return r, d.err()
}

// ReadResponse is MS-SMB2 2.2.20.
type ReadResponse struct {
	DataRemaining uint32
	Flags         uint32
	Data          []byte
}

// Encode returns the response body. Data starts 16 bytes into the body,
// so the payload is 8-byte aligned at offset 80.
func (r *ReadResponse) Encode() []byte {
	b := le.AppendUint16(nil, 17)
	b = append(b, HeaderSize+16, 0)
	b = le.AppendUint32(b, uint32(len(r.Data)))
	b = le.AppendUint32(b, r.DataRemaining)
	b = le.AppendUint32(b, r.Flags)
	return appendBuffer(b, r.Data)
}

// DecodeReadResponse decodes msg, header included.
func DecodeReadResponse(msg []byte) (*ReadResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 17 {
		return nil, ErrMalformed
	}
	off := int(d.u8())
	d.skip(1)
	n := int(d.u32())
	r := &ReadResponse{DataRemaining: d.u32(), Flags: d.u32()}
	r.Data = d.at(off, n)
	return r, d.err()
}

// WriteRequest is MS-SMB2 2.2.21.
type WriteRequest struct {
	Offset         uint64
	FileID         FileID
	Channel        uint32
	RemainingBytes uint32
	Flags          uint32
	Data           []byte
}

// Encode returns the request body.
func (r *WriteRequest) Encode() []byte {
	b := le.AppendUint16(nil, 49)
	b = le.AppendUint16(b, HeaderSize+48)
	b = le.AppendUint32(b, uint32(len(r.Data)))
	b = le.AppendUint64(b, r.Offset)
	b = append(b, r.FileID[:]...)
	b = le.AppendUint32(b, r.Channel)
	b = le.AppendUint32(b, r.RemainingBytes)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, r.Flags)
	return appendBuffer(b, r.Data)
}

// DecodeWriteRequest decodes msg, header included.
func DecodeWriteRequest(msg []byte) (*WriteRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 49 {
		return nil, ErrMalformed
	}
	off, n := int(d.u16()), int(d.u32())
	r := &WriteRequest{Offset: d.u64(), FileID: d.fileID()}
	r.Channel = d.u32()
	r.RemainingBytes = d.u32()
	d.skip(4)
	r.Flags = d.u32()
	r.Data = d.at(off, n)
	return r, d.err()
}

// WriteResponse is MS-SMB2 2.2.22.
type WriteResponse struct {
	Count     uint32
	Remaining uint32
}

// Encode returns the response body.
func (r *WriteResponse) Encode() []byte {
	b := le.AppendUint16(nil, 17)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, r.Count)
	b = le.AppendUint32(b, r.Remaining)
	b = le.AppendUint32(b, 0)
	return append(b, 0)
}

// DecodeWriteResponse decodes msg, header included.
func DecodeWriteResponse(msg []byte) (*WriteResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 17 {
		return nil, ErrMalformed
	}
	d.skip(2)
	r := &WriteResponse{Count: d.u32(), Remaining: d.u32()}
	return r, d.err()
}

// LockElement is MS-SMB2 2.2.26.1.
type LockElement struct {
	Offset uint64
	Length uint64
	Flags  uint32
}

// LockRequest is MS-SMB2 2.2.26.
type LockRequest struct {
	LockSequence uint32
	FileID       FileID
	Locks        []LockElement
}

// Encode returns the request body.
func (r *LockRequest) Encode() []byte {
	b := le.AppendUint16(nil, 48)
	b = le.AppendUint16(b, uint16(len(r.Locks)))
	b = le.AppendUint32(b, r.LockSequence)
	b = append(b, r.FileID[:]...)
	for _, l := range r.Locks {
		b = le.AppendUint64(b, l.Offset)
		b = le.AppendUint64(b, l.Length)
		b = le.AppendUint32(b, l.Flags)
		b = le.AppendUint32(b, 0)
	}
	return b
}

// DecodeLockRequest decodes msg, header included.
func DecodeLockRequest(msg []byte) (*LockRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 48 {
		return nil, ErrMalformed
	}
	n := int(d.u16())
	if n == 0 {
		return nil, ErrMalformed
	}
	r := &LockRequest{LockSequence: d.u32(), FileID: d.fileID()}
	for i := 0; i < n && !d.bad; i++ {
		l := LockElement{Offset: d.u64(), Length: d.u64(), Flags: d.u32()}
		d.skip(4)
		r.Locks = append(r.Locks, l)
	}
	return r, d.err()
}

// IoctlRequest is MS-SMB2 2.2.31.
type IoctlRequest struct {
	CtlCode           uint32
	FileID            FileID
	Input             []byte
	MaxInputResponse  uint32
	MaxOutputResponse uint32
	Flags             uint32
}

// Encode returns the request body.
func (r *IoctlRequest) Encode() []byte {
	b := le.AppendUint16(nil, 57)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, r.CtlCode)
	b = append(b, r.FileID[:]...)
	inOff := uint32(0)
	if len(r.Input) > 0 {
		inOff = HeaderSize + 56
	}
	b = le.AppendUint32(b, inOff)
	b = le.AppendUint32(b, uint32(len(r.Input)))
	b = le.AppendUint32(b, r.MaxInputResponse)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, r.MaxOutputResponse)
	b = le.AppendUint32(b, r.Flags)
	b = le.AppendUint32(b, 0)
	return appendBuffer(b, r.Input)
}

// DecodeIoctlRequest decodes msg, header included.
func DecodeIoctlRequest(msg []byte) (*IoctlRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 57 {
		return nil, ErrMalformed
	}
	d.skip(2)
	r := &IoctlRequest{CtlCode: d.u32(), FileID: d.fileID()}
	inOff, inLen := int(d.u32()), int(d.u32())
	r.MaxInputResponse = d.u32()
	d.skip(8)
	r.MaxOutputResponse = d.u32()
	r.Flags = d.u32()
	r.Input = d.at(inOff, inLen)
	return r, d.err()
}

// IoctlResponse is MS-SMB2 2.2.32.
type IoctlResponse struct {
	CtlCode uint32
	FileID  FileID
	Input   []byte
	Output  []byte
	Flags   uint32
}

// Encode returns the response body.
func (r *IoctlResponse) Encode() []byte {
	b := le.AppendUint16(nil, 49)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, r.CtlCode)
	b = append(b, r.FileID[:]...)
	inOff := HeaderSize + 48
	outOff := pad8(inOff + len(r.Input))
	b = le.AppendUint32(b, uint32(inOff))
	b = le.AppendUint32(b, uint32(len(r.Input)))
	b = le.AppendUint32(b, uint32(outOff))
	b = le.AppendUint32(b, uint32(len(r.Output)))
	b = le.AppendUint32(b, r.Flags)
	b = le.AppendUint32(b, 0)
	b = append(b, r.Input...)
	if len(r.Output) > 0 {
		b = padBody(b, 8)
		return append(b, r.Output...)
	}
	return b
}

// DecodeIoctlResponse decodes msg, header included.
func DecodeIoctlResponse(msg []byte) (*IoctlResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 49 {
		return nil, ErrMalformed
	}
	d.skip(2)
	r := &IoctlResponse{CtlCode: d.u32(), FileID: d.fileID()}
	inOff, inLen := int(d.u32()), int(d.u32())
	outOff, outLen := int(d.u32()), int(d.u32())
	r.Flags = d.u32()
	r.Input = d.at(inOff, inLen)
	r.Output = d.at(outOff, outLen)
	return r, d.err()
}

// QueryDirectoryRequest is MS-SMB2 2.2.33.
type QueryDirectoryRequest struct {
	FileInformationClass uint8
	Flags                uint8
	FileIndex            uint32
	FileID               FileID
	FileName             string
	OutputBufferLength   uint32
}

// Encode returns the request body.
func (r *QueryDirectoryRequest) Encode() []byte {
	name := EncodeUTF16(r.FileName)
	b := le.AppendUint16(nil, 33)
	b = append(b, r.FileInformationClass, r.Flags)
	b = le.AppendUint32(b, r.FileIndex)
	b = append(b, r.FileID[:]...)
	b = le.AppendUint16(b, HeaderSize+32)
	b = le.AppendUint16(b, uint16(len(name)))
	b = le.AppendUint32(b, r.OutputBufferLength)
	return appendBuffer(b, name)
}

// DecodeQueryDirectoryRequest decodes msg, header included.
func DecodeQueryDirectoryRequest(msg []byte) (*QueryDirectoryRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 33 {
		return nil, ErrMalformed
	}
	r := &QueryDirectoryRequest{FileInformationClass: d.u8(), Flags: d.u8()}
	r.FileIndex = d.u32()
	r.FileID = d.fileID()
	off, n := int(d.u16()), int(d.u16())
	r.OutputBufferLength = d.u32()
	r.FileName = DecodeUTF16(d.at(off, n))
	return r, d.err()
}

// BufferResponse is the shape shared by the QUERY_DIRECTORY, CHANGE_NOTIFY
// and QUERY_INFO responses, MS-SMB2 2.2.34, 2.2.36 and 2.2.38.
type BufferResponse struct {
	Buffer []byte
}

// Encode returns the response body.
func (r *BufferResponse) Encode() []byte {
	b := le.AppendUint16(nil, 9)
	b = le.AppendUint16(b, HeaderSize+8)
	b = le.AppendUint32(b, uint32(len(r.Buffer)))
	return appendBuffer(b, r.Buffer)
}

// DecodeBufferResponse decodes msg, header included.
func DecodeBufferResponse(msg []byte) (*BufferResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 9 {
		return nil, ErrMalformed
	}
	off, n := int(d.u16()), int(d.u32())
	r := &BufferResponse{Buffer: d.at(off, n)}
	return r, d.err()
}

// ChangeNotifyRequest is MS-SMB2 2.2.35.
type ChangeNotifyRequest struct {
	Flags              uint16
	OutputBufferLength uint32
	FileID             FileID
	CompletionFilter   uint32
}

// Encode returns the request body.
func (r *ChangeNotifyRequest) Encode() []byte {
	b := le.AppendUint16(nil, 32)
	b = le.AppendUint16(b, r.Flags)
	b = le.AppendUint32(b, r.OutputBufferLength)
	b = append(b, r.FileID[:]...)
	b = le.AppendUint32(b, r.CompletionFilter)
	return le.AppendUint32(b, 0)
}

// DecodeChangeNotifyRequest decodes msg, header included.
func DecodeChangeNotifyRequest(msg []byte) (*ChangeNotifyRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 32 {
		return nil, ErrMalformed
	}
	r := &ChangeNotifyRequest{Flags: d.u16(), OutputBufferLength: d.u32()}
	r.FileID = d.fileID()
	r.CompletionFilter = d.u32()
	d.skip(4)
	return r, d.err()
}

// QueryInfoRequest is MS-SMB2 2.2.37.
type QueryInfoRequest struct {
	InfoType              uint8
	FileInfoClass         uint8
	OutputBufferLength    uint32
	Input                 []byte
	AdditionalInformation uint32
	Flags                 uint32
	FileID                FileID
}

// Encode returns the request body.
func (r *QueryInfoRequest) Encode() []byte {
	b := le.AppendUint16(nil, 41)
	b = append(b, r.InfoType, r.FileInfoClass)
	b = le.AppendUint32(b, r.OutputBufferLength)
	inOff := uint16(0)
	if len(r.Input) > 0 {
		inOff = HeaderSize + 40
	}
	b = le.AppendUint16(b, inOff)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, uint32(len(r.Input)))
	b = le.AppendUint32(b, r.AdditionalInformation)
	b = le.AppendUint32(b, r.Flags)
	b = append(b, r.FileID[:]...)
	return appendBuffer(b, r.Input)
}

// DecodeQueryInfoRequest decodes msg, header included.
func DecodeQueryInfoRequest(msg []byte) (*QueryInfoRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 41 {
		return nil, ErrMalformed
	}
	r := &QueryInfoRequest{InfoType: d.u8(), FileInfoClass: d.u8()}
	r.OutputBufferLength = d.u32()
	off := int(d.u16())
	d.skip(2)
	n := int(d.u32())
	r.AdditionalInformation = d.u32()
	r.Flags = d.u32()
	r.FileID = d.fileID()
	r.Input = d.at(off, n)
	return r, d.err()
}

// SetInfoRequest is MS-SMB2 2.2.39.
type SetInfoRequest struct {
	InfoType              uint8
	FileInfoClass         uint8
	Buffer                []byte
	AdditionalInformation uint32
	FileID                FileID
}

// Encode returns the request body.
func (r *SetInfoRequest) Encode() []byte {
	b := le.AppendUint16(nil, 33)
	b = append(b, r.InfoType, r.FileInfoClass)
	b = le.AppendUint32(b, uint32(len(r.Buffer)))
	b = le.AppendUint16(b, HeaderSize+32)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, r.AdditionalInformation)
	b = append(b, r.FileID[:]...)
	return appendBuffer(b, r.Buffer)
}

// DecodeSetInfoRequest decodes msg, header included.
func DecodeSetInfoRequest(msg []byte) (*SetInfoRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 33 {
		return nil, ErrMalformed
	}
	r := &SetInfoRequest{InfoType: d.u8(), FileInfoClass: d.u8()}
	n, off := int(d.u32()), int(d.u16())
	d.skip(2)
	r.AdditionalInformation = d.u32()
	r.FileID = d.fileID()
	r.Buffer = d.at(off, n)
	return r, d.err()
}

// EncodeSetInfoResponse returns the two-byte SET_INFO response body.
func EncodeSetInfoResponse() []byte { return []byte{2, 0} }

// OplockBreakMsg is the oplock break notification, acknowledgment and
// response, MS-SMB2 2.2.23.1, 2.2.24.1 and 2.2.25.1.
type OplockBreakMsg struct {
	OplockLevel uint8
	FileID      FileID
}

// Encode returns the body.
func (o *OplockBreakMsg) Encode() []byte {
	b := le.AppendUint16(nil, 24)
	b = append(b, o.OplockLevel, 0, 0, 0, 0, 0)
	return append(b, o.FileID[:]...)
}

// LeaseBreakNotification is MS-SMB2 2.2.23.2.
type LeaseBreakNotification struct {
	NewEpoch          uint16
	Flags             uint32
	LeaseKey          GUID
	CurrentLeaseState uint32
	NewLeaseState     uint32
}

// Encode returns the body.
func (n *LeaseBreakNotification) Encode() []byte {
	b := le.AppendUint16(nil, 44)
	b = le.AppendUint16(b, n.NewEpoch)
	b = le.AppendUint32(b, n.Flags)
	b = append(b, n.LeaseKey[:]...)
	b = le.AppendUint32(b, n.CurrentLeaseState)
	b = le.AppendUint32(b, n.NewLeaseState)
	return append(b, make([]byte, 12)...)
}

// LeaseBreakAck is the lease break acknowledgment and response, MS-SMB2
// 2.2.24.2 and 2.2.25.2.
type LeaseBreakAck struct {
	Flags      uint32
	LeaseKey   GUID
	LeaseState uint32
}

// Encode returns the body.
func (a *LeaseBreakAck) Encode() []byte {
	b := le.AppendUint16(nil, 36)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, a.Flags)
	b = append(b, a.LeaseKey[:]...)
	b = le.AppendUint32(b, a.LeaseState)
	return le.AppendUint64(b, 0)
}

// DecodeBreak decodes any of the OPLOCK_BREAK bodies, telling them apart
// by StructureSize. It returns *OplockBreakMsg, *LeaseBreakNotification or
// *LeaseBreakAck.
func DecodeBreak(msg []byte) (any, error) {
	d := &decoder{b: msg, off: HeaderSize}
	switch d.u16() {
	case 24:
		o := &OplockBreakMsg{OplockLevel: d.u8()}
		d.skip(5)
		o.FileID = d.fileID()
		return o, d.err()
	case 44:
		n := &LeaseBreakNotification{NewEpoch: d.u16(), Flags: d.u32(), LeaseKey: d.guid()}
		n.CurrentLeaseState = d.u32()
		n.NewLeaseState = d.u32()
		d.skip(12)
		return n, d.err()
	case 36:
		d.skip(2)
		a := &LeaseBreakAck{Flags: d.u32(), LeaseKey: d.guid(), LeaseState: d.u32()}
		d.skip(8)
		return a, d.err()
	}
	return nil, ErrMalformed
}
