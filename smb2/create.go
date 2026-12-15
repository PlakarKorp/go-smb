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

// CreateContext is one create context, MS-SMB2 2.2.13.2.
type CreateContext struct {
	Name string // Four-letter tags, or the raw 16 bytes of a GUID name.
	Data []byte
}

// Create context names, MS-SMB2 2.2.13.2.
const (
	CreateEaBuffer                  = "ExtA"
	CreateSdBuffer                  = "SecD"
	CreateDurableHandleRequest      = "DHnQ"
	CreateDurableHandleReconnect    = "DHnC"
	CreateAllocationSize            = "AlSi"
	CreateQueryMaximalAccessRequest = "MxAc"
	CreateTimewarpToken             = "TWrp"
	CreateQueryOnDiskID             = "QFid"
	CreateRequestLease              = "RqLs"
	CreateDurableHandleRequestV2    = "DH2Q"
	CreateDurableHandleReconnectV2  = "DH2C"
	CreatePosixContext              = "\x93\xad\x25\x50\x9c\xb4\x11\xe7\xb4\x23\x83\xde\x96\x8b\xcd\x7c"
	CreateAppInstanceID             = "\x45\xBC\xA6\x6A\xEF\xA7\xF7\x4A\x90\x08\xFA\x46\x2E\x14\x4D\x74"
	CreateAppInstanceVersion        = "\xB9\x82\xD0\xB7\x3B\x56\x07\x4F\xA0\x7B\x52\x4A\x81\x16\xA0\x10"
)

// EncodeCreateContexts encodes a chain of create contexts. The result is
// placed at an 8-byte aligned position.
func EncodeCreateContexts(ctxs []CreateContext) []byte {
	var b []byte
	for i, c := range ctxs {
		start := len(b)
		b = le.AppendUint32(b, 0)
		b = le.AppendUint16(b, 16)
		b = le.AppendUint16(b, uint16(len(c.Name)))
		b = le.AppendUint16(b, 0)
		dataOffPos := len(b)
		b = le.AppendUint16(b, 0)
		b = le.AppendUint32(b, uint32(len(c.Data)))
		b = append(b, c.Name...)
		if len(c.Data) > 0 {
			b = appendPad(b, 8)
			le.PutUint16(b[dataOffPos:], uint16(len(b)-start))
			b = append(b, c.Data...)
		}
		if i < len(ctxs)-1 {
			b = appendPad(b, 8)
			le.PutUint32(b[start:], uint32(len(b)-start))
		}
	}
	return b
}

// DecodeCreateContexts decodes a chain of create contexts.
func DecodeCreateContexts(b []byte) ([]CreateContext, error) {
	var ctxs []CreateContext
	for len(b) > 0 {
		d := &decoder{b: b}
		next := int(d.u32())
		nameOff, nameLen := int(d.u16()), int(d.u16())
		d.skip(2)
		dataOff, dataLen := int(d.u16()), int(d.u32())
		c := CreateContext{Name: string(d.at(nameOff, nameLen)), Data: d.at(dataOff, dataLen)}
		if err := d.err(); err != nil {
			return nil, err
		}
		ctxs = append(ctxs, c)
		if next == 0 {
			break
		}
		if next < 16 || next > len(b) {
			return nil, ErrMalformed
		}
		b = b[next:]
	}
	return ctxs, nil
}

// FindContext returns the data of the first context named name.
func FindContext(ctxs []CreateContext, name string) ([]byte, bool) {
	for _, c := range ctxs {
		if c.Name == name {
			return c.Data, true
		}
	}
	return nil, false
}

// CreateRequest is MS-SMB2 2.2.13.
type CreateRequest struct {
	SecurityFlags        uint8
	RequestedOplockLevel uint8
	ImpersonationLevel   uint32
	SmbCreateFlags       uint64
	DesiredAccess        uint32
	FileAttributes       uint32
	ShareAccess          uint32
	CreateDisposition    uint32
	CreateOptions        uint32
	Name                 string
	Contexts             []CreateContext
}

// Encode returns the request body.
func (r *CreateRequest) Encode() []byte {
	name := EncodeUTF16(r.Name)
	b := le.AppendUint16(nil, 57)
	b = append(b, r.SecurityFlags, r.RequestedOplockLevel)
	b = le.AppendUint32(b, r.ImpersonationLevel)
	b = le.AppendUint64(b, r.SmbCreateFlags)
	b = le.AppendUint64(b, 0)
	b = le.AppendUint32(b, r.DesiredAccess)
	b = le.AppendUint32(b, r.FileAttributes)
	b = le.AppendUint32(b, r.ShareAccess)
	b = le.AppendUint32(b, r.CreateDisposition)
	b = le.AppendUint32(b, r.CreateOptions)
	b = le.AppendUint16(b, HeaderSize+56)
	b = le.AppendUint16(b, uint16(len(name)))
	ctxPos := len(b)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, 0)
	b = appendBuffer(b, name)
	if len(r.Contexts) > 0 {
		b = padBody(b, 8)
		ctxs := EncodeCreateContexts(r.Contexts)
		le.PutUint32(b[ctxPos:], uint32(HeaderSize+len(b)))
		le.PutUint32(b[ctxPos+4:], uint32(len(ctxs)))
		b = append(b, ctxs...)
	}
	return b
}

// DecodeCreateRequest decodes msg, header included.
func DecodeCreateRequest(msg []byte) (*CreateRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 57 {
		return nil, ErrMalformed
	}
	r := &CreateRequest{SecurityFlags: d.u8(), RequestedOplockLevel: d.u8()}
	r.ImpersonationLevel = d.u32()
	r.SmbCreateFlags = d.u64()
	d.skip(8)
	r.DesiredAccess = d.u32()
	r.FileAttributes = d.u32()
	r.ShareAccess = d.u32()
	r.CreateDisposition = d.u32()
	r.CreateOptions = d.u32()
	nameOff, nameLen := int(d.u16()), int(d.u16())
	ctxOff, ctxLen := int(d.u32()), int(d.u32())
	if nameLen%2 != 0 {
		return nil, ErrMalformed
	}
	r.Name = DecodeUTF16(d.at(nameOff, nameLen))
	ctxs := d.at(ctxOff, ctxLen)
	if err := d.err(); err != nil {
		return nil, err
	}
	var err error
	r.Contexts, err = DecodeCreateContexts(ctxs)
	return r, err
}

// CreateResponse is MS-SMB2 2.2.14.
type CreateResponse struct {
	OplockLevel    uint8
	Flags          uint8
	CreateAction   uint32
	CreationTime   uint64
	LastAccessTime uint64
	LastWriteTime  uint64
	ChangeTime     uint64
	AllocationSize uint64
	EndOfFile      uint64
	FileAttributes uint32
	FileID         FileID
	Contexts       []CreateContext
}

// Encode returns the response body.
func (r *CreateResponse) Encode() []byte {
	b := le.AppendUint16(nil, 89)
	b = append(b, r.OplockLevel, r.Flags)
	b = le.AppendUint32(b, r.CreateAction)
	b = le.AppendUint64(b, r.CreationTime)
	b = le.AppendUint64(b, r.LastAccessTime)
	b = le.AppendUint64(b, r.LastWriteTime)
	b = le.AppendUint64(b, r.ChangeTime)
	b = le.AppendUint64(b, r.AllocationSize)
	b = le.AppendUint64(b, r.EndOfFile)
	b = le.AppendUint32(b, r.FileAttributes)
	b = le.AppendUint32(b, 0)
	b = append(b, r.FileID[:]...)
	ctxPos := len(b)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, 0)
	if len(r.Contexts) == 0 {
		return append(b, 0)
	}
	ctxs := EncodeCreateContexts(r.Contexts)
	le.PutUint32(b[ctxPos:], uint32(HeaderSize+len(b)))
	le.PutUint32(b[ctxPos+4:], uint32(len(ctxs)))
	return append(b, ctxs...)
}

// DecodeCreateResponse decodes msg, header included.
func DecodeCreateResponse(msg []byte) (*CreateResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 89 {
		return nil, ErrMalformed
	}
	r := &CreateResponse{OplockLevel: d.u8(), Flags: d.u8()}
	r.CreateAction = d.u32()
	r.CreationTime = d.u64()
	r.LastAccessTime = d.u64()
	r.LastWriteTime = d.u64()
	r.ChangeTime = d.u64()
	r.AllocationSize = d.u64()
	r.EndOfFile = d.u64()
	r.FileAttributes = d.u32()
	d.skip(4)
	r.FileID = d.fileID()
	ctxs := d.at(int(d.u32()), int(d.u32()))
	if err := d.err(); err != nil {
		return nil, err
	}
	var err error
	r.Contexts, err = DecodeCreateContexts(ctxs)
	return r, err
}

// CloseRequest is MS-SMB2 2.2.15.
type CloseRequest struct {
	Flags  uint16
	FileID FileID
}

// Encode returns the request body.
func (r *CloseRequest) Encode() []byte {
	b := le.AppendUint16(nil, 24)
	b = le.AppendUint16(b, r.Flags)
	b = le.AppendUint32(b, 0)
	return append(b, r.FileID[:]...)
}

// DecodeCloseRequest decodes msg, header included.
func DecodeCloseRequest(msg []byte) (*CloseRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 24 {
		return nil, ErrMalformed
	}
	r := &CloseRequest{Flags: d.u16()}
	d.skip(4)
	r.FileID = d.fileID()
	return r, d.err()
}

// CloseResponse is MS-SMB2 2.2.16.
type CloseResponse struct {
	Flags          uint16
	CreationTime   uint64
	LastAccessTime uint64
	LastWriteTime  uint64
	ChangeTime     uint64
	AllocationSize uint64
	EndOfFile      uint64
	FileAttributes uint32
}

// Encode returns the response body.
func (r *CloseResponse) Encode() []byte {
	b := le.AppendUint16(nil, 60)
	b = le.AppendUint16(b, r.Flags)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint64(b, r.CreationTime)
	b = le.AppendUint64(b, r.LastAccessTime)
	b = le.AppendUint64(b, r.LastWriteTime)
	b = le.AppendUint64(b, r.ChangeTime)
	b = le.AppendUint64(b, r.AllocationSize)
	b = le.AppendUint64(b, r.EndOfFile)
	return le.AppendUint32(b, r.FileAttributes)
}

// DecodeCloseResponse decodes msg, header included.
func DecodeCloseResponse(msg []byte) (*CloseResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 60 {
		return nil, ErrMalformed
	}
	r := &CloseResponse{Flags: d.u16()}
	d.skip(4)
	r.CreationTime = d.u64()
	r.LastAccessTime = d.u64()
	r.LastWriteTime = d.u64()
	r.ChangeTime = d.u64()
	r.AllocationSize = d.u64()
	r.EndOfFile = d.u64()
	r.FileAttributes = d.u32()
	return r, d.err()
}

// FlushRequest is MS-SMB2 2.2.17.
type FlushRequest struct{ FileID FileID }

// Encode returns the request body.
func (r *FlushRequest) Encode() []byte {
	b := le.AppendUint16(nil, 24)
	b = append(b, 0, 0, 0, 0, 0, 0)
	return append(b, r.FileID[:]...)
}

// DecodeFlushRequest decodes msg, header included.
func DecodeFlushRequest(msg []byte) (*FlushRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 24 {
		return nil, ErrMalformed
	}
	d.skip(6)
	r := &FlushRequest{FileID: d.fileID()}
	return r, d.err()
}
