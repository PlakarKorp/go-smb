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

// NegotiateContext is one negotiate context, MS-SMB2 2.2.3.1.
type NegotiateContext struct {
	Type uint16
	Data []byte
}

// NegotiateRequest is MS-SMB2 2.2.3.
type NegotiateRequest struct {
	SecurityMode    uint16
	Capabilities    uint32
	ClientGUID      GUID
	ClientStartTime uint64 // Only when SMB 3.1.1 is not offered.
	Dialects        []Dialect
	Contexts        []NegotiateContext
}

// Encode returns the request body.
func (r *NegotiateRequest) Encode() []byte {
	b := le.AppendUint16(nil, 36)
	b = le.AppendUint16(b, uint16(len(r.Dialects)))
	b = le.AppendUint16(b, r.SecurityMode)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, r.Capabilities)
	b = append(b, r.ClientGUID[:]...)
	ctxOffPos := len(b)
	if len(r.Contexts) > 0 {
		b = le.AppendUint32(b, 0)
		b = le.AppendUint16(b, uint16(len(r.Contexts)))
		b = le.AppendUint16(b, 0)
	} else {
		b = le.AppendUint64(b, r.ClientStartTime)
	}
	for _, d := range r.Dialects {
		b = le.AppendUint16(b, uint16(d))
	}
	if len(r.Contexts) > 0 {
		b = padBody(b, 8)
		le.PutUint32(b[ctxOffPos:], uint32(HeaderSize+len(b)))
		b = appendContexts(b, r.Contexts)
	}
	return b
}

// padBody pads a body so that HeaderSize+len(b) is aligned.
func padBody(b []byte, align int) []byte {
	for (HeaderSize+len(b))%align != 0 {
		b = append(b, 0)
	}
	return b
}

func appendContexts(b []byte, ctxs []NegotiateContext) []byte {
	for i, c := range ctxs {
		if i > 0 {
			b = padBody(b, 8)
		}
		b = le.AppendUint16(b, c.Type)
		b = le.AppendUint16(b, uint16(len(c.Data)))
		b = le.AppendUint32(b, 0)
		b = append(b, c.Data...)
	}
	return b
}

func decodeContexts(d *decoder, off, count int) []NegotiateContext {
	var ctxs []NegotiateContext
	for i := 0; i < count; i++ {
		if off < 0 || off > len(d.b) {
			d.bad = true // before pad8 can wrap a 32-bit int
		}
		off = pad8(off)
		if d.bad || off+8 > len(d.b) {
			d.bad = true
			return nil
		}
		typ := le.Uint16(d.b[off:])
		n := int(le.Uint16(d.b[off+2:]))
		data := d.at(off+8, n)
		ctxs = append(ctxs, NegotiateContext{Type: typ, Data: data})
		off += 8 + n
	}
	return ctxs
}

// DecodeNegotiateRequest decodes msg, header included.
func DecodeNegotiateRequest(msg []byte) (*NegotiateRequest, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 36 {
		return nil, ErrMalformed
	}
	r := &NegotiateRequest{}
	n := int(d.u16())
	r.SecurityMode = d.u16()
	d.skip(2)
	r.Capabilities = d.u32()
	r.ClientGUID = d.guid()
	ctxField := d.take(8)
	for i := 0; i < n; i++ {
		r.Dialects = append(r.Dialects, Dialect(d.u16()))
	}
	offeredSMB311 := false
	for _, dl := range r.Dialects {
		offeredSMB311 = offeredSMB311 || dl == SMB311
	}
	if offeredSMB311 {
		r.Contexts = decodeContexts(d, int(le.Uint32(ctxField)), int(le.Uint16(ctxField[4:])))
	} else {
		r.ClientStartTime = le.Uint64(ctxField)
	}
	return r, d.err()
}

// NegotiateResponse is MS-SMB2 2.2.4.
type NegotiateResponse struct {
	SecurityMode    uint16
	DialectRevision Dialect
	ServerGUID      GUID
	Capabilities    uint32
	MaxTransactSize uint32
	MaxReadSize     uint32
	MaxWriteSize    uint32
	SystemTime      uint64
	ServerStartTime uint64
	SecurityBuffer  []byte
	Contexts        []NegotiateContext
}

// Encode returns the response body.
func (r *NegotiateResponse) Encode() []byte {
	b := le.AppendUint16(nil, 65)
	b = le.AppendUint16(b, r.SecurityMode)
	b = le.AppendUint16(b, uint16(r.DialectRevision))
	b = le.AppendUint16(b, uint16(len(r.Contexts)))
	b = append(b, r.ServerGUID[:]...)
	b = le.AppendUint32(b, r.Capabilities)
	b = le.AppendUint32(b, r.MaxTransactSize)
	b = le.AppendUint32(b, r.MaxReadSize)
	b = le.AppendUint32(b, r.MaxWriteSize)
	b = le.AppendUint64(b, r.SystemTime)
	b = le.AppendUint64(b, r.ServerStartTime)
	b = le.AppendUint16(b, HeaderSize+64)
	b = le.AppendUint16(b, uint16(len(r.SecurityBuffer)))
	ctxOffPos := len(b)
	b = le.AppendUint32(b, 0)
	b = append(b, r.SecurityBuffer...)
	if len(r.Contexts) > 0 {
		b = padBody(b, 8)
		le.PutUint32(b[ctxOffPos:], uint32(HeaderSize+len(b)))
		b = appendContexts(b, r.Contexts)
	}
	return b
}

// DecodeNegotiateResponse decodes msg, header included.
func DecodeNegotiateResponse(msg []byte) (*NegotiateResponse, error) {
	d := &decoder{b: msg, off: HeaderSize}
	if d.u16() != 65 {
		return nil, ErrMalformed
	}
	r := &NegotiateResponse{}
	r.SecurityMode = d.u16()
	r.DialectRevision = Dialect(d.u16())
	nctx := int(d.u16())
	r.ServerGUID = d.guid()
	r.Capabilities = d.u32()
	r.MaxTransactSize = d.u32()
	r.MaxReadSize = d.u32()
	r.MaxWriteSize = d.u32()
	r.SystemTime = d.u64()
	r.ServerStartTime = d.u64()
	secOff := int(d.u16())
	secLen := int(d.u16())
	ctxOff := int(d.u32())
	r.SecurityBuffer = d.at(secOff, secLen)
	if r.DialectRevision == SMB311 {
		r.Contexts = decodeContexts(d, ctxOff, nctx)
	}
	return r, d.err()
}

// PreauthIntegrity is the PREAUTH_INTEGRITY_CAPABILITIES context data.
type PreauthIntegrity struct {
	HashAlgorithms []uint16
	Salt           []byte
}

// Encode returns the context data.
func (p *PreauthIntegrity) Encode() []byte {
	b := le.AppendUint16(nil, uint16(len(p.HashAlgorithms)))
	b = le.AppendUint16(b, uint16(len(p.Salt)))
	for _, a := range p.HashAlgorithms {
		b = le.AppendUint16(b, a)
	}
	return append(b, p.Salt...)
}

// DecodePreauthIntegrity decodes the context data.
func DecodePreauthIntegrity(data []byte) (*PreauthIntegrity, error) {
	d := &decoder{b: data}
	n, sl := int(d.u16()), int(d.u16())
	p := &PreauthIntegrity{}
	for i := 0; i < n; i++ {
		p.HashAlgorithms = append(p.HashAlgorithms, d.u16())
	}
	p.Salt = d.take(sl)
	return p, d.err()
}

// EncodeIDList encodes the count-prefixed uint16 lists used by the
// encryption and signing contexts.
func EncodeIDList(ids []uint16) []byte {
	b := le.AppendUint16(nil, uint16(len(ids)))
	for _, id := range ids {
		b = le.AppendUint16(b, id)
	}
	return b
}

// DecodeIDList decodes a count-prefixed uint16 list.
func DecodeIDList(data []byte) ([]uint16, error) {
	d := &decoder{b: data}
	n := int(d.u16())
	ids := make([]uint16, 0, n&0xff)
	for i := 0; i < n; i++ {
		ids = append(ids, d.u16())
	}
	return ids, d.err()
}

// CompressionCaps is the COMPRESSION_CAPABILITIES context data.
type CompressionCaps struct {
	Flags      uint32
	Algorithms []uint16
}

// Encode returns the context data.
func (c *CompressionCaps) Encode() []byte {
	b := le.AppendUint16(nil, uint16(len(c.Algorithms)))
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, c.Flags)
	for _, a := range c.Algorithms {
		b = le.AppendUint16(b, a)
	}
	return b
}

// DecodeCompressionCaps decodes the context data.
func DecodeCompressionCaps(data []byte) (*CompressionCaps, error) {
	d := &decoder{b: data}
	n := int(d.u16())
	d.skip(2)
	c := &CompressionCaps{Flags: d.u32()}
	for i := 0; i < n; i++ {
		c.Algorithms = append(c.Algorithms, d.u16())
	}
	return c, d.err()
}
