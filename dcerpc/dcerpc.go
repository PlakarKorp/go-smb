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

// Package dcerpc implements the connection-oriented DCE/RPC PDUs (C706,
// MS-RPCE) and the NDR encoding needed for the srvsvc, lsarpc and dssetup
// calls SMB clients make over named pipes.
package dcerpc

import (
	"encoding/binary"
	"errors"
)

// PDU types.
const (
	PTypeRequest     = 0
	PTypeResponse    = 2
	PTypeFault       = 3
	PTypeBind        = 11
	PTypeBindAck     = 12
	PTypeBindNak     = 13
	PTypeAlterCtx    = 14
	PTypeAlterCtxRsp = 15
)

// Flags.
const (
	FlagFirstFrag = 0x01
	FlagLastFrag  = 0x02
)

// Fault statuses.
const (
	FaultOpRangeError = 0x1c010002
	FaultUnkIf        = 0x1c010003
	FaultProtoError   = 0x1c01000b
	// FaultContextMismatch answers a call on an unknown context handle.
	FaultContextMismatch = 0x1c00001a
	FaultAccessDenied    = 0x00000005
)

// ErrMalformed is returned for PDUs that do not decode.
var ErrMalformed = errors.New("dcerpc: malformed PDU")

var le = binary.LittleEndian

// UUID is a DCE UUID in its string form's field order.
type UUID [16]byte

// ParseUUID parses "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".
func ParseUUID(s string) UUID {
	var u UUID
	hex := func(c byte) byte {
		switch {
		case c >= '0' && c <= '9':
			return c - '0'
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10
		}
		return c - 'A' + 10
	}
	j := 0
	for i := 0; i < len(s) && j < 16; i++ {
		if s[i] == '-' {
			continue
		}
		u[j] = hex(s[i])<<4 | hex(s[i+1])
		i++
		j++
	}
	return u
}

// wire returns the UUID with its first three fields little-endian.
func (u UUID) wire() []byte {
	return []byte{u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
		u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]}
}

func uuidFromWire(b []byte) UUID {
	return UUID{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]}
}

// SyntaxID is an interface or transfer syntax and its version.
type SyntaxID struct {
	UUID    UUID
	Version uint32 // major in the low 16 bits, minor in the high ones
}

// Well-known syntaxes.
var (
	NDR20            = SyntaxID{ParseUUID("8a885d04-1ceb-11c9-9fe8-08002b104860"), 2}
	NDR64            = SyntaxID{ParseUUID("71710533-beba-4937-8319-b5dbef9ccc36"), 1}
	SRVSVC           = SyntaxID{ParseUUID("4b324fc8-1670-01d3-1278-5a47bf6ee188"), 3}
	WKSSVC           = SyntaxID{ParseUUID("6bffd098-a112-3610-9833-46c3f87e345a"), 1}
	LSARPC           = SyntaxID{ParseUUID("12345778-1234-abcd-ef00-0123456789ab"), 0}
	DSSETUP          = SyntaxID{ParseUUID("3919286a-b10c-11d0-9ba8-00c04fd92ef5"), 0}
	BindTimeFeatures = ParseUUID("6cb71c2c-9812-4540-0300-000000000000")
)

// Header is the common PDU header.
type Header struct {
	Type   uint8
	Flags  uint8
	CallID uint32
}

func appendHeader(b []byte, h Header) []byte {
	b = append(b, 5, 0, h.Type, h.Flags, 0x10, 0, 0, 0)
	b = le.AppendUint16(b, 0) // frag_length, patched by finish
	b = le.AppendUint16(b, 0)
	return le.AppendUint32(b, h.CallID)
}

func finish(b []byte) []byte {
	le.PutUint16(b[8:], uint16(len(b)))
	return b
}

// ParseHeader decodes the common header and checks the fragment length.
func ParseHeader(b []byte) (Header, []byte, error) {
	if len(b) < 16 || b[0] != 5 || b[4]&0xf0 != 0x10 {
		return Header{}, nil, ErrMalformed
	}
	n := int(le.Uint16(b[8:]))
	if n < 16 || n > len(b) {
		return Header{}, nil, ErrMalformed
	}
	return Header{Type: b[2], Flags: b[3], CallID: le.Uint32(b[12:])}, b[16:n], nil
}

// FragLength returns the length of the PDU starting b, or 0 if b is too
// short to tell.
func FragLength(b []byte) int {
	if len(b) < 10 {
		return 0
	}
	return int(le.Uint16(b[8:]))
}

// Bind is a bind or alter_context request with one context.
type Bind struct {
	CallID    uint32
	ContextID uint16
	Abstract  SyntaxID
	Transfer  []SyntaxID
}

// Encode returns the bind PDU.
func (bd *Bind) Encode(ptype uint8) []byte {
	b := appendHeader(nil, Header{Type: ptype, Flags: FlagFirstFrag | FlagLastFrag, CallID: bd.CallID})
	b = le.AppendUint16(b, 4280)
	b = le.AppendUint16(b, 4280)
	b = le.AppendUint32(b, 0)
	b = append(b, 1, 0, 0, 0)
	b = le.AppendUint16(b, bd.ContextID)
	b = append(b, byte(len(bd.Transfer)), 0)
	b = append(b, bd.Abstract.UUID.wire()...)
	b = le.AppendUint32(b, bd.Abstract.Version)
	for _, t := range bd.Transfer {
		b = append(b, t.UUID.wire()...)
		b = le.AppendUint32(b, t.Version)
	}
	return finish(b)
}

// BindContext is one presentation context of a bind request.
type BindContext struct {
	ID       uint16
	Abstract SyntaxID
	Transfer []SyntaxID
}

// ParseBind decodes a bind or alter_context body.
func ParseBind(body []byte) (assoc uint32, ctxs []BindContext, err error) {
	if len(body) < 12 {
		return 0, nil, ErrMalformed
	}
	assoc = le.Uint32(body[4:])
	n := int(body[8])
	p := 12
	for i := 0; i < n; i++ {
		if p+24 > len(body) {
			return 0, nil, ErrMalformed
		}
		c := BindContext{ID: le.Uint16(body[p:])}
		nt := int(body[p+2])
		c.Abstract = SyntaxID{uuidFromWire(body[p+4:]), le.Uint32(body[p+20:])}
		p += 24
		for j := 0; j < nt; j++ {
			if p+20 > len(body) {
				return 0, nil, ErrMalformed
			}
			c.Transfer = append(c.Transfer, SyntaxID{uuidFromWire(body[p:]), le.Uint32(body[p+16:])})
			p += 20
		}
		ctxs = append(ctxs, c)
	}
	return assoc, ctxs, nil
}

// BindResult is the answer to one presentation context.
type BindResult struct {
	Result   uint16 // 0 accept, 2 provider rejection, 3 negotiate ack
	Reason   uint16
	Transfer SyntaxID
}

// EncodeBindAck returns a bind_ack or alter_context_resp PDU.
func EncodeBindAck(ptype uint8, callID, assoc uint32, port string, results []BindResult) []byte {
	b := appendHeader(nil, Header{Type: ptype, Flags: FlagFirstFrag | FlagLastFrag, CallID: callID})
	b = le.AppendUint16(b, 4280)
	b = le.AppendUint16(b, 4280)
	b = le.AppendUint32(b, assoc)
	if port == "" {
		b = le.AppendUint16(b, 0)
	} else {
		b = le.AppendUint16(b, uint16(len(port)+1))
		b = append(append(b, port...), 0)
	}
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = append(b, byte(len(results)), 0, 0, 0)
	for _, r := range results {
		b = le.AppendUint16(b, r.Result)
		b = le.AppendUint16(b, r.Reason)
		b = append(b, r.Transfer.UUID.wire()...)
		b = le.AppendUint32(b, r.Transfer.Version)
	}
	return finish(b)
}

// ParseBindAck decodes a bind_ack body and returns its results.
func ParseBindAck(body []byte) ([]BindResult, error) {
	if len(body) < 10 {
		return nil, ErrMalformed
	}
	p := 10 + int(le.Uint16(body[8:]))
	p = (p + 16 + 3) &^ 3 // align relative to the PDU start
	p -= 16
	if p+4 > len(body) {
		return nil, ErrMalformed
	}
	n := int(body[p])
	p += 4
	var out []BindResult
	for i := 0; i < n; i++ {
		if p+24 > len(body) {
			return nil, ErrMalformed
		}
		out = append(out, BindResult{Result: le.Uint16(body[p:]), Reason: le.Uint16(body[p+2:]),
			Transfer: SyntaxID{uuidFromWire(body[p+4:]), le.Uint32(body[p+20:])}})
		p += 24
	}
	return out, nil
}

// EncodeRequest returns a single-fragment request PDU.
func EncodeRequest(callID uint32, ctxID, opnum uint16, stub []byte) []byte {
	b := appendHeader(nil, Header{Type: PTypeRequest, Flags: FlagFirstFrag | FlagLastFrag, CallID: callID})
	b = le.AppendUint32(b, uint32(len(stub)))
	b = le.AppendUint16(b, ctxID)
	b = le.AppendUint16(b, opnum)
	return finish(append(b, stub...))
}

// ParseRequest decodes a request body.
func ParseRequest(body []byte) (ctxID, opnum uint16, stub []byte, err error) {
	if len(body) < 8 {
		return 0, 0, nil, ErrMalformed
	}
	return le.Uint16(body[4:]), le.Uint16(body[6:]), body[8:], nil
}

// EncodeResponse returns response PDUs for stub, fragmented at maxFrag.
func EncodeResponse(callID uint32, ctxID uint16, stub []byte, maxFrag int) [][]byte {
	room := maxFrag - 24
	var out [][]byte
	for first := true; first || len(stub) > 0; first = false {
		n := min(len(stub), room)
		flags := uint8(0)
		if first {
			flags |= FlagFirstFrag
		}
		if n == len(stub) {
			flags |= FlagLastFrag
		}
		b := appendHeader(nil, Header{Type: PTypeResponse, Flags: flags, CallID: callID})
		b = le.AppendUint32(b, uint32(len(stub)))
		b = le.AppendUint16(b, ctxID)
		b = append(b, 0, 0)
		out = append(out, finish(append(b, stub[:n]...)))
		stub = stub[n:]
	}
	return out
}

// ParseResponse decodes a response body, returning its stub.
func ParseResponse(body []byte) ([]byte, error) {
	if len(body) < 8 {
		return nil, ErrMalformed
	}
	return body[8:], nil
}

// EncodeFault returns a fault PDU.
func EncodeFault(callID uint32, ctxID uint16, status uint32) []byte {
	b := appendHeader(nil, Header{Type: PTypeFault, Flags: FlagFirstFrag | FlagLastFrag, CallID: callID})
	b = le.AppendUint32(b, 0)
	b = le.AppendUint16(b, ctxID)
	b = append(b, 0, 0)
	b = le.AppendUint32(b, status)
	b = le.AppendUint32(b, 0)
	return finish(b)
}

// FaultError is a fault PDU received from the server.
type FaultError struct{ Status uint32 }

func (f *FaultError) Error() string { return "dcerpc: fault " + hex32(f.Status) }

func hex32(v uint32) string {
	const digits = "0123456789abcdef"
	b := []byte("0x00000000")
	for i := 9; i >= 2; i-- {
		b[i] = digits[v&15]
		v >>= 4
	}
	return string(b)
}
