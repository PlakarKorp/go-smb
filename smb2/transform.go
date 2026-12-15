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

// Transform header magics.
var (
	TransformProtocolID   = [4]byte{0xfd, 'S', 'M', 'B'}
	CompressionProtocolID = [4]byte{0xfc, 'S', 'M', 'B'}
)

// TransformHeaderSize is the size of the encryption transform header.
const TransformHeaderSize = 52

// TransformHeader is MS-SMB2 2.2.41.
type TransformHeader struct {
	Signature           [16]byte
	Nonce               [16]byte
	OriginalMessageSize uint32
	Flags               uint16 // EncryptionAlgorithm in SMB 3.0 and 3.0.2.
	SessionID           uint64
}

// Encode returns the 52-byte header.
func (t *TransformHeader) Encode() []byte {
	b := append([]byte(nil), TransformProtocolID[:]...)
	b = append(b, t.Signature[:]...)
	b = append(b, t.Nonce[:]...)
	b = le.AppendUint32(b, t.OriginalMessageSize)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint16(b, t.Flags)
	return le.AppendUint64(b, t.SessionID)
}

// DecodeTransformHeader decodes the header at the start of b.
func DecodeTransformHeader(b []byte) (*TransformHeader, error) {
	d := &decoder{b: b}
	if [4]byte(d.take(4)) != TransformProtocolID {
		return nil, ErrMalformed
	}
	t := &TransformHeader{}
	copy(t.Signature[:], d.take(16))
	copy(t.Nonce[:], d.take(16))
	t.OriginalMessageSize = d.u32()
	d.skip(2)
	t.Flags = d.u16()
	t.SessionID = d.u64()
	return t, d.err()
}

// Compression transform flags.
const (
	CompressionFlagNone       uint16 = 0x0000
	CompressionFlagChainedHdr uint16 = 0x0001
)

// CompressionHeader is the unchained compression transform header,
// MS-SMB2 2.2.42.1.
type CompressionHeader struct {
	OriginalSize uint32
	Algorithm    uint16
	Flags        uint16
	Offset       uint32 // Bytes left uncompressed after the header.
}

// Encode returns the 16-byte header.
func (c *CompressionHeader) Encode() []byte {
	b := append([]byte(nil), CompressionProtocolID[:]...)
	b = le.AppendUint32(b, c.OriginalSize)
	b = le.AppendUint16(b, c.Algorithm)
	b = le.AppendUint16(b, c.Flags)
	return le.AppendUint32(b, c.Offset)
}

// ChainedPayload is one element of a chained compression transform,
// MS-SMB2 2.2.42.2.1.
type ChainedPayload struct {
	Algorithm    uint16
	Flags        uint16
	OriginalSize uint32 // Only present for compressed (not NONE/PATTERN) payloads.
	Data         []byte
}

// DecodeCompressionHeader decodes the start of a compressed message. For an
// unchained message it returns the header and the remaining bytes. For a
// chained one it returns a nil header and the payload chain.
func DecodeCompressionHeader(b []byte) (*CompressionHeader, []byte, []ChainedPayload, error) {
	d := &decoder{b: b}
	if [4]byte(d.take(4)) != CompressionProtocolID {
		return nil, nil, nil, ErrMalformed
	}
	orig := d.u32()
	alg := d.u16()
	flags := d.u16()
	if flags&CompressionFlagChainedHdr == 0 {
		c := &CompressionHeader{OriginalSize: orig, Algorithm: alg, Flags: flags, Offset: d.u32()}
		if err := d.err(); err != nil {
			return nil, nil, nil, err
		}
		return c, b[d.off:], nil, nil
	}
	// The first payload header overlaps the transform header: alg, flags
	// and its length field follow OriginalCompressedSegmentSize.
	length := int(d.u32())
	var chain []ChainedPayload
	for {
		p := ChainedPayload{Algorithm: alg, Flags: flags}
		n := length
		if alg != CompressionNone && alg != CompressionPatternV1 {
			p.OriginalSize = d.u32()
			n -= 4
		}
		p.Data = d.take(n)
		if err := d.err(); err != nil {
			return nil, nil, nil, err
		}
		chain = append(chain, p)
		if d.off == len(b) {
			return nil, nil, chain, nil
		}
		alg, flags, length = d.u16(), d.u16(), int(d.u32())
	}
}

// EncodeChained encodes a chained compression transform.
func EncodeChained(originalSize uint32, chain []ChainedPayload) []byte {
	b := append([]byte(nil), CompressionProtocolID[:]...)
	b = le.AppendUint32(b, originalSize)
	for _, p := range chain {
		b = le.AppendUint16(b, p.Algorithm)
		b = le.AppendUint16(b, p.Flags)
		n := len(p.Data)
		if p.Algorithm != CompressionNone && p.Algorithm != CompressionPatternV1 {
			b = le.AppendUint32(b, uint32(n+4))
			b = le.AppendUint32(b, p.OriginalSize)
		} else {
			b = le.AppendUint32(b, uint32(n))
		}
		b = append(b, p.Data...)
	}
	return b
}
