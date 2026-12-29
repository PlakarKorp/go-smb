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

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

// ErrMalformed is returned when a message does not decode.
var ErrMalformed = errors.New("smb2: malformed message")

var le = binary.LittleEndian

// decoder reads little-endian fields and remembers the first overrun, so a
// decode function checks once at the end instead of after every field.
type decoder struct {
	b   []byte
	off int
	bad bool
}

func (d *decoder) take(n int) []byte {
	if d.bad || n < 0 || n > len(d.b)-d.off {
		d.bad = true
		return make([]byte, n&0xffff)
	}
	p := d.b[d.off : d.off+n]
	d.off += n
	return p
}

func (d *decoder) u8() uint8   { return d.take(1)[0] }
func (d *decoder) u16() uint16 { return le.Uint16(d.take(2)) }
func (d *decoder) u32() uint32 { return le.Uint32(d.take(4)) }
func (d *decoder) u64() uint64 { return le.Uint64(d.take(8)) }
func (d *decoder) skip(n int)  { d.take(n) }

// size reads a 32-bit length or offset, capped past the end of the buffer so
// that adding to it does not wrap a 32-bit int.
func (d *decoder) size() int { return int(min(uint64(d.u32()), uint64(len(d.b)+1))) }

func (d *decoder) fileID() (id FileID) {
	copy(id[:], d.take(16))
	return id
}

func (d *decoder) guid() (g GUID) {
	copy(g[:], d.take(16))
	return g
}

// at returns length bytes at offset off of the decoder's whole buffer. A zero
// length is valid at any offset.
func (d *decoder) at(off, length int) []byte {
	if length == 0 {
		return nil
	}
	if d.bad || off < 0 || length < 0 || off > len(d.b)-length {
		d.bad = true
		return nil
	}
	return d.b[off : off+length]
}

func (d *decoder) err() error {
	if d.bad {
		return ErrMalformed
	}
	return nil
}

// FileID identifies an open, persistent and volatile halves concatenated.
type FileID [16]byte

// AnyFileID is the 0xff-filled FileID used by IOCTLs that address no open and
// by related compound operations that reuse the previous open.
var AnyFileID = FileID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// GUID is a 16-byte identifier in its wire layout.
type GUID [16]byte

// EncodeUTF16 encodes s as UTF-16LE without a terminator.
func EncodeUTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		le.PutUint16(b[2*i:], c)
	}
	return b
}

// DecodeUTF16 decodes UTF-16LE, dropping a trailing odd byte and stopping at a
// NUL terminator if one is present.
func DecodeUTF16(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := le.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func pad8(n int) int { return (n + 7) &^ 7 }

func appendPad(b []byte, align int) []byte {
	for len(b)%align != 0 {
		b = append(b, 0)
	}
	return b
}
