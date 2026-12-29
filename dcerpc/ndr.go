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

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ndrWriter encodes NDR20 with deferred pointees written by the caller.
type ndrWriter struct {
	b   []byte
	ref uint32
}

func (w *ndrWriter) align(n int) {
	for len(w.b)%n != 0 {
		w.b = append(w.b, 0)
	}
}

func (w *ndrWriter) u16(v uint16) {
	w.align(2)
	w.b = le.AppendUint16(w.b, v)
}

func (w *ndrWriter) u32(v uint32) {
	w.align(4)
	w.b = le.AppendUint32(w.b, v)
}

func (w *ndrWriter) raw(b []byte) { w.b = append(w.b, b...) }

// ptr writes a unique pointer's referent ID, 0 when null.
func (w *ndrWriter) ptr(present bool) {
	if !present {
		w.u32(0)
		return
	}
	w.ref += 4
	w.u32(0x00020000 + w.ref)
}

// str writes a conformant varying NUL-terminated UTF-16 string.
func (w *ndrWriter) str(s string) {
	u := append(utf16.Encode([]rune(s)), 0)
	w.u32(uint32(len(u)))
	w.u32(0)
	w.u32(uint32(len(u)))
	for _, c := range u {
		w.b = le.AppendUint16(w.b, c)
	}
	w.align(4)
}

// units is s in UTF-16, cut to what an RPC_UNICODE_STRING length holds.
func units(s string) []uint16 {
	u := utf16.Encode([]rune(s))
	return u[:min(len(u), 0x7fff)]
}

// ustr writes the fixed part of an RPC_UNICODE_STRING, a null buffer for
// the empty string; ustrData writes its deferred buffer.
func (w *ndrWriter) ustr(s string) {
	n := uint16(2 * len(units(s)))
	w.align(4)
	w.u16(n)
	w.u16(n)
	w.ptr(n > 0)
}

func (w *ndrWriter) ustrData(s string) {
	u := units(s)
	if len(u) == 0 {
		return
	}
	w.u32(uint32(len(u)))
	w.u32(0)
	w.u32(uint32(len(u)))
	for _, c := range u {
		w.b = le.AppendUint16(w.b, c)
	}
}

// sid writes an RPC_SID, clipping a malformed one to what it holds.
func (w *ndrWriter) sid(b []byte) {
	var hdr [8]byte
	copy(hdr[:], b)
	n := 0
	if len(b) >= 8 {
		n = min(int(b[1]), (len(b)-8)/4)
	}
	hdr[0], hdr[1] = 1, byte(n)
	w.u32(uint32(n))
	w.raw(hdr[:])
	if n > 0 {
		w.raw(b[8 : 8+4*n])
	}
}

// ndrReader decodes NDR20, remembering the first overrun.
type ndrReader struct {
	b   []byte
	off int
	bad bool
}

func (r *ndrReader) align(n int) {
	for r.off%n != 0 {
		r.off++
	}
}

func (r *ndrReader) u16() uint16 {
	r.align(2)
	if r.bad || r.off+2 > len(r.b) {
		r.bad = true
		return 0
	}
	v := le.Uint16(r.b[r.off:])
	r.off += 2
	return v
}

func (r *ndrReader) u32() uint32 {
	r.align(4)
	if r.bad || r.off+4 > len(r.b) {
		r.bad = true
		return 0
	}
	v := le.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

// raw returns a copy of the next n bytes, nil past the end.
func (r *ndrReader) raw(n int) []byte {
	if r.bad || n > len(r.b)-r.off {
		r.bad = true
		return nil
	}
	b := append([]byte(nil), r.b[r.off:r.off+n]...)
	r.off += n
	return b
}

// count checks that n elements of at least size bytes each fit in what is
// left, so that no peer makes us allocate more than it sent.
func (r *ndrReader) count(n uint32, size int) int {
	if r.bad || uint64(n) > uint64((len(r.b)-r.off)/size) {
		r.bad = true
		return 0
	}
	return int(n)
}

// chars reads n UTF-16 code units, dropping trailing NULs.
func (r *ndrReader) chars(n int) string {
	if r.bad || n > (len(r.b)-r.off)/2 {
		r.bad = true
		return ""
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = le.Uint16(r.b[r.off+2*i:])
	}
	r.off += 2 * n
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return string(utf16.Decode(u))
}

// varying reads the header of a conformant varying array and returns its
// actual count.
func (r *ndrReader) varying() int {
	max := r.u32()
	off := r.u32()
	n := r.u32()
	if n > max || off != 0 {
		r.bad = true
		return 0
	}
	return r.count(n, 1)
}

func (r *ndrReader) str() string { return r.chars(r.varying()) }

// ustr reads the fixed part of an RPC_UNICODE_STRING and says whether a
// buffer, read with str, follows.
func (r *ndrReader) ustr() bool {
	r.align(4)
	r.u16()
	r.u16()
	return r.u32() != 0
}

// sid reads an RPC_SID.
func (r *ndrReader) sid() []byte {
	n := r.u32()
	b := r.raw(8)
	if r.bad || n > 15 || b[0] != 1 || uint32(b[1]) != n {
		r.bad = true
		return nil
	}
	return append(b, r.raw(4*int(n))...)
}

func (r *ndrReader) err() error {
	if r.bad {
		return ErrMalformed
	}
	return nil
}

// SIDString formats a binary SID, MS-DTYP 2.4.2.2, in its string form,
// MS-DTYP 2.4.2.1; it returns "" for one that does not decode.
func SIDString(b []byte) string {
	if len(b) < 8 || len(b) < 8+4*int(b[1]) {
		return ""
	}
	var auth uint64
	for _, c := range b[2:8] {
		auth = auth<<8 | uint64(c)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-", b[0])
	if auth >= 1<<32 {
		fmt.Fprintf(&sb, "0x%012X", auth)
	} else {
		sb.WriteString(strconv.FormatUint(auth, 10))
	}
	for i := range int(b[1]) {
		sb.WriteString("-" + strconv.FormatUint(uint64(le.Uint32(b[8+4*i:])), 10))
	}
	return sb.String()
}

// ParseSID parses the string form of a SID into its binary form.
func ParseSID(s string) ([]byte, error) {
	f := strings.Split(s, "-")
	if len(f) < 3 || len(f) > 18 || !strings.EqualFold(f[0], "S") || f[1] != "1" {
		return nil, fmt.Errorf("invalid SID %q", s)
	}
	base, digits := 10, f[2]
	if h, ok := strings.CutPrefix(strings.ToLower(digits), "0x"); ok {
		base, digits = 16, h
	}
	auth, err := strconv.ParseUint(digits, base, 48)
	if err != nil {
		return nil, fmt.Errorf("invalid SID %q: %w", s, err)
	}
	b := []byte{1, byte(len(f) - 3), byte(auth >> 40), byte(auth >> 32), byte(auth >> 24), byte(auth >> 16), byte(auth >> 8), byte(auth)}
	for _, sub := range f[3:] {
		n, err := strconv.ParseUint(sub, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid SID %q: %w", s, err)
		}
		b = le.AppendUint32(b, uint32(n))
	}
	return b, nil
}
