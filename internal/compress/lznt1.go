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

package compress

const lznt1Chunk = 4096

// lznt1Split returns, for a position inside a chunk, the shift of the
// offset part and the mask of the length part of a copy token.
func lznt1Split(pos int) (shift uint, mask int) {
	shift, mask = 12, 0xfff
	for i := pos - 1; i >= 0x10; i >>= 1 {
		shift--
		mask >>= 1
	}
	return shift, mask
}

// LZNT1Compress implements LZNT1 compression, MS-XCA 2.5.
func LZNT1Compress(src []byte) []byte {
	var out []byte
	for start := 0; start < len(src); start += lznt1Chunk {
		chunk := src[start:min(start+lznt1Chunk, len(src))]
		c := lznt1Chunk1(chunk)
		if len(c) < len(chunk) {
			out = le.AppendUint16(out, uint16(0xb000|(len(c)+2-3)))
			out = append(out, c...)
		} else {
			out = le.AppendUint16(out, uint16(0x3000|(len(chunk)+2-3)))
			out = append(out, chunk...)
		}
	}
	return out
}

func lznt1Chunk1(chunk []byte) []byte {
	var out []byte
	m := newMatcher(chunk, lznt1Chunk)
	for i := 0; i < len(chunk); {
		flagPos := len(out)
		out = append(out, 0)
		for bit := 0; bit < 8 && i < len(chunk); bit++ {
			shift, mask := lznt1Split(i)
			off, n := m.find(i, 1<<(16-shift), mask+3)
			if n == 0 {
				out = append(out, chunk[i])
				m.insert(i)
				i++
				continue
			}
			out[flagPos] |= 1 << bit
			out = le.AppendUint16(out, uint16((off-1)<<shift|(n-3)))
			for k := 0; k < n; k++ {
				m.insert(i + k)
			}
			i += n
		}
	}
	return out
}

// LZNT1Decompress implements LZNT1 decompression, MS-XCA 2.5.
func LZNT1Decompress(src []byte, size int) ([]byte, error) {
	out := make([]byte, 0, size)
	for pos := 0; pos+2 <= len(src) && len(out) < size; {
		hdr := int(le.Uint16(src[pos:]))
		pos += 2
		if hdr == 0 {
			break
		}
		n := hdr&0xfff + 3 - 2
		if pos+n > len(src) {
			return nil, ErrCorrupt
		}
		data := src[pos : pos+n]
		pos += n
		if hdr&0x8000 == 0 {
			if len(out)+len(data) > size {
				return nil, ErrCorrupt
			}
			out = append(out, data...)
			continue
		}
		base := len(out)
		for i := 0; i < len(data); {
			flags := data[i]
			i++
			for bit := 0; bit < 8 && i < len(data); bit++ {
				if flags&(1<<bit) == 0 {
					if len(out) >= size {
						return nil, ErrCorrupt
					}
					out = append(out, data[i])
					i++
					continue
				}
				if i+2 > len(data) {
					return nil, ErrCorrupt
				}
				token := int(le.Uint16(data[i:]))
				i += 2
				shift, mask := lznt1Split(len(out) - base)
				off, length := token>>shift+1, token&mask+3
				if off > len(out)-base {
					return nil, ErrCorrupt
				}
				var err error
				if out, err = copyMatch(out, off, length, size); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}
