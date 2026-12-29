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

// LZ77Compress implements Plain LZ77 compression, MS-XCA 2.3.
func LZ77Compress(src []byte) []byte {
	out := make([]byte, 4, len(src)+len(src)/8+8)
	var flags uint32
	flagCount, flagPos, halfByte := 0, 0, 0
	m := newMatcher(src, 8192)
	for i := 0; i < len(src); {
		off, n := m.find(i, 8192, len(src))
		if n == 0 {
			out = append(out, src[i])
			m.insert(i)
			i++
			flags <<= 1
		} else {
			for k := 0; k < n; k++ {
				m.insert(i + k)
			}
			i += n
			out, halfByte = lz77Match(out, off, n, halfByte)
			flags = flags<<1 | 1
		}
		flagCount++
		if flagCount == 32 {
			le.PutUint32(out[flagPos:], flags)
			flagCount, flags = 0, 0
			flagPos = len(out)
			out = append(out, 0, 0, 0, 0)
		}
	}
	// Remaining flags are ones: the decoder stops at a match with no input.
	flags = flags<<(32-flagCount) | (1<<(32-flagCount) - 1)
	le.PutUint32(out[flagPos:], flags)
	return out
}

func lz77Match(out []byte, off, n, halfByte int) ([]byte, int) {
	n -= 3
	token := uint16(off-1) << 3
	if n < 7 {
		return le.AppendUint16(out, token|uint16(n)), halfByte
	}
	out = le.AppendUint16(out, token|7)
	n -= 7
	nib := min(n, 15)
	if halfByte == 0 {
		halfByte = len(out)
		out = append(out, byte(nib))
	} else {
		out[halfByte] |= byte(nib) << 4
		halfByte = 0
	}
	if n < 15 {
		return out, halfByte
	}
	n -= 15
	if n < 255 {
		return append(out, byte(n)), halfByte
	}
	out = append(out, 255)
	n += 15 + 7
	if n < 1<<16 {
		return le.AppendUint16(out, uint16(n)), halfByte
	}
	out = le.AppendUint16(out, 0)
	return le.AppendUint32(out, uint32(n)), halfByte
}

// LZ77Decompress implements Plain LZ77 decompression, MS-XCA 2.4, producing
// at most size bytes.
func LZ77Decompress(src []byte, size int) ([]byte, error) {
	out := make([]byte, 0, size)
	var flags uint32
	flagCount, pos, halfByte := 0, 0, -1
	for len(out) < size {
		if flagCount == 0 {
			if pos+4 > len(src) {
				return nil, ErrCorrupt
			}
			flags = le.Uint32(src[pos:])
			pos += 4
			flagCount = 32
		}
		flagCount--
		if flags&(1<<flagCount) == 0 {
			if pos >= len(src) {
				return nil, ErrCorrupt
			}
			out = append(out, src[pos])
			pos++
			continue
		}
		if pos+2 > len(src) {
			return nil, ErrCorrupt
		}
		token := int(le.Uint16(src[pos:]))
		pos += 2
		n, off := token%8, token/8+1
		if n == 7 {
			if halfByte < 0 {
				if pos >= len(src) {
					return nil, ErrCorrupt
				}
				n = int(src[pos] % 16)
				halfByte = pos
				pos++
			} else {
				n = int(src[halfByte] / 16)
				halfByte = -1
			}
			if n == 15 {
				if pos >= len(src) {
					return nil, ErrCorrupt
				}
				n = int(src[pos])
				pos++
				if n == 255 {
					if pos+2 > len(src) {
						return nil, ErrCorrupt
					}
					n = int(le.Uint16(src[pos:]))
					pos += 2
					if n == 0 {
						if pos+4 > len(src) {
							return nil, ErrCorrupt
						}
						n = int(le.Uint32(src[pos:]))
						pos += 4
					}
					if n < 15+7 {
						return nil, ErrCorrupt
					}
					n -= 15 + 7
				}
				n += 15
			}
			n += 7
		}
		n += 3 // may wrap a 32-bit int; copyMatch refuses it
		var err error
		if out, err = copyMatch(out, off, n, size); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// copyMatch appends n bytes copied from off bytes back, byte by byte so
// overlapping matches repeat, refusing to grow past size.
func copyMatch(out []byte, off, n, size int) ([]byte, error) {
	if n < 0 || off > len(out) || n > size-len(out) {
		return nil, ErrCorrupt
	}
	start := len(out) - off
	for k := 0; k < n; k++ {
		out = append(out, out[start+k])
	}
	return out, nil
}
