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

// Package compress implements the MS-XCA algorithms SMB 3.1.1 uses (LZNT1,
// plain LZ77, LZ77+Huffman, Pattern_V1) and the SMB2 compression transform.
package compress

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/PlakarKorp/go-smb/smb2"
)

// MaxOriginalSize bounds decompressed output, against compression bombs.
const MaxOriginalSize = 16 << 20

// ErrCorrupt is returned for compressed data that does not decode.
var ErrCorrupt = errors.New("compress: corrupt data")

var le = binary.LittleEndian

// Compress compresses src with alg. It returns nil when alg is unknown.
func Compress(alg uint16, src []byte) []byte {
	switch alg {
	case smb2.CompressionLZNT1:
		return LZNT1Compress(src)
	case smb2.CompressionLZ77:
		return LZ77Compress(src)
	case smb2.CompressionLZ77Huff:
		return HuffmanCompress(src)
	}
	return nil
}

// Decompress decompresses src, produced by alg, into exactly size bytes.
func Decompress(alg uint16, src []byte, size int) ([]byte, error) {
	if size < 0 || size > MaxOriginalSize {
		return nil, ErrCorrupt
	}
	var out []byte
	var err error
	switch alg {
	case smb2.CompressionNone:
		out = src
	case smb2.CompressionLZNT1:
		out, err = LZNT1Decompress(src, size)
	case smb2.CompressionLZ77:
		out, err = LZ77Decompress(src, size)
	case smb2.CompressionLZ77Huff:
		out, err = HuffmanDecompress(src, size)
	case smb2.CompressionPatternV1:
		out, err = PatternDecode(src)
	default:
		return nil, fmt.Errorf("compress: unsupported algorithm %d", alg)
	}
	if err != nil {
		return nil, err
	}
	if len(out) != size {
		return nil, ErrCorrupt
	}
	return out, nil
}

// PatternDecode expands a Pattern_V1 payload, MS-SMB2 2.2.42.2.2.
func PatternDecode(src []byte) ([]byte, error) {
	if len(src) != 8 {
		return nil, ErrCorrupt
	}
	n := int(le.Uint32(src[4:]))
	if n < 0 || n > MaxOriginalSize {
		return nil, ErrCorrupt
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = src[0]
	}
	return out, nil
}

// PatternEncode returns the Pattern_V1 payload for n copies of b.
func PatternEncode(b byte, n int) []byte {
	return le.AppendUint32([]byte{b, 0, 0, 0}, uint32(n))
}

// Decode decodes a compression transform frame into the SMB2 message.
func Decode(frame []byte) ([]byte, error) {
	if len(frame) >= 8 && le.Uint32(frame[4:]) > MaxOriginalSize {
		return nil, ErrCorrupt
	}
	hdr, rest, chain, err := smb2.DecodeCompressionHeader(frame)
	if err != nil {
		return nil, err
	}
	if hdr != nil {
		if uint64(hdr.Offset) > uint64(len(rest)) {
			return nil, ErrCorrupt
		}
		data, err := Decompress(hdr.Algorithm, rest[hdr.Offset:], int(hdr.OriginalSize))
		if err != nil {
			return nil, err
		}
		return append(append([]byte(nil), rest[:hdr.Offset]...), data...), nil
	}
	total := int(le.Uint32(frame[4:]))
	var out []byte
	for _, p := range chain {
		size := len(p.Data)
		switch p.Algorithm {
		case smb2.CompressionNone, smb2.CompressionPatternV1:
			if p.Algorithm == smb2.CompressionPatternV1 && len(p.Data) == 8 {
				size = int(le.Uint32(p.Data[4:]))
			}
		default:
			size = int(p.OriginalSize)
		}
		if len(out)+size > total {
			return nil, ErrCorrupt
		}
		data, err := Decompress(p.Algorithm, p.Data, size)
		if err != nil {
			return nil, err
		}
		out = append(out, data...)
	}
	if len(out) != total {
		return nil, ErrCorrupt
	}
	return out, nil
}

// Encode compresses msg past its first skip bytes. With chained transforms
// it also turns long leading and trailing runs into Pattern_V1 payloads. It
// returns nil when compression would not make the message smaller.
func Encode(msg []byte, alg uint16, skip int, chained bool) []byte {
	if skip > len(msg) {
		skip = len(msg)
	}
	data := msg[skip:]
	if !chained {
		c := Compress(alg, data)
		if c == nil || 16+skip+len(c) >= len(msg) {
			return nil
		}
		h := (&smb2.CompressionHeader{OriginalSize: uint32(len(data)), Algorithm: alg, Offset: uint32(skip)}).Encode()
		return append(append(h, msg[:skip]...), c...)
	}

	var chain []smb2.ChainedPayload
	if skip > 0 {
		chain = append(chain, smb2.ChainedPayload{Algorithm: smb2.CompressionNone, Data: msg[:skip]})
	}
	lead := runLength(data, 0, 1)
	var trail int
	if lead < len(data) {
		trail = runLength(data, len(data)-1, -1)
	}
	const minRun = 32
	if lead >= minRun {
		chain = append(chain, smb2.ChainedPayload{Algorithm: smb2.CompressionPatternV1, Data: PatternEncode(data[0], lead)})
		data = data[lead:]
	}
	var tail []byte
	if trail >= minRun {
		tail = PatternEncode(data[len(data)-1], trail)
		data = data[:len(data)-trail]
	}
	if len(data) > 0 {
		if c := Compress(alg, data); c != nil && len(c) < len(data) {
			chain = append(chain, smb2.ChainedPayload{Algorithm: alg, Flags: smb2.CompressionFlagChainedHdr, OriginalSize: uint32(len(data)), Data: c})
		} else {
			chain = append(chain, smb2.ChainedPayload{Algorithm: smb2.CompressionNone, Data: data})
		}
	}
	if tail != nil {
		chain = append(chain, smb2.ChainedPayload{Algorithm: smb2.CompressionPatternV1, Data: tail})
	}
	for i := range chain {
		chain[i].Flags = smb2.CompressionFlagChainedHdr
	}
	out := smb2.EncodeChained(uint32(len(msg)), chain)
	if len(out) >= len(msg) {
		return nil
	}
	return out
}

func runLength(b []byte, start, step int) int {
	n := 0
	for i := start; i >= 0 && i < len(b) && b[i] == b[start]; i += step {
		n++
	}
	return n
}

// matcher finds LZ77 matches with hash chains over 3-byte prefixes.
type matcher struct {
	src    []byte
	head   []int32
	prev   []int32
	window int
	depth  int
}

func newMatcher(src []byte, window int) *matcher {
	m := &matcher{src: src, head: make([]int32, 1<<15), prev: make([]int32, len(src)), window: window, depth: 32}
	for i := range m.head {
		m.head[i] = -1
	}
	return m
}

func (m *matcher) hash(i int) int {
	return int((uint32(m.src[i])<<10 ^ uint32(m.src[i+1])<<5 ^ uint32(m.src[i+2])) & (1<<15 - 1))
}

// insert records position i.
func (m *matcher) insert(i int) {
	if i+3 > len(m.src) {
		return
	}
	h := m.hash(i)
	m.prev[i] = m.head[h]
	m.head[h] = int32(i)
}

// find returns the longest match at i with offset ≤ maxOff and length ≤ maxLen,
// before inserting i.
func (m *matcher) find(i, maxOff, maxLen int) (off, length int) {
	if i+3 > len(m.src) {
		return 0, 0
	}
	maxLen = min(maxLen, len(m.src)-i)
	for j, d := int(m.head[m.hash(i)]), 0; j >= 0 && i-j <= maxOff && d < m.depth; j, d = int(m.prev[j]), d+1 {
		n := 0
		for n < maxLen && m.src[j+n] == m.src[i+n] {
			n++
		}
		if n > length {
			off, length = i-j, n
			if n == maxLen {
				break
			}
		}
	}
	if length < 3 {
		return 0, 0
	}
	return off, length
}
