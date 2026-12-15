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

import (
	"container/heap"
	"sort"
)

const (
	huffBlock   = 65536
	huffSymbols = 512
	huffMaxLen  = 15
	huffEOF     = 256
)

// HuffmanCompress implements LZ77+Huffman compression, MS-XCA 2.1.
func HuffmanCompress(src []byte) []byte {
	m := newMatcher(src, huffBlock-1)
	var out []byte
	for start := 0; start < len(src) || start == 0; start += huffBlock {
		end := min(start+huffBlock, len(src))
		syms := huffTokens(m, src, start, end)
		if end == len(src) {
			syms = append(syms, huffToken{sym: huffEOF})
		}
		out = huffEncodeBlock(out, syms)
		if end == len(src) {
			break
		}
	}
	return out
}

type huffToken struct {
	sym     int
	offBits int
	off     int // offset minus its leading bit
	length  int // extended length beyond 15, or -1
}

// huffTokens turns src[start:end] into literal and match symbols. Matches
// never cross the block end.
func huffTokens(m *matcher, src []byte, start, end int) []huffToken {
	var syms []huffToken
	for i := start; i < end; {
		off, n := m.find(i, huffBlock-1, end-i)
		if n == 0 {
			syms = append(syms, huffToken{sym: int(src[i]), length: -1})
			m.insert(i)
			i++
			continue
		}
		for k := 0; k < n; k++ {
			m.insert(i + k)
		}
		i += n
		bits := 0
		for off>>(bits+1) != 0 {
			bits++
		}
		t := huffToken{offBits: bits, off: off - 1<<bits, length: -1}
		l := n - 3
		if l >= 15 {
			t.length = l - 15
			l = 15
		}
		t.sym = 256 + bits<<4 | l
		syms = append(syms, t)
	}
	return syms
}

// bitWriter writes the interleaved 16-bit words of MS-XCA 2.1.4.
type bitWriter struct {
	out   []byte
	slot1 int
	slot2 int
	acc   uint32
	free  int
}

func newBitWriter(out []byte) *bitWriter {
	w := &bitWriter{out: out, free: 16}
	w.slot1 = len(w.out)
	w.slot2 = len(w.out) + 2
	w.out = append(w.out, 0, 0, 0, 0)
	return w
}

func (w *bitWriter) bits(n int, v uint32) {
	if n == 0 {
		return
	}
	if w.free >= n {
		w.free -= n
		w.acc = w.acc<<n | v
		return
	}
	w.acc = w.acc<<w.free | v>>(n-w.free)
	n -= w.free
	le.PutUint16(w.out[w.slot1:], uint16(w.acc))
	w.slot1, w.slot2 = w.slot2, len(w.out)
	w.out = append(w.out, 0, 0)
	w.free = 16 - n
	w.acc = v & (1<<n - 1)
}

func (w *bitWriter) flush() []byte {
	le.PutUint16(w.out[w.slot1:], uint16(w.acc<<w.free))
	le.PutUint16(w.out[w.slot2:], 0)
	return w.out
}

func huffEncodeBlock(out []byte, syms []huffToken) []byte {
	var freq [huffSymbols]int
	for _, t := range syms {
		freq[t.sym]++
	}
	lens := huffLengths(freq[:])
	codes := huffCodes(lens)
	var table [256]byte
	for i := 0; i < huffSymbols; i += 2 {
		table[i/2] = lens[i] | lens[i+1]<<4
	}
	out = append(out, table[:]...)
	w := newBitWriter(out)
	for _, t := range syms {
		w.bits(int(lens[t.sym]), uint32(codes[t.sym]))
		if t.sym < 256 {
			continue
		}
		if t.length >= 0 {
			if t.length < 255 {
				w.out = append(w.out, byte(t.length))
			} else {
				w.out = append(w.out, 255)
				w.out = le.AppendUint16(w.out, uint16(t.length+15))
			}
		}
		w.bits(t.offBits, uint32(t.off))
	}
	return w.flush()
}

type huffNode struct {
	freq  int
	sym   int
	left  *huffNode
	right *huffNode
}

type huffHeap []*huffNode

func (h huffHeap) Len() int { return len(h) }
func (h huffHeap) Less(i, j int) bool {
	if h[i].freq != h[j].freq {
		return h[i].freq < h[j].freq
	}
	return h[i].sym < h[j].sym
}
func (h huffHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *huffHeap) Push(x any)   { *h = append(*h, x.(*huffNode)) }
func (h *huffHeap) Pop() any {
	old := *h
	n := old[len(old)-1]
	*h = old[:len(old)-1]
	return n
}

// huffLengths builds code lengths limited to 15 bits, halving frequencies
// until the tree is shallow enough. A lone symbol gets length 1.
func huffLengths(freq []int) []byte {
	f := append([]int(nil), freq...)
	for {
		lens := make([]byte, len(f))
		h := &huffHeap{}
		for s, n := range f {
			if n > 0 {
				*h = append(*h, &huffNode{freq: n, sym: s})
			}
		}
		if h.Len() == 1 {
			lens[(*h)[0].sym] = 1
			return lens
		}
		heap.Init(h)
		next := huffSymbols
		for h.Len() > 1 {
			a, b := heap.Pop(h).(*huffNode), heap.Pop(h).(*huffNode)
			heap.Push(h, &huffNode{freq: a.freq + b.freq, sym: next, left: a, right: b})
			next++
		}
		deep := false
		var walk func(n *huffNode, d int)
		walk = func(n *huffNode, d int) {
			if n.left == nil {
				lens[n.sym] = byte(d)
				deep = deep || d > huffMaxLen
				return
			}
			walk(n.left, d+1)
			walk(n.right, d+1)
		}
		walk(heap.Pop(h).(*huffNode), 0)
		if !deep {
			return lens
		}
		for s := range f {
			if f[s] > 0 {
				f[s] = (f[s] + 1) / 2
			}
		}
	}
}

// huffCodes assigns canonical codes: by length, then by symbol.
func huffCodes(lens []byte) []uint16 {
	order := make([]int, 0, len(lens))
	for s, l := range lens {
		if l > 0 {
			order = append(order, s)
		}
	}
	sort.Slice(order, func(i, j int) bool {
		if lens[order[i]] != lens[order[j]] {
			return lens[order[i]] < lens[order[j]]
		}
		return order[i] < order[j]
	})
	codes := make([]uint16, len(lens))
	code, prev := 0, 0
	for _, s := range order {
		code <<= int(lens[s]) - prev
		prev = int(lens[s])
		codes[s] = uint16(code)
		code++
	}
	return codes
}

// huffDecodeTable maps every 15-bit prefix to its symbol.
func huffDecodeTable(lens []byte) ([]uint16, error) {
	table := make([]uint16, 1<<huffMaxLen)
	codes := huffCodes(lens)
	filled := 0
	for s, l := range lens {
		if l == 0 {
			continue
		}
		lo := int(codes[s]) << (huffMaxLen - int(l))
		hi := lo + 1<<(huffMaxLen-int(l))
		if hi > len(table) {
			return nil, ErrCorrupt
		}
		for i := lo; i < hi; i++ {
			table[i] = uint16(s)
		}
		filled += hi - lo
	}
	if filled == 0 {
		return nil, ErrCorrupt
	}
	return table, nil
}

// HuffmanDecompress implements LZ77+Huffman decompression, MS-XCA 2.2.
func HuffmanDecompress(src []byte, size int) ([]byte, error) {
	out := make([]byte, 0, size)
	pos := 0
	for len(out) < size {
		if pos+260 > len(src) {
			return nil, ErrCorrupt
		}
		lens := make([]byte, huffSymbols)
		for i := 0; i < 256; i++ {
			lens[2*i], lens[2*i+1] = src[pos+i]&15, src[pos+i]>>4
		}
		table, err := huffDecodeTable(lens)
		if err != nil {
			return nil, err
		}
		pos += 256
		next := uint32(le.Uint16(src[pos:]))<<16 | uint32(le.Uint16(src[pos+2:]))
		pos += 4
		extra := 16
		read16 := func() uint32 {
			if pos+2 > len(src) {
				pos += 2 // reading past the end yields zeros
				return 0
			}
			v := uint32(le.Uint16(src[pos:]))
			pos += 2
			return v
		}
		consume := func(n int) {
			next <<= n
			extra -= n
			if extra < 0 {
				next |= read16() << -extra
				extra += 16
			}
		}
		blockEnd := min(len(out)+huffBlock, size)
		for len(out) < blockEnd {
			sym := int(table[next>>(32-huffMaxLen)])
			consume(int(lens[sym]))
			if sym < 256 {
				out = append(out, byte(sym))
				continue
			}
			sym -= 256
			n, bits := sym&15, sym>>4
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
					if n < 15 {
						return nil, ErrCorrupt
					}
					n -= 15
				}
				n += 15
			}
			n += 3
			off := 1 << bits
			if bits > 0 {
				off |= int(next >> (32 - bits))
				consume(bits)
			}
			if out, err = copyMatch(out, off, n, size); err != nil {
				return nil, err
			}
		}
		if pos > len(src)+4 {
			return nil, ErrCorrupt
		}
	}
	return out, nil
}
