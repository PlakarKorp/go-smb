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
	"bytes"
	"math/rand/v2"
	"testing"

	"github.com/PlakarKorp/go-smb/smb2"
)

func corpus() map[string][]byte {
	r := rand.New(rand.NewPCG(1, 2))
	random := make([]byte, 200000)
	for i := range random {
		random[i] = byte(r.Uint32())
	}
	text := bytes.Repeat([]byte("the quick brown fox jumps over the lazy dog. "), 5000)
	mixed := append(append([]byte(nil), text[:70000]...), random[:70000]...)
	return map[string][]byte{
		"empty":  nil,
		"one":    {42},
		"zeros":  make([]byte, 300000),
		"text":   text,
		"random": random,
		"mixed":  mixed,
		"short":  []byte("abcabcabcabcabcabcabc"),
		"runs":   append(append([]byte("x"), make([]byte, 100)...), random[:300]...),
	}
}

func TestRoundTrip(t *testing.T) {
	algs := map[string]uint16{"lznt1": smb2.CompressionLZNT1, "lz77": smb2.CompressionLZ77, "huffman": smb2.CompressionLZ77Huff}
	for an, alg := range algs {
		for cn, data := range corpus() {
			t.Run(an+"/"+cn, func(t *testing.T) {
				c := Compress(alg, data)
				got, err := Decompress(alg, c, len(data))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, data) {
					t.Fatal("mismatch")
				}
				if cn == "text" && len(c) > len(data)/10 {
					t.Fatalf("poor ratio %d/%d", len(c), len(data))
				}
			})
		}
	}
}

func TestTransform(t *testing.T) {
	hdr := bytes.Repeat([]byte{1}, 80)
	body := append(make([]byte, 5000), bytes.Repeat([]byte("data block "), 2000)...)
	body = append(body, make([]byte, 4000)...)
	msg := append(hdr, body...)
	for _, chained := range []bool{false, true} {
		for _, alg := range []uint16{smb2.CompressionLZNT1, smb2.CompressionLZ77, smb2.CompressionLZ77Huff} {
			enc := Encode(msg, alg, 80, chained)
			if enc == nil || len(enc) >= len(msg) {
				t.Fatalf("alg %d chained %v did not compress", alg, chained)
			}
			got, err := Decode(enc)
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("alg %d chained %v: %v", alg, chained, err)
			}
		}
	}
	if Encode(corpus()["random"], smb2.CompressionLZ77, 0, false) != nil {
		t.Fatal("incompressible data compressed")
	}
}

// MS-XCA 3.2: "abc" repeated to 300 bytes compresses to a fixed stream.
func TestLZ77SpecExample(t *testing.T) {
	src := bytes.Repeat([]byte("abc"), 100)
	want := []byte{0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01}
	if got := LZ77Compress(src); !bytes.Equal(got, want) {
		t.Fatalf("got % x", got)
	}
	got, err := LZ77Decompress(want, 300)
	if err != nil || !bytes.Equal(got, src) {
		t.Fatal(err)
	}
}

func huffTable(lens map[int]byte) []byte {
	t := make([]byte, 256)
	for s, l := range lens {
		t[s/2] |= l << (4 * (s % 2))
	}
	return t
}

func cat(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

func TestDecompressCorrupt(t *testing.T) {
	// 'a' has code 0, the match symbol code 1, both one bit long.
	lit := func(match int) []byte { return huffTable(map[int]byte{'a': 1, match: 1}) }
	ones := []byte{0xff, 0xff, 0xff, 0xff}
	tests := []struct {
		name string
		alg  uint16
		src  []byte
		size int
	}{
		{"negative size", smb2.CompressionNone, nil, -1},
		{"size over limit", smb2.CompressionNone, nil, MaxOriginalSize + 1},
		{"unknown algorithm", 0x77, []byte("x"), 1},
		{"none size mismatch", smb2.CompressionNone, []byte("abc"), 2},
		{"pattern short", smb2.CompressionPatternV1, []byte{1, 0, 0, 0, 4}, 4},
		{"pattern over limit", smb2.CompressionPatternV1, PatternEncode(1, MaxOriginalSize+1), 4},
		{"pattern length past int32", smb2.CompressionPatternV1, []byte{1, 0, 0, 0, 0, 0, 0, 0x80}, 4},
		{"pattern size mismatch", smb2.CompressionPatternV1, PatternEncode(1, 3), 4},

		{"lz77 no flags", smb2.CompressionLZ77, nil, 1},
		{"lz77 literal missing", smb2.CompressionLZ77, []byte{0, 0, 0, 0}, 1},
		{"lz77 token missing", smb2.CompressionLZ77, cat(ones, []byte{0}), 1},
		{"lz77 nibble missing", smb2.CompressionLZ77, cat(ones, []byte{7, 0}), 20},
		{"lz77 length byte missing", smb2.CompressionLZ77, cat(ones, []byte{7, 0, 0x0f}), 40},
		{"lz77 length word missing", smb2.CompressionLZ77, cat(ones, []byte{7, 0, 0x0f, 0xff, 1}), 400},
		{"lz77 length dword missing", smb2.CompressionLZ77, cat(ones, []byte{7, 0, 0x0f, 0xff, 0, 0, 1, 2}), 400},
		{"lz77 length word too small", smb2.CompressionLZ77, cat(ones, []byte{7, 0, 0x0f, 0xff, 21, 0}), 400},
		{"lz77 offset before start", smb2.CompressionLZ77, cat(ones, []byte{0, 0}), 3},
		{"lz77 match past size", smb2.CompressionLZ77, cat([]byte{0, 0, 0, 0x40}, []byte{'a', 0, 0}), 2},
		{"lz77 match length past int32", smb2.CompressionLZ77, cat([]byte{0, 0, 0, 0x40}, []byte{'a', 7, 0, 0x0f, 0xff, 0, 0, 0xff, 0xff, 0xff, 0x7f, 'b'}), 2},

		{"lznt1 chunk past input", smb2.CompressionLZNT1, []byte{0x0f, 0xb0, 0, 0}, 4},
		{"lznt1 end marker early", smb2.CompressionLZNT1, []byte{0, 0}, 4},
		{"lznt1 raw chunk past size", smb2.CompressionLZNT1, []byte{0x02, 0x30, 'a', 'b', 'c'}, 2},
		{"lznt1 literal past size", smb2.CompressionLZNT1, []byte{0x03, 0xb0, 0, 'a', 'b', 'c'}, 2},
		{"lznt1 token truncated", smb2.CompressionLZNT1, []byte{0x01, 0xb0, 0x01, 0}, 4},
		{"lznt1 offset before chunk", smb2.CompressionLZNT1, []byte{0x02, 0xb0, 0x01, 0, 0}, 4},
		{"lznt1 match past size", smb2.CompressionLZNT1, []byte{0x03, 0xb0, 0x02, 'a', 0, 0}, 2},

		{"huffman short", smb2.CompressionLZ77Huff, make([]byte, 259), 1},
		{"huffman empty table", smb2.CompressionLZ77Huff, make([]byte, 260), 1},
		{"huffman oversubscribed table", smb2.CompressionLZ77Huff, cat(bytes.Repeat([]byte{0x11}, 256), make([]byte, 4)), 1},
		{"huffman length byte missing", smb2.CompressionLZ77Huff, cat(lit(256|15), []byte{0, 0x40, 0, 0}), 100},
		{"huffman length word missing", smb2.CompressionLZ77Huff, cat(lit(256|15), []byte{0, 0x40, 0, 0, 255, 1}), 1000},
		{"huffman length word too small", smb2.CompressionLZ77Huff, cat(lit(256|15), []byte{0, 0x40, 0, 0, 255, 14, 0}), 1000},
		{"huffman offset before start", smb2.CompressionLZ77Huff, cat(lit(256), []byte{0, 0x80, 0, 0}), 10},
		{"huffman input exhausted", smb2.CompressionLZ77Huff, cat(lit(256), make([]byte, 4)), 1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Decompress(tt.alg, tt.src, tt.size); err == nil {
				t.Fatalf("decoded %d bytes, want an error", len(got))
			}
		})
	}
}

func TestDecompressTruncated(t *testing.T) {
	data := corpus()["mixed"][69000:71000]
	for name, alg := range map[string]uint16{"lznt1": smb2.CompressionLZNT1, "lz77": smb2.CompressionLZ77, "huffman": smb2.CompressionLZ77Huff} {
		t.Run(name, func(t *testing.T) {
			c := Compress(alg, data)
			for n := range len(c) {
				got, err := Decompress(alg, c[:n], len(data))
				if err == nil && !bytes.Equal(got, data) {
					t.Fatalf("truncated to %d/%d: wrong data and no error", n, len(c))
				}
			}
		})
	}
}

func TestCompressUnknown(t *testing.T) {
	if got := Compress(smb2.CompressionPatternV1, []byte("abc")); got != nil {
		t.Fatalf("got %x", got)
	}
}

func TestPattern(t *testing.T) {
	enc := PatternEncode(0xab, 5)
	if !bytes.Equal(enc, []byte{0xab, 0, 0, 0, 5, 0, 0, 0}) {
		t.Fatalf("encoded % x", enc)
	}
	got, err := Decompress(smb2.CompressionPatternV1, enc, 5)
	if err != nil || !bytes.Equal(got, bytes.Repeat([]byte{0xab}, 5)) {
		t.Fatalf("got %x, %v", got, err)
	}
}

func TestDecodeCorrupt(t *testing.T) {
	unchained := func(h smb2.CompressionHeader, rest []byte) []byte { return append(h.Encode(), rest...) }
	chained := func(total uint32, chain ...smb2.ChainedPayload) []byte { return smb2.EncodeChained(total, chain) }
	none := func(b []byte) smb2.ChainedPayload {
		return smb2.ChainedPayload{Algorithm: smb2.CompressionNone, Flags: smb2.CompressionFlagChainedHdr, Data: b}
	}
	tests := []struct {
		name  string
		frame []byte
	}{
		{"bad magic", []byte("\xfeSMB not a compression transform")},
		{"truncated header", []byte("\xfcSMB\x01\x00")},
		{"size over limit", unchained(smb2.CompressionHeader{OriginalSize: MaxOriginalSize + 1, Algorithm: smb2.CompressionLZ77}, nil)},
		{"offset past end", unchained(smb2.CompressionHeader{OriginalSize: 4, Algorithm: smb2.CompressionLZ77, Offset: 10}, []byte("abc"))},
		{"offset past int32", unchained(smb2.CompressionHeader{OriginalSize: 4, Algorithm: smb2.CompressionLZ77, Offset: 1 << 31}, []byte("abc"))},
		{"bad payload", unchained(smb2.CompressionHeader{OriginalSize: 40, Algorithm: smb2.CompressionLZ77}, []byte{0, 0, 0, 0})},
		{"chain longer than total", chained(4, none([]byte("abcdefgh")))},
		{"chain shorter than total", chained(20, none([]byte("abcd")))},
		{"chain bad payload", chained(10, smb2.ChainedPayload{Algorithm: smb2.CompressionLZ77, Flags: smb2.CompressionFlagChainedHdr, OriginalSize: 10, Data: []byte{0, 0, 0, 0}})},
		{"chain bad pattern", chained(10, smb2.ChainedPayload{Algorithm: smb2.CompressionPatternV1, Flags: smb2.CompressionFlagChainedHdr, Data: []byte{1, 2, 3}})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Decode(tt.frame); err == nil {
				t.Fatalf("decoded %q, want an error", got)
			}
		})
	}
}

func TestEncodeEdges(t *testing.T) {
	random := corpus()["random"][:4000]
	tests := []struct {
		name    string
		msg     []byte
		skip    int
		chained bool
		want    bool
	}{
		{"skip past end", []byte("short message"), 100, false, false},
		{"skip past end chained", []byte("short message"), 100, true, false},
		{"incompressible chained", random, 64, true, false},
		{"pattern around raw", cat(make([]byte, 1000), random[:200], bytes.Repeat([]byte{7}, 1000)), 0, true, true},
		{"all one byte", make([]byte, 5000), 0, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enc := Encode(tt.msg, smb2.CompressionLZ77, tt.skip, tt.chained)
			if !tt.want {
				if enc != nil {
					t.Fatalf("got %d bytes for a %d-byte message, want nil", len(enc), len(tt.msg))
				}
				return
			}
			if enc == nil || len(enc) >= len(tt.msg) {
				t.Fatal("not compressed")
			}
			got, err := Decode(enc)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tt.msg) {
				t.Fatal("round trip mismatch")
			}
		})
	}
}
