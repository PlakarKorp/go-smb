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

// Package crypto implements the SMB2/3 signing, key derivation and
// encryption primitives the standard library lacks: AES-CMAC (RFC 4493),
// AES-CCM (RFC 3610) and the SP800-108 counter-mode KDF.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

// ErrAuth is returned when a message fails authentication.
var ErrAuth = errors.New("message authentication failed")

// CMAC computes AES-CMAC of msg under key (16 or 32 bytes).
func CMAC(key, msg []byte) ([]byte, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	var l, k1, k2 [16]byte
	c.Encrypt(l[:], l[:])
	shiftXor(k1[:], l[:])
	shiftXor(k2[:], k1[:])

	n := (len(msg) + 15) / 16
	last := make([]byte, 16)
	if n > 0 && len(msg)%16 == 0 {
		subtle.XORBytes(last, msg[(n-1)*16:], k1[:])
	} else {
		if n == 0 {
			n = 1
		}
		rest := msg[(n-1)*16:]
		copy(last, rest)
		last[len(rest)] = 0x80
		subtle.XORBytes(last, last, k2[:])
	}
	x := make([]byte, 16)
	for i := 0; i < n-1; i++ {
		subtle.XORBytes(x, x, msg[i*16:(i+1)*16])
		c.Encrypt(x, x)
	}
	subtle.XORBytes(x, x, last)
	c.Encrypt(x, x)
	return x, nil
}

// shiftXor sets dst to src<<1, xored with Rb when the top bit was set.
func shiftXor(dst, src []byte) {
	carry := src[0] >> 7
	for i := 0; i < 15; i++ {
		dst[i] = src[i]<<1 | src[i+1]>>7
	}
	dst[15] = src[15] << 1
	dst[15] ^= 0x87 * carry
}

// KDF is the SP800-108 counter-mode KDF with HMAC-SHA256 that MS-SMB2 3.1.4.2
// specifies, producing bits/8 bytes. The context and label are used as given:
// callers include the terminating NUL when the spec calls for one.
func KDF(key, label, context []byte, bits int) []byte {
	var out []byte
	var buf [4]byte
	for i := uint32(1); len(out) < bits/8; i++ {
		h := hmac.New(sha256.New, key)
		binary.BigEndian.PutUint32(buf[:], i)
		h.Write(buf[:])
		h.Write(label)
		h.Write([]byte{0})
		h.Write(context)
		binary.BigEndian.PutUint32(buf[:], uint32(bits))
		h.Write(buf[:])
		out = h.Sum(out)
	}
	return out[:bits/8]
}

// ccm is AES-CCM with a 16-byte tag, as SMB 3 uses it (11-byte nonce, so L=4).
type ccm struct {
	b     cipher.Block
	nonce int
	tag   int
}

// NewCCM returns an AEAD for AES-CCM with an 11-byte nonce and 16-byte tag.
func NewCCM(key []byte) (cipher.AEAD, error) {
	return newCCM(key, 11, 16)
}

func newCCM(key []byte, nonce, tag int) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &ccm{b: b, nonce: nonce, tag: tag}, nil
}

func (c *ccm) NonceSize() int { return c.nonce }
func (c *ccm) Overhead() int  { return c.tag }

func (c *ccm) lenL() int { return 15 - c.nonce }

func (c *ccm) mac(nonce, plaintext, aad []byte) []byte {
	var b0 [16]byte
	flags := byte(((c.tag-2)/2)<<3 | (c.lenL() - 1))
	if len(aad) > 0 {
		flags |= 0x40
	}
	b0[0] = flags
	copy(b0[1:], nonce)
	n := uint64(len(plaintext))
	for i := 15; i > c.nonce; i-- {
		b0[i] = byte(n)
		n >>= 8
	}
	x := make([]byte, 16)
	c.b.Encrypt(x, b0[:])
	block := func(p []byte) {
		var blk [16]byte
		copy(blk[:], p)
		subtle.XORBytes(x, x, blk[:])
		c.b.Encrypt(x, x)
	}
	if len(aad) > 0 {
		// SMB AADs are 32 bytes, well under the 0xFF00 two-byte limit.
		hdr := binary.BigEndian.AppendUint16(nil, uint16(len(aad)))
		a := append(hdr, aad...)
		for i := 0; i < len(a); i += 16 {
			block(a[i:min(i+16, len(a))])
		}
	}
	for i := 0; i < len(plaintext); i += 16 {
		block(plaintext[i:min(i+16, len(plaintext))])
	}
	return x
}

func (c *ccm) ctr(nonce []byte, counter uint32, dst, src []byte) {
	var a [16]byte
	a[0] = byte(c.lenL() - 1)
	copy(a[1:], nonce)
	ks := make([]byte, 16)
	for i := 0; i < len(src); i += 16 {
		ctr := counter
		for j := 15; j > c.nonce; j-- {
			a[j] = byte(ctr)
			ctr >>= 8
		}
		counter++
		c.b.Encrypt(ks, a[:])
		subtle.XORBytes(dst[i:min(i+16, len(src))], src[i:min(i+16, len(src))], ks)
	}
}

func (c *ccm) Seal(dst, nonce, plaintext, aad []byte) []byte {
	tag := c.mac(nonce, plaintext, aad)[:c.tag]
	out := make([]byte, len(plaintext)+c.tag)
	c.ctr(nonce, 1, out, plaintext)
	c.ctr(nonce, 0, out[len(plaintext):], tag)
	return append(dst, out...)
}

func (c *ccm) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < c.tag {
		return nil, ErrAuth
	}
	n := len(ciphertext) - c.tag
	plain := make([]byte, n)
	c.ctr(nonce, 1, plain, ciphertext[:n])
	tag := make([]byte, c.tag)
	c.ctr(nonce, 0, tag, ciphertext[n:])
	if subtle.ConstantTimeCompare(tag, c.mac(nonce, plain, aad)[:c.tag]) != 1 {
		return nil, ErrAuth
	}
	return append(dst, plain...), nil
}

// NewGCM returns an AEAD for AES-GCM with a 12-byte nonce.
func NewGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// GMAC computes AES-GMAC: GCM with an empty plaintext over msg as AAD.
func GMAC(key, nonce, msg []byte) ([]byte, error) {
	a, err := NewGCM(key)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nonce, nil, msg), nil
}

// HMACSHA256 returns the first 16 bytes of HMAC-SHA256.
func HMACSHA256(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)[:16]
}
