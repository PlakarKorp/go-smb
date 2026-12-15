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

package ntlm

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
)

const (
	clientSignMagic = "session key to client-to-server signing key magic constant\x00"
	serverSignMagic = "session key to server-to-client signing key magic constant\x00"
	clientSealMagic = "session key to client-to-server sealing key magic constant\x00"
	serverSealMagic = "session key to server-to-client sealing key magic constant\x00"
)

// signer computes NTLMv2 message signatures with extended session security,
// MS-NLMP 3.4.4.2. SPNEGO uses them for mechListMIC.
type signer struct {
	key  []byte
	seal *rc4.Cipher
	seq  uint32
}

func newSigner(session []byte, signMagic, sealMagic string, keyExch bool) *signer {
	s := &signer{key: md5Sum(session, signMagic)}
	if keyExch {
		s.seal, _ = rc4.NewCipher(md5Sum(session, sealMagic)) // 16-byte key never fails
	}
	return s
}

func md5Sum(key []byte, magic string) []byte {
	h := md5.New()
	h.Write(key)
	h.Write([]byte(magic))
	return h.Sum(nil)
}

func (s *signer) sign(msg []byte) []byte {
	seq := le.AppendUint32(nil, s.seq)
	s.seq++
	sum := hmacMD5(s.key, seq, msg)[:8]
	if s.seal != nil {
		s.seal.XORKeyStream(sum, sum)
	}
	out := le.AppendUint32(nil, 1)
	out = append(out, sum...)
	return append(out, seq...)
}

// micPair holds both directions' signers for one authenticated context.
type micPair struct {
	out, in *signer
}

func newMICPair(session []byte, flags uint32, initiator bool) *micPair {
	kx := flags&FlagKeyExch != 0
	c := newSigner(session, clientSignMagic, clientSealMagic, kx)
	s := newSigner(session, serverSignMagic, serverSealMagic, kx)
	if initiator {
		return &micPair{out: c, in: s}
	}
	return &micPair{out: s, in: c}
}

func (p *micPair) sign(msg []byte) []byte {
	if p == nil {
		return nil
	}
	return p.out.sign(msg)
}

// verify reports whether mic is valid. Without keys (anonymous) there is
// nothing to check against, so only an absent MIC is valid.
func (p *micPair) verify(msg, mic []byte) bool {
	if p == nil {
		return len(mic) == 0
	}
	return hmac.Equal(p.in.sign(msg), mic)
}

// MIC returns the GSS_GetMIC token for msg. Authenticate must have succeeded.
func (c *Client) MIC(msg []byte) []byte { return c.mics.sign(msg) }

// VerifyMIC checks a GSS_GetMIC token from the server.
func (c *Client) VerifyMIC(msg, mic []byte) bool { return c.mics.verify(msg, mic) }

// MIC returns the GSS_GetMIC token for msg. Verify must have succeeded.
func (s *Server) MIC(msg []byte) []byte { return s.mics.sign(msg) }

// VerifyMIC checks a GSS_GetMIC token from the client.
func (s *Server) VerifyMIC(msg, mic []byte) bool { return s.mics.verify(msg, mic) }
