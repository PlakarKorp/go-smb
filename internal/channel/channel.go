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

// Package channel holds what client and server share below the command
// layer: transport framing, signing, key derivation, encryption and the
// preauth integrity hash.
package channel

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/PlakarKorp/go-smb/internal/crypto"
	"github.com/PlakarKorp/go-smb/smb2"
)

// MaxFrame bounds what ReadFrame accepts: the 8 MiB max read/write payload
// we negotiate, plus headers, transforms and compound slack.
const MaxFrame = 8<<20 + 64<<10

// Errors.
var (
	ErrFrameTooLarge = errors.New("smb: frame too large")
	ErrBadSignature  = errors.New("smb: bad signature")
)

var le = binary.LittleEndian

// ReadFrame reads one Direct TCP transport frame, MS-SMB2 2.1.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, fmt.Errorf("smb: unexpected NetBIOS session message type 0x%02x", hdr[0])
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n > MaxFrame {
		return nil, ErrFrameTooLarge
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// AppendFrameHeader prefixes the 4-byte transport header for a payload of n
// bytes.
func AppendFrameHeader(b []byte, n int) []byte {
	return append(b, 0, byte(n>>16), byte(n>>8), byte(n))
}

// WriteFrame writes payload as one transport frame.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > 0xffffff {
		return ErrFrameTooLarge
	}
	_, err := w.Write(append(AppendFrameHeader(make([]byte, 0, 4+len(payload)), len(payload)), payload...))
	return err
}

// Preauth is a running SHA-512 preauth integrity hash, MS-SMB2 3.2.5.2.
type Preauth [64]byte

// Update folds msg into the hash.
func (p *Preauth) Update(msg []byte) {
	h := sha512.New()
	h.Write(p[:])
	h.Write(msg)
	copy(p[:], h.Sum(nil))
}

// Signer signs and verifies messages for one session or channel.
type Signer struct {
	Algorithm uint16 // smb2.HMACSHA256, smb2.AESCMAC or smb2.AESGMAC.
	Key       []byte
}

func (s *Signer) compute(msg []byte) ([]byte, error) {
	switch s.Algorithm {
	case smb2.HMACSHA256:
		return crypto.HMACSHA256(s.Key, msg), nil
	case smb2.AESCMAC:
		return crypto.CMAC(s.Key, msg)
	case smb2.AESGMAC:
		var nonce [12]byte
		copy(nonce[:8], msg[24:32])
		var high uint32
		if smb2.Command(le.Uint16(msg[12:])) == smb2.Cancel {
			high |= 0x2
		}
		if le.Uint32(msg[16:])&smb2.FlagServerToRedir != 0 {
			high |= 0x1
		}
		le.PutUint32(nonce[8:], high)
		return crypto.GMAC(s.Key, nonce[:], msg)
	}
	return nil, fmt.Errorf("smb: unknown signing algorithm %d", s.Algorithm)
}

// Sign sets the SIGNED flag and the signature of msg in place.
func (s *Signer) Sign(msg []byte) error {
	le.PutUint32(msg[16:], le.Uint32(msg[16:])|smb2.FlagSigned)
	clear(msg[48:64])
	sig, err := s.compute(msg)
	if err != nil {
		return err
	}
	copy(msg[48:64], sig)
	return nil
}

// Verify checks the signature of msg without modifying it.
func (s *Signer) Verify(msg []byte) error {
	tmp := append([]byte(nil), msg...)
	clear(tmp[48:64])
	sig, err := s.compute(tmp)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(sig[:16], msg[48:64]) != 1 {
		return ErrBadSignature
	}
	return nil
}

// Keys holds what a session derives from its session key.
type Keys struct {
	Signing     []byte
	Encryption  []byte // Client-to-server.
	Decryption  []byte // Server-to-client.
	Application []byte
}

// SessionKey truncates or pads a GSS session key to the 16 bytes SMB uses.
func SessionKey(full []byte) []byte {
	k := make([]byte, 16)
	copy(k, full)
	return k
}

// DeriveKeys derives the session keys, MS-SMB2 3.2.5.3.1. full is the GSS
// session key untruncated; preauth is the session's preauth hash for 3.1.1.
func DeriveKeys(dialect smb2.Dialect, full []byte, cipherID uint16, preauth []byte) Keys {
	sk := SessionKey(full)
	switch {
	case dialect < smb2.SMB300:
		return Keys{Signing: sk}
	case dialect < smb2.SMB311:
		return Keys{
			Signing:     crypto.KDF(sk, []byte("SMB2AESCMAC\x00"), []byte("SmbSign\x00"), 128),
			Encryption:  crypto.KDF(sk, []byte("SMB2AESCCM\x00"), []byte("ServerIn \x00"), 128),
			Decryption:  crypto.KDF(sk, []byte("SMB2AESCCM\x00"), []byte("ServerOut\x00"), 128),
			Application: crypto.KDF(sk, []byte("SMB2APP\x00"), []byte("SmbRpc\x00"), 128),
		}
	}
	bits, ek := 128, sk
	if cipherID == smb2.AES256CCM || cipherID == smb2.AES256GCM {
		bits, ek = 256, full
		if len(ek) < 32 {
			ek = append(append([]byte(nil), full...), make([]byte, 32-len(full))...)
		}
	}
	return Keys{
		Signing:     crypto.KDF(sk, []byte("SMBSigningKey\x00"), preauth, 128),
		Encryption:  crypto.KDF(ek, []byte("SMBC2SCipherKey\x00"), preauth, bits),
		Decryption:  crypto.KDF(ek, []byte("SMBS2CCipherKey\x00"), preauth, bits),
		Application: crypto.KDF(sk, []byte("SMBAppKey\x00"), preauth, 128),
	}
}

// ChannelSigningKey derives the signing key of a bound channel, MS-SMB2
// 3.2.5.3.1: same derivation, from the channel's own preauth hash.
func ChannelSigningKey(dialect smb2.Dialect, full, preauth []byte) []byte {
	return DeriveKeys(dialect, full, 0, preauth).Signing
}

// Cipher seals and opens encrypted messages in one direction.
type Cipher struct {
	aead  cipher.AEAD
	nonce int
	id    uint16
}

// NewCipher returns a Cipher for cipherID (0 in SMB 3.0/3.0.2 means CCM).
func NewCipher(cipherID uint16, key []byte) (*Cipher, error) {
	var a cipher.AEAD
	var err error
	switch cipherID {
	case smb2.AES128CCM, smb2.AES256CCM:
		a, err = crypto.NewCCM(key)
	case smb2.AES128GCM, smb2.AES256GCM:
		a, err = crypto.NewGCM(key)
	default:
		return nil, fmt.Errorf("smb: unknown cipher %d", cipherID)
	}
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: a, nonce: a.NonceSize(), id: cipherID}, nil
}

// Seal wraps msg, a whole (possibly compounded) payload, in a transform.
func (c *Cipher) Seal(sessionID uint64, msg []byte) []byte {
	th := &smb2.TransformHeader{OriginalMessageSize: uint32(len(msg)), Flags: 1, SessionID: sessionID}
	_, _ = rand.Read(th.Nonce[:c.nonce]) // crypto/rand.Read never fails
	hdr := th.Encode()
	sealed := c.aead.Seal(nil, th.Nonce[:c.nonce], msg, hdr[20:])
	n := len(sealed) - 16
	copy(hdr[4:20], sealed[n:])
	return append(hdr, sealed[:n]...)
}

// Open decrypts a transform frame and returns its payload.
func (c *Cipher) Open(frame []byte) ([]byte, error) {
	th, err := smb2.DecodeTransformHeader(frame)
	if err != nil {
		return nil, err
	}
	ct := append(append([]byte(nil), frame[smb2.TransformHeaderSize:]...), th.Signature[:]...)
	plain, err := c.aead.Open(nil, th.Nonce[:c.nonce], ct, frame[20:smb2.TransformHeaderSize])
	if err != nil {
		return nil, err
	}
	if len(plain) != int(th.OriginalMessageSize) {
		return nil, smb2.ErrMalformed
	}
	return plain, nil
}

// TransformSessionID returns the session ID of a transform frame.
func TransformSessionID(frame []byte) (uint64, error) {
	th, err := smb2.DecodeTransformHeader(frame)
	if err != nil {
		return 0, err
	}
	return th.SessionID, nil
}
