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

// Package ntlm implements the NTLMv2 authentication exchange of MS-NLMP for
// both ends of a connection. It produces the exported session key that SMB
// derives its signing and encryption keys from; it does not implement NTLM
// message signing or sealing, which SMB does not use.
package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // the NT hash is MD4 by definition
)

// Negotiate flags, MS-NLMP 2.2.2.5.
const (
	FlagUnicode                 uint32 = 0x00000001
	FlagOEM                     uint32 = 0x00000002
	FlagRequestTarget           uint32 = 0x00000004
	FlagSign                    uint32 = 0x00000010
	FlagSeal                    uint32 = 0x00000020
	FlagNTLM                    uint32 = 0x00000200
	FlagAnonymous               uint32 = 0x00000800
	FlagAlwaysSign              uint32 = 0x00008000
	FlagTargetTypeDomain        uint32 = 0x00010000
	FlagTargetTypeServer        uint32 = 0x00020000
	FlagExtendedSessionSecurity uint32 = 0x00080000
	FlagTargetInfo              uint32 = 0x00800000
	FlagVersion                 uint32 = 0x02000000
	Flag128                     uint32 = 0x20000000
	FlagKeyExch                 uint32 = 0x40000000
	Flag56                      uint32 = 0x80000000
)

// AV pair identifiers, MS-NLMP 2.2.2.1.
const (
	AvEOL             uint16 = 0
	AvNbComputerName  uint16 = 1
	AvNbDomainName    uint16 = 2
	AvDNSComputerName uint16 = 3
	AvDNSDomainName   uint16 = 4
	AvDNSTreeName     uint16 = 5
	AvFlags           uint16 = 6
	AvTimestamp       uint16 = 7
	AvSingleHost      uint16 = 8
	AvTargetName      uint16 = 9
	AvChannelBindings uint16 = 10
)

const avFlagMICPresent uint32 = 0x00000002

var signature = []byte("NTLMSSP\x00")

// version is the 8-byte VERSION structure: Windows 10.0 build 20348, NTLM
// revision 15. Servers only log it.
var version = []byte{10, 0, 0x7c, 0x4f, 0, 0, 0, 15}

// Errors.
var (
	ErrMalformed = errors.New("ntlm: malformed message")
	ErrAuth      = errors.New("ntlm: authentication failed")
)

var le = binary.LittleEndian

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		le.PutUint16(b[2*i:], c)
	}
	return b
}

func fromUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// NTHash returns NTOWFv1, the MD4 of the UTF-16LE password. Servers store
// this rather than the password.
func NTHash(password string) []byte {
	h := md4.New()
	h.Write(utf16le(password))
	return h.Sum(nil)
}

func hmacMD5(key []byte, data ...[]byte) []byte {
	h := hmac.New(md5.New, key)
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

// ntowfv2 is the NTLMv2 response key, MS-NLMP 3.3.2.
func ntowfv2(ntHash []byte, user, domain string) []byte {
	return hmacMD5(ntHash, utf16le(strings.ToUpper(user)+domain))
}

// field reads a security buffer descriptor (len, maxlen, offset) at off.
func field(msg []byte, off int) ([]byte, error) {
	if off+8 > len(msg) {
		return nil, ErrMalformed
	}
	n := int(le.Uint16(msg[off:]))
	o := int(le.Uint32(msg[off+4:]))
	if n == 0 {
		return nil, nil
	}
	if o+n > len(msg) || o < 0 {
		return nil, ErrMalformed
	}
	return msg[o : o+n], nil
}

// builder lays out fixed fields followed by a payload of variable fields.
type builder struct {
	fixed   []byte
	payload []byte
	base    int
}

func (b *builder) field(data []byte) {
	b.fixed = le.AppendUint16(b.fixed, uint16(len(data)))
	b.fixed = le.AppendUint16(b.fixed, uint16(len(data)))
	b.fixed = le.AppendUint32(b.fixed, uint32(b.base+len(b.payload)))
	b.payload = append(b.payload, data...)
}

func (b *builder) bytes() []byte { return append(b.fixed, b.payload...) }

// AvPair is one target-information entry.
type AvPair struct {
	ID    uint16
	Value []byte
}

// ParseAvPairs decodes an AV pair list up to MsvAvEOL.
func ParseAvPairs(b []byte) ([]AvPair, error) {
	var pairs []AvPair
	for {
		if len(b) < 4 {
			return nil, ErrMalformed
		}
		id, n := le.Uint16(b), int(le.Uint16(b[2:]))
		if id == AvEOL {
			return pairs, nil
		}
		if 4+n > len(b) {
			return nil, ErrMalformed
		}
		pairs = append(pairs, AvPair{ID: id, Value: b[4 : 4+n]})
		b = b[4+n:]
	}
}

// EncodeAvPairs encodes pairs followed by MsvAvEOL.
func EncodeAvPairs(pairs []AvPair) []byte {
	var b []byte
	for _, p := range pairs {
		b = le.AppendUint16(b, p.ID)
		b = le.AppendUint16(b, uint16(len(p.Value)))
		b = append(b, p.Value...)
	}
	return append(b, 0, 0, 0, 0)
}

func findAv(pairs []AvPair, id uint16) ([]byte, bool) {
	for _, p := range pairs {
		if p.ID == id {
			return p.Value, true
		}
	}
	return nil, false
}

// filetime converts t to a Windows FILETIME.
func filetime(t time.Time) uint64 {
	return uint64(t.UnixNano()/100) + 116444736000000000
}

func rc4Crypt(key, data []byte) []byte {
	c, _ := rc4.NewCipher(key) // only fails for keys outside 1..256 bytes
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

func isZero(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }
