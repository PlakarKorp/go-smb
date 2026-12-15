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
	"crypto/rand"
	"strings"
	"time"
)

// Account is a user the server knows, with its NT hash.
type Account struct {
	User   string
	Domain string
	Hash   []byte
}

// Lookup returns the NT hash for user in domain, or false. Domain is what
// the client sent and may be empty or differ in case.
type Lookup func(user, domain string) ([]byte, bool)

// Server runs the acceptor side: Challenge on the client's Negotiate, then
// Verify on its Authenticate.
type Server struct {
	// NetBIOS and DNS names advertised in the target info.
	NbComputer, NbDomain, DNSComputer, DNSDomain string
	Lookup                                       Lookup
	// AllowAnonymous accepts the anonymous AUTHENTICATE_MESSAGE.
	AllowAnonymous bool
	// MaxClockSkew bounds how far the client's timestamp may be from ours.
	// Zero disables the check: the client echoes our own timestamp.
	MaxClockSkew time.Duration

	now  func() time.Time
	rand func([]byte)

	negotiate, challenge []byte
	serverChallenge      [8]byte
	flags                uint32
	mics                 *micPair
}

// Result is a successful authentication.
type Result struct {
	User, Domain, Workstation string
	Anonymous                 bool
	SessionKey                []byte
}

func (s *Server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Challenge consumes the NEGOTIATE_MESSAGE and returns the CHALLENGE_MESSAGE.
func (s *Server) Challenge(negotiate []byte) ([]byte, error) {
	if len(negotiate) < 16 || string(negotiate[:8]) != string(signature) || le.Uint32(negotiate[8:]) != 1 {
		return nil, ErrMalformed
	}
	s.negotiate = negotiate
	cf := le.Uint32(negotiate[12:])
	s.flags = FlagUnicode | FlagRequestTarget | FlagNTLM | FlagAlwaysSign |
		FlagExtendedSessionSecurity | FlagTargetInfo | FlagVersion | FlagTargetTypeServer
	s.flags |= cf & (FlagSign | FlagSeal | Flag128 | Flag56 | FlagKeyExch)
	if s.rand != nil {
		s.rand(s.serverChallenge[:])
	} else {
		_, _ = rand.Read(s.serverChallenge[:])
	}

	info := EncodeAvPairs([]AvPair{
		{AvNbDomainName, utf16le(s.NbDomain)},
		{AvNbComputerName, utf16le(s.NbComputer)},
		{AvDNSDomainName, utf16le(s.DNSDomain)},
		{AvDNSComputerName, utf16le(s.DNSComputer)},
		{AvTimestamp, le.AppendUint64(nil, filetime(s.clock()))},
	})
	b := &builder{base: 56}
	b.fixed = append(b.fixed, signature...)
	b.fixed = le.AppendUint32(b.fixed, 2)
	b.field(utf16le(s.NbDomain))
	b.fixed = le.AppendUint32(b.fixed, s.flags)
	b.fixed = append(b.fixed, s.serverChallenge[:]...)
	b.fixed = append(b.fixed, make([]byte, 8)...)
	b.field(info)
	b.fixed = append(b.fixed, version...)
	s.challenge = b.bytes()
	return s.challenge, nil
}

// Verify checks the AUTHENTICATE_MESSAGE.
func (s *Server) Verify(auth []byte) (*Result, error) {
	if len(auth) < 88 || string(auth[:8]) != string(signature) || le.Uint32(auth[8:]) != 3 {
		return nil, ErrMalformed
	}
	var f [6][]byte
	for i := range f {
		v, err := field(auth, 12+8*i)
		if err != nil {
			return nil, err
		}
		f[i] = v
	}
	lm, nt, domain, user, ws, encKey := f[0], f[1], fromUTF16(f[2]), fromUTF16(f[3]), fromUTF16(f[4]), f[5]
	flags := le.Uint32(auth[60:])

	if len(nt) == 0 && user == "" && (len(lm) == 0 || isZero(lm)) {
		if !s.AllowAnonymous {
			return nil, ErrAuth
		}
		// The anonymous base key is zero; the client may still
		// exchange a random one under it.
		key := make([]byte, 16)
		if flags&FlagKeyExch != 0 && s.flags&FlagKeyExch != 0 && len(encKey) == 16 {
			key = rc4Crypt(key, encKey)
		}
		return &Result{Workstation: ws, Anonymous: true, SessionKey: key}, nil
	}
	if len(nt) < 16+28 || s.Lookup == nil {
		return nil, ErrAuth
	}
	proof, temp := nt[:16], nt[16:]
	// A response that does not parse is malformed, not a wrong password.
	pairs, err := ParseAvPairs(temp[28:])
	if err != nil {
		return nil, err
	}
	hash, ok := s.Lookup(user, domain)
	if !ok {
		return nil, ErrAuth
	}
	var key []byte
	for _, d := range []string{domain, strings.ToUpper(domain), ""} {
		k := ntowfv2(hash, user, d)
		if hmac.Equal(hmacMD5(k, s.serverChallenge[:], temp), proof) {
			key = k
			break
		}
	}
	if key == nil {
		return nil, ErrAuth
	}
	if s.MaxClockSkew > 0 {
		ts := time.Unix(0, (int64(le.Uint64(temp[8:16]))-116444736000000000)*100)
		if d := s.clock().Sub(ts); d > s.MaxClockSkew || d < -s.MaxClockSkew {
			return nil, ErrAuth
		}
	}

	base := hmacMD5(key, proof)
	exported := base
	if flags&FlagKeyExch != 0 && s.flags&FlagKeyExch != 0 {
		if len(encKey) != 16 {
			return nil, ErrAuth
		}
		exported = rc4Crypt(base, encKey)
	}

	if v, ok := findAv(pairs, AvFlags); ok && len(v) == 4 && le.Uint32(v)&avFlagMICPresent != 0 {
		msg := append([]byte(nil), auth...)
		mic := append([]byte(nil), msg[72:88]...)
		clear(msg[72:88])
		if !hmac.Equal(hmacMD5(exported, s.negotiate, s.challenge, msg), mic) {
			return nil, ErrAuth
		}
	}
	s.mics = newMICPair(exported, flags&s.flags, false)
	return &Result{User: user, Domain: domain, Workstation: ws, SessionKey: exported}, nil
}
