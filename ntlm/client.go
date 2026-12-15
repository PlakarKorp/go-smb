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
	"crypto/rand"
	"time"
)

// Client runs the initiator side: Negotiate, then Authenticate once the
// server's Challenge arrives.
type Client struct {
	User        string
	Password    string
	Hash        []byte // NT hash, used instead of Password when set.
	Domain      string
	Workstation string
	// TargetSPN is sent as MsvAvTargetName, e.g. "cifs/server".
	TargetSPN string
	// Anonymous selects anonymous authentication; credentials are ignored.
	Anonymous bool

	// For tests: fixed time and randomness.
	now  func() time.Time
	rand func([]byte)

	negotiate  []byte
	sessionKey []byte
	mics       *micPair
}

func (c *Client) random(b []byte) {
	if c.rand != nil {
		c.rand(b)
		return
	}
	_, _ = rand.Read(b) // crypto/rand.Read never fails
}

// Negotiate returns the NEGOTIATE_MESSAGE.
func (c *Client) Negotiate() []byte {
	flags := FlagUnicode | FlagRequestTarget | FlagSign | FlagNTLM |
		FlagAlwaysSign | FlagExtendedSessionSecurity | FlagTargetInfo |
		FlagVersion | Flag128 | FlagKeyExch | Flag56
	if c.Anonymous {
		flags |= FlagAnonymous
	}
	b := append([]byte(nil), signature...)
	b = le.AppendUint32(b, 1)
	b = le.AppendUint32(b, flags)
	b = append(b, make([]byte, 16)...) // empty domain and workstation fields
	b = append(b, version...)
	c.negotiate = b
	return b
}

// Challenge is the decoded CHALLENGE_MESSAGE.
type Challenge struct {
	Flags      uint32
	Challenge  [8]byte
	TargetName string
	TargetInfo []byte
}

// ParseChallenge decodes a CHALLENGE_MESSAGE.
func ParseChallenge(msg []byte) (*Challenge, error) {
	if len(msg) < 48 || string(msg[:8]) != string(signature) || le.Uint32(msg[8:]) != 2 {
		return nil, ErrMalformed
	}
	name, err := field(msg, 12)
	if err != nil {
		return nil, err
	}
	info, err := field(msg, 40)
	if err != nil {
		return nil, err
	}
	ch := &Challenge{Flags: le.Uint32(msg[20:]), TargetName: fromUTF16(name), TargetInfo: info}
	copy(ch.Challenge[:], msg[24:32])
	return ch, nil
}

// Authenticate consumes the server's CHALLENGE_MESSAGE and returns the
// AUTHENTICATE_MESSAGE.
func (c *Client) Authenticate(challenge []byte) ([]byte, error) {
	ch, err := ParseChallenge(challenge)
	if err != nil {
		return nil, err
	}
	flags := ch.Flags &^ (FlagOEM | FlagTargetTypeDomain | FlagTargetTypeServer)
	if c.Anonymous {
		c.sessionKey, c.mics = nil, nil
		return c.authenticateAnon(flags&^FlagKeyExch | FlagAnonymous), nil
	}
	pairs, err := ParseAvPairs(ch.TargetInfo)
	if err != nil {
		return nil, err
	}

	now := time.Now
	if c.now != nil {
		now = c.now
	}
	ts, hasTS := findAv(pairs, AvTimestamp)
	if !hasTS {
		ts = le.AppendUint64(nil, filetime(now()))
	}
	pairs = c.clientPairs(pairs)

	var cc [8]byte
	c.random(cc[:])
	temp := []byte{1, 1, 0, 0, 0, 0, 0, 0}
	temp = append(temp, ts...)
	temp = append(temp, cc[:]...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, EncodeAvPairs(pairs)...)
	temp = append(temp, 0, 0, 0, 0)

	hash := c.Hash
	if hash == nil {
		hash = NTHash(c.Password)
	}
	key := ntowfv2(hash, c.User, c.Domain)
	proof := hmacMD5(key, ch.Challenge[:], temp)
	nt := append(proof, temp...)
	lm := make([]byte, 24)
	if !hasTS {
		lm = append(hmacMD5(key, ch.Challenge[:], cc[:]), cc[:]...)
	}
	base := hmacMD5(key, proof)

	exported, encKey := base, []byte(nil)
	if flags&FlagKeyExch != 0 {
		exported = make([]byte, 16)
		c.random(exported)
		encKey = rc4Crypt(base, exported)
	}
	c.sessionKey = exported
	c.mics = newMICPair(exported, flags, true)

	msg := c.authenticate(flags, lm, nt, encKey)
	mic := hmacMD5(exported, c.negotiate, challenge, msg)
	copy(msg[72:88], mic)
	return msg, nil
}

// clientPairs adds what the client asserts to the server's target info: the
// MIC flag, the target SPN and empty channel bindings.
func (c *Client) clientPairs(server []AvPair) []AvPair {
	var pairs []AvPair
	for _, p := range server {
		if p.ID != AvFlags && p.ID != AvTargetName && p.ID != AvChannelBindings {
			pairs = append(pairs, p)
		}
	}
	pairs = append(pairs, AvPair{ID: AvFlags, Value: le.AppendUint32(nil, avFlagMICPresent)})
	pairs = append(pairs, AvPair{ID: AvChannelBindings, Value: make([]byte, 16)})
	if c.TargetSPN != "" {
		pairs = append(pairs, AvPair{ID: AvTargetName, Value: utf16le(c.TargetSPN)})
	}
	return pairs
}

func (c *Client) authenticate(flags uint32, lm, nt, encKey []byte) []byte {
	b := &builder{base: 88}
	b.fixed = append(b.fixed, signature...)
	b.fixed = le.AppendUint32(b.fixed, 3)
	b.field(lm)
	b.field(nt)
	b.field(utf16le(c.Domain))
	b.field(utf16le(c.User))
	b.field(utf16le(c.Workstation))
	b.field(encKey)
	b.fixed = le.AppendUint32(b.fixed, flags)
	b.fixed = append(b.fixed, version...)
	b.fixed = append(b.fixed, make([]byte, 16)...)
	return b.bytes()
}

func (c *Client) authenticateAnon(flags uint32) []byte {
	b := &builder{base: 88}
	b.fixed = append(b.fixed, signature...)
	b.fixed = le.AppendUint32(b.fixed, 3)
	b.field([]byte{0})
	b.field(nil)
	b.field(nil)
	b.field(nil)
	b.field(utf16le(c.Workstation))
	b.field(nil)
	b.fixed = le.AppendUint32(b.fixed, flags)
	b.fixed = append(b.fixed, version...)
	b.fixed = append(b.fixed, make([]byte, 16)...)
	return b.bytes()
}

// SessionKey returns the exported session key once Authenticate succeeded.
// It is nil for anonymous authentication.
func (c *Client) SessionKey() []byte { return c.sessionKey }
