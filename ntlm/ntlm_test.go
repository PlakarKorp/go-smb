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
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// MS-NLMP 4.2.4: NTLMv2 authentication test vectors.
func TestNLMPVectors(t *testing.T) {
	hash := NTHash("Password")
	if !bytes.Equal(hash, unhex("a4f49c406510bdcab6824ee7c30fd852")) {
		t.Fatalf("NTOWFv1 %x", hash)
	}
	key := ntowfv2(hash, "User", "Domain")
	if !bytes.Equal(key, unhex("0c868a403bfd7a93a3001ef22ef02e3f")) {
		t.Fatalf("NTOWFv2 %x", key)
	}
	info := EncodeAvPairs([]AvPair{{AvNbDomainName, utf16le("Domain")}, {AvNbComputerName, utf16le("Server")}})
	temp := unhex("0101000000000000 0000000000000000 aaaaaaaaaaaaaaaa 00000000")
	temp = append(append(temp, info...), 0, 0, 0, 0)
	proof := hmacMD5(key, unhex("0123456789abcdef"), temp)
	if !bytes.Equal(proof, unhex("68cd0ab851e51c96aabc927bebef6a1c")) {
		t.Fatalf("NTProofStr %x", proof)
	}
	if base := hmacMD5(key, proof); !bytes.Equal(base, unhex("8de40ccadbc14a82f15cb0ad0de95ca3")) {
		t.Fatalf("SessionBaseKey %x", base)
	}
	enc := rc4Crypt(unhex("8de40ccadbc14a82f15cb0ad0de95ca3"), bytes.Repeat([]byte{0x55}, 16))
	if !bytes.Equal(enc, unhex("c5dad2544fc9799094ce1ce90bc9d03e")) {
		t.Fatalf("EncryptedRandomSessionKey %x", enc)
	}
}

func fixed(b byte) func([]byte) {
	return func(p []byte) {
		for i := range p {
			p[i] = b
		}
	}
}

func newPair(lookup Lookup) (*Client, *Server) {
	now := func() time.Time { return time.Unix(1700000000, 0) }
	c := &Client{User: "alice", Password: "secret", Domain: "WORKGROUP", Workstation: "WS", TargetSPN: "cifs/srv", now: now, rand: fixed(0xaa)}
	s := &Server{NbComputer: "SRV", NbDomain: "WORKGROUP", DNSComputer: "srv.local", DNSDomain: "local", Lookup: lookup, now: now, rand: fixed(0x11)}
	return c, s
}

func aliceLookup(user, domain string) ([]byte, bool) {
	if strings.EqualFold(user, "alice") {
		return NTHash("secret"), true
	}
	return nil, false
}

func run(t *testing.T, c *Client, s *Server) (*Result, error) {
	t.Helper()
	ch, err := s.Challenge(c.Negotiate())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := c.Authenticate(ch)
	if err != nil {
		t.Fatal(err)
	}
	return s.Verify(auth)
}

func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Client, *Server)
		want   error
	}{
		{"password", func(*Client, *Server) {}, nil},
		{"hash", func(c *Client, _ *Server) { c.Password, c.Hash = "", NTHash("secret") }, nil},
		{"empty domain", func(c *Client, _ *Server) { c.Domain = "" }, nil},
		{"wrong password", func(c *Client, _ *Server) { c.Password = "nope" }, ErrAuth},
		{"unknown user", func(c *Client, _ *Server) { c.User = "bob" }, ErrAuth},
		{"no lookup", func(_ *Client, s *Server) { s.Lookup = nil }, ErrAuth},
		{"anonymous refused", func(c *Client, _ *Server) { c.Anonymous = true }, ErrAuth},
		{"skew ok", func(_ *Client, s *Server) { s.MaxClockSkew = time.Minute }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, s := newPair(aliceLookup)
			tt.mutate(c, s)
			res, err := run(t, c, s)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if err == nil && !res.Anonymous && !bytes.Equal(res.SessionKey, c.SessionKey()) {
				t.Fatal("session keys differ")
			}
		})
	}
}

func TestSkewRejected(t *testing.T) {
	c, s := newPair(aliceLookup)
	s.MaxClockSkew = time.Minute
	ch, _ := s.Challenge(c.Negotiate())
	auth, _ := c.Authenticate(ch)
	s.now = func() time.Time { return time.Unix(1700000000, 0).Add(time.Hour) }
	if _, err := s.Verify(auth); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v", err)
	}
}

func TestAnonymous(t *testing.T) {
	c, s := newPair(nil)
	c.Anonymous = true
	s.AllowAnonymous = true
	res, err := run(t, c, s)
	if err != nil || !res.Anonymous || c.SessionKey() != nil || !bytes.Equal(res.SessionKey, make([]byte, 16)) {
		t.Fatalf("%v %+v", err, res)
	}
}

// An anonymous client may still exchange a key under the zero one, as
// Samba's does.
func TestAnonymousKeyExchange(t *testing.T) {
	c, s := newPair(nil)
	s.AllowAnonymous = true
	if _, err := s.Challenge(c.Negotiate()); err != nil {
		t.Fatal(err)
	}
	exported := []byte("0123456789abcdef")
	b := &builder{base: 88}
	b.fixed = append(b.fixed, signature...)
	b.fixed = le.AppendUint32(b.fixed, 3)
	b.field([]byte{0})
	b.field(nil)
	b.field(nil)
	b.field(nil)
	b.field(nil)
	b.field(rc4Crypt(make([]byte, 16), exported))
	b.fixed = le.AppendUint32(b.fixed, FlagUnicode|FlagAnonymous|FlagKeyExch)
	b.fixed = append(b.fixed, version...)
	b.fixed = append(b.fixed, make([]byte, 16)...)
	res, err := s.Verify(b.bytes())
	if err != nil || !res.Anonymous || !bytes.Equal(res.SessionKey, exported) {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestNoKeyExchange(t *testing.T) {
	c, s := newPair(aliceLookup)
	neg := c.Negotiate()
	flags := le.Uint32(neg[12:]) &^ FlagKeyExch
	le.PutUint32(neg[12:], flags)
	ch, err := s.Challenge(neg)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := c.Authenticate(ch)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Verify(auth)
	if err != nil || !bytes.Equal(res.SessionKey, c.SessionKey()) {
		t.Fatal(err)
	}
}

func TestTamper(t *testing.T) {
	tests := []struct {
		name string
		edit func([]byte)
	}{
		{"mic", func(a []byte) { a[80] ^= 1 }},
		{"workstation", func(a []byte) { a[len(a)-17] ^= 1 }},
		{"key length", func(a []byte) { le.PutUint16(a[52:], 15) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, s := newPair(aliceLookup)
			ch, _ := s.Challenge(c.Negotiate())
			auth, _ := c.Authenticate(ch)
			tt.edit(auth)
			if _, err := s.Verify(auth); err == nil {
				t.Fatal("tampered message accepted")
			}
		})
	}
}

func TestNoServerTimestamp(t *testing.T) {
	// A challenge without MsvAvTimestamp makes the client send an LMv2 response.
	c, _ := newPair(nil)
	c.Negotiate()
	b := &builder{base: 56}
	b.fixed = append(b.fixed, signature...)
	b.fixed = le.AppendUint32(b.fixed, 2)
	b.field(nil)
	b.fixed = le.AppendUint32(b.fixed, FlagUnicode|FlagTargetInfo|FlagKeyExch)
	b.fixed = append(b.fixed, make([]byte, 16)...)
	b.field(EncodeAvPairs(nil))
	b.fixed = append(b.fixed, version...)
	auth, err := c.Authenticate(b.bytes())
	if err != nil {
		t.Fatal(err)
	}
	lm, _ := field(auth, 12)
	if len(lm) != 24 || isZero(lm) {
		t.Fatalf("lm %x", lm)
	}
}

func TestMalformed(t *testing.T) {
	c, s := newPair(aliceLookup)
	if _, err := s.Challenge([]byte("short")); err != ErrMalformed {
		t.Fatal(err)
	}
	if _, err := c.Authenticate([]byte("short")); err != ErrMalformed {
		t.Fatal(err)
	}
	ch, _ := s.Challenge(c.Negotiate())
	bad := append([]byte(nil), ch...)
	for _, off := range []uint32{0xffff, 0x7fffffff, 0x80000000, 0xffffffff} {
		le.PutUint32(bad[16:], off) // target name offset out of range
		if _, err := c.Authenticate(bad); err != ErrMalformed {
			t.Fatalf("offset %#x: %v", off, err)
		}
	}
	bad = append([]byte(nil), ch...)
	le.PutUint32(bad[44:], 0xffff) // target info offset out of range
	if _, err := c.Authenticate(bad); err != ErrMalformed {
		t.Fatal(err)
	}
	bad = append([]byte(nil), ch...)
	info, _ := field(bad, 40)
	info[2] = 0xff // first AV pair longer than the list
	if _, err := c.Authenticate(bad); err != ErrMalformed {
		t.Fatal(err)
	}
	if _, err := s.Verify([]byte("short")); err != ErrMalformed {
		t.Fatal(err)
	}
	auth, _ := c.Authenticate(ch)
	bad = append([]byte(nil), auth...)
	le.PutUint32(bad[16:], 0xffffff)
	if _, err := s.Verify(bad); err != ErrMalformed {
		t.Fatal(err)
	}
	if _, err := field([]byte{1}, 0); err != ErrMalformed {
		t.Fatal(err)
	}
	if _, err := ParseAvPairs([]byte{1}); err != ErrMalformed {
		t.Fatal(err)
	}
}

// An NT response that does not parse is malformed, not a wrong password,
// whatever its proof: Samba answers INVALID_PARAMETER (its bug 14932).
func TestUnparsableResponse(t *testing.T) {
	c, s := newPair(aliceLookup)
	if _, err := s.Challenge(c.Negotiate()); err != nil {
		t.Fatal(err)
	}
	temp := append(make([]byte, 28), 0x11, 0xa2, 0x08, 0x81)
	auth := c.authenticate(FlagUnicode, make([]byte, 24), append(make([]byte, 16), temp...), nil)
	if _, err := s.Verify(auth); err != ErrMalformed {
		t.Fatalf("got %v", err)
	}
}

func TestBrokenClientPairs(t *testing.T) {
	// An NT response whose AV pairs do not parse is refused after the proof
	// checks out, which only a client with the right key can produce.
	c, s := newPair(aliceLookup)
	ch, _ := s.Challenge(c.Negotiate())
	parsed, _ := ParseChallenge(ch)
	key := ntowfv2(NTHash("secret"), "alice", "WORKGROUP")
	temp := append(make([]byte, 28), 1, 0) // truncated AV list
	temp[0], temp[1] = 1, 1
	proof := hmacMD5(key, parsed.Challenge[:], temp)
	auth := c.authenticate(FlagUnicode, make([]byte, 24), append(proof, temp...), nil)
	if _, err := s.Verify(auth); err != ErrMalformed {
		t.Fatalf("got %v", err)
	}
}

func TestRealClockAndRandomness(t *testing.T) {
	c := &Client{User: "alice", Password: "secret", Domain: "WORKGROUP"}
	s := &Server{NbComputer: "SRV", Lookup: aliceLookup, MaxClockSkew: time.Minute}
	res, err := run(t, c, s)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(res.SessionKey, make([]byte, 16)) || !bytes.Equal(res.SessionKey, c.SessionKey()) {
		t.Fatalf("session key %x", res.SessionKey)
	}
}

func TestMIC(t *testing.T) {
	// MS-NLMP 3.4.4.2 without key exchange: version, HMAC_MD5(SignKey,
	// SeqNum || msg)[0:8], SeqNum.
	nlmpSign := func(session []byte, magic string, seq uint32, msg []byte) []byte {
		h := md5.New()
		h.Write(session)
		h.Write([]byte(magic))
		mac := hmac.New(md5.New, h.Sum(nil))
		mac.Write(le.AppendUint32(nil, seq))
		mac.Write(msg)
		out := le.AppendUint32(nil, 1)
		out = append(out, mac.Sum(nil)[:8]...)
		return le.AppendUint32(out, seq)
	}
	msg := []byte("mechTypes DER")
	tests := []struct {
		name    string
		keyExch bool
	}{
		{"key exchange", true},
		{"no key exchange", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, s := newPair(aliceLookup)
			neg := c.Negotiate()
			if !tt.keyExch {
				le.PutUint32(neg[12:], le.Uint32(neg[12:])&^FlagKeyExch)
			}
			ch, err := s.Challenge(neg)
			if err != nil {
				t.Fatal(err)
			}
			auth, err := c.Authenticate(ch)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Verify(auth); err != nil {
				t.Fatal(err)
			}

			cm := c.MIC(msg)
			if len(cm) != 16 || le.Uint32(cm) != 1 || le.Uint32(cm[12:]) != 0 {
				t.Fatalf("client MIC layout %x", cm)
			}
			if want := nlmpSign(c.SessionKey(), clientSignMagic, 0, msg); !tt.keyExch && !bytes.Equal(cm, want) {
				t.Fatalf("client MIC %x want %x", cm, want)
			}
			if !s.VerifyMIC(msg, cm) {
				t.Fatal("server rejected the client MIC")
			}
			if s.VerifyMIC(msg, cm) {
				t.Fatal("server accepted a replayed MIC")
			}

			sm := s.MIC(msg)
			if want := nlmpSign(c.SessionKey(), serverSignMagic, 0, msg); !tt.keyExch && !bytes.Equal(sm, want) {
				t.Fatalf("server MIC %x want %x", sm, want)
			}
			if !c.VerifyMIC(msg, sm) {
				t.Fatal("client rejected the server MIC")
			}
			if c.VerifyMIC([]byte("other"), s.MIC(msg)) {
				t.Fatal("client accepted a MIC over another message")
			}
		})
	}
	t.Run("anonymous", func(t *testing.T) {
		c, s := newPair(nil)
		c.Anonymous = true
		s.AllowAnonymous = true
		if _, err := run(t, c, s); err != nil {
			t.Fatal(err)
		}
		if c.MIC(msg) != nil || s.MIC(msg) != nil {
			t.Fatal("anonymous context produced a MIC")
		}
		if !c.VerifyMIC(msg, nil) || !s.VerifyMIC(msg, nil) {
			t.Fatal("absent MIC rejected")
		}
		if c.VerifyMIC(msg, make([]byte, 16)) || s.VerifyMIC(msg, make([]byte, 16)) {
			t.Fatal("unverifiable MIC accepted")
		}
	})
}
