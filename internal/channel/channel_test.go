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

package channel_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/internal/crypto"
	"github.com/PlakarKorp/go-smb/smb2"
)

var le = binary.LittleEndian

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestReadFrame(t *testing.T) {
	tests := []struct {
		name    string
		in      []byte
		want    []byte
		wantErr error
	}{
		{"ok", []byte{0, 0, 0, 3, 'a', 'b', 'c', 'x'}, []byte("abc"), nil},
		{"empty payload", []byte{0, 0, 0, 0}, []byte{}, nil},
		{"no header", nil, nil, io.EOF},
		{"short header", []byte{0, 0}, nil, io.ErrUnexpectedEOF},
		{"bad type", []byte{0x85, 0, 0, 0}, nil, nil},
		{"too large", []byte{0, 0x81, 0x00, 0x01}, nil, channel.ErrFrameTooLarge},
		{"short body", []byte{0, 0, 0, 4, 'a'}, nil, io.ErrUnexpectedEOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := channel.ReadFrame(bytes.NewReader(tt.in))
			if tt.want == nil {
				if err == nil {
					t.Fatalf("got %x, want an error", got)
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Fatalf("got %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Fatalf("got %x, want %x", got, tt.want)
			}
		})
	}
}

func TestWriteFrame(t *testing.T) {
	t.Run("round trip", func(t *testing.T) {
		var buf bytes.Buffer
		payload := bytes.Repeat([]byte{0xab}, 0x10203)
		if err := channel.WriteFrame(&buf, payload); err != nil {
			t.Fatal(err)
		}
		if got := buf.Bytes()[:4]; !bytes.Equal(got, []byte{0, 0x01, 0x02, 0x03}) {
			t.Fatalf("header %x", got)
		}
		got, err := channel.ReadFrame(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("payload mismatch")
		}
	})
	t.Run("too large", func(t *testing.T) {
		if err := channel.WriteFrame(io.Discard, make([]byte, 1<<24)); !errors.Is(err, channel.ErrFrameTooLarge) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("writer error", func(t *testing.T) {
		if err := channel.WriteFrame(failWriter{}, []byte("x")); err == nil {
			t.Fatal("write error swallowed")
		}
	})
}

func TestPreauth(t *testing.T) {
	var p channel.Preauth
	var want [64]byte
	for _, msg := range []string{"negotiate request", "negotiate response", ""} {
		p.Update([]byte(msg))
		want = sha512.Sum512(append(want[:], msg...))
	}
	if p != want {
		t.Fatalf("got %x want %x", p, want)
	}
}

func message(cmd smb2.Command, flags uint32, msgID uint64) []byte {
	msg := make([]byte, 64+24)
	copy(msg, "\xfeSMB")
	le.PutUint16(msg[4:], 64)
	le.PutUint16(msg[12:], uint16(cmd))
	le.PutUint32(msg[16:], flags)
	le.PutUint64(msg[24:], msgID)
	copy(msg[64:], "some payload after header")
	return msg
}

func gmacOracle(t *testing.T, key, msg []byte, role, cancel bool) []byte {
	t.Helper()
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	copy(nonce, msg[24:32])
	if role {
		nonce[8] |= 1
	}
	if cancel {
		nonce[8] |= 2
	}
	return g.Seal(nil, nonce, nil, msg)
}

func TestSigner(t *testing.T) {
	key := []byte("0123456789abcdef")
	tests := []struct {
		name   string
		alg    uint16
		cmd    smb2.Command
		flags  uint32
		oracle func(t *testing.T, unsigned []byte) []byte
	}{
		{"hmac-sha256", smb2.HMACSHA256, smb2.Create, 0, func(t *testing.T, m []byte) []byte {
			h := hmac.New(sha256.New, key)
			h.Write(m)
			return h.Sum(nil)[:16]
		}},
		{"aes-cmac", smb2.AESCMAC, smb2.Read, smb2.FlagServerToRedir, func(t *testing.T, m []byte) []byte {
			sig, err := crypto.CMAC(key, m)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}},
		{"aes-gmac request", smb2.AESGMAC, smb2.Write, 0, func(t *testing.T, m []byte) []byte {
			return gmacOracle(t, key, m, false, false)
		}},
		{"aes-gmac response", smb2.AESGMAC, smb2.Write, smb2.FlagServerToRedir, func(t *testing.T, m []byte) []byte {
			return gmacOracle(t, key, m, true, false)
		}},
		{"aes-gmac cancel", smb2.AESGMAC, smb2.Cancel, 0, func(t *testing.T, m []byte) []byte {
			return gmacOracle(t, key, m, false, true)
		}},
		{"aes-gmac cancel response", smb2.AESGMAC, smb2.Cancel, smb2.FlagServerToRedir, func(t *testing.T, m []byte) []byte {
			return gmacOracle(t, key, m, true, true)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &channel.Signer{Algorithm: tt.alg, Key: key}
			msg := message(tt.cmd, tt.flags, 0x0102030405060708)
			copy(msg[48:64], "garbage signature")
			if err := s.Sign(msg); err != nil {
				t.Fatal(err)
			}
			if le.Uint32(msg[16:])&smb2.FlagSigned == 0 {
				t.Fatal("SIGNED flag not set")
			}
			unsigned := append([]byte(nil), msg...)
			clear(unsigned[48:64])
			if want := tt.oracle(t, unsigned); !bytes.Equal(msg[48:64], want) {
				t.Fatalf("signature %x want %x", msg[48:64], want)
			}
			before := append([]byte(nil), msg...)
			if err := s.Verify(msg); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, msg) {
				t.Fatal("Verify modified the message")
			}
			for _, off := range []int{12, 24, 48, 70} {
				bad := append([]byte(nil), msg...)
				bad[off] ^= 1
				if err := s.Verify(bad); !errors.Is(err, channel.ErrBadSignature) {
					t.Fatalf("tamper at %d: got %v", off, err)
				}
			}
		})
	}
	t.Run("unknown algorithm", func(t *testing.T) {
		s := &channel.Signer{Algorithm: 9, Key: key}
		msg := message(smb2.Echo, 0, 1)
		if err := s.Sign(msg); err == nil {
			t.Fatal("Sign accepted unknown algorithm")
		}
		if err := s.Verify(msg); err == nil {
			t.Fatal("Verify accepted unknown algorithm")
		}
	})
	t.Run("bad cmac key", func(t *testing.T) {
		s := &channel.Signer{Algorithm: smb2.AESCMAC, Key: []byte("short")}
		if err := s.Sign(message(smb2.Echo, 0, 1)); err == nil {
			t.Fatal("bad key accepted")
		}
	})
}

// kdf is SP800-108 counter mode with HMAC-SHA256, r=32, as MS-SMB2 3.1.4.2
// specifies it.
func kdf(key []byte, label, context string, bits int) []byte {
	var out []byte
	for i := uint32(1); len(out)*8 < bits; i++ {
		h := hmac.New(sha256.New, key)
		h.Write(binary.BigEndian.AppendUint32(nil, i))
		h.Write([]byte(label))
		h.Write([]byte{0})
		h.Write([]byte(context))
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(bits)))
		out = h.Sum(out)
	}
	return out[:bits/8]
}

func TestSessionKey(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want []byte
	}{
		{"short", []byte{1, 2}, append([]byte{1, 2}, make([]byte, 14)...)},
		{"exact", bytes.Repeat([]byte{7}, 16), bytes.Repeat([]byte{7}, 16)},
		{"long", bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{7}, 16)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := channel.SessionKey(tt.in); !bytes.Equal(got, tt.want) {
				t.Fatalf("got %x want %x", got, tt.want)
			}
		})
	}
}

func TestDeriveKeys(t *testing.T) {
	full := make([]byte, 32)
	for i := range full {
		full[i] = byte(i + 1)
	}
	sk := string(full[:16])
	preauth := string(bytes.Repeat([]byte{0x5a}, 64))
	padded := string(append(append([]byte(nil), full[:20]...), make([]byte, 12)...))
	tests := []struct {
		name    string
		dialect smb2.Dialect
		full    []byte
		cipher  uint16
		want    channel.Keys
	}{
		{"2.0.2", smb2.SMB202, full, 0, channel.Keys{Signing: full[:16]}},
		{"2.1", smb2.SMB210, full[:8], 0, channel.Keys{Signing: append(append([]byte(nil), full[:8]...), make([]byte, 8)...)}},
		{"3.0", smb2.SMB300, full, 0, channel.Keys{
			Signing:     kdf([]byte(sk), "SMB2AESCMAC\x00", "SmbSign\x00", 128),
			Encryption:  kdf([]byte(sk), "SMB2AESCCM\x00", "ServerIn \x00", 128),
			Decryption:  kdf([]byte(sk), "SMB2AESCCM\x00", "ServerOut\x00", 128),
			Application: kdf([]byte(sk), "SMB2APP\x00", "SmbRpc\x00", 128),
		}},
		{"3.0.2", smb2.SMB302, full, smb2.AES128CCM, channel.Keys{
			Signing:     kdf([]byte(sk), "SMB2AESCMAC\x00", "SmbSign\x00", 128),
			Encryption:  kdf([]byte(sk), "SMB2AESCCM\x00", "ServerIn \x00", 128),
			Decryption:  kdf([]byte(sk), "SMB2AESCCM\x00", "ServerOut\x00", 128),
			Application: kdf([]byte(sk), "SMB2APP\x00", "SmbRpc\x00", 128),
		}},
	}
	for _, c := range []struct {
		name string
		id   uint16
		key  string
		bits int
	}{
		{"3.1.1 aes-128-ccm", smb2.AES128CCM, sk, 128},
		{"3.1.1 aes-128-gcm", smb2.AES128GCM, sk, 128},
		{"3.1.1 aes-256-ccm", smb2.AES256CCM, string(full), 256},
		{"3.1.1 aes-256-gcm", smb2.AES256GCM, string(full), 256},
	} {
		tests = append(tests, struct {
			name    string
			dialect smb2.Dialect
			full    []byte
			cipher  uint16
			want    channel.Keys
		}{c.name, smb2.SMB311, full, c.id, channel.Keys{
			Signing:     kdf([]byte(sk), "SMBSigningKey\x00", preauth, 128),
			Encryption:  kdf([]byte(c.key), "SMBC2SCipherKey\x00", preauth, c.bits),
			Decryption:  kdf([]byte(c.key), "SMBS2CCipherKey\x00", preauth, c.bits),
			Application: kdf([]byte(sk), "SMBAppKey\x00", preauth, 128),
		}})
	}
	tests = append(tests, struct {
		name    string
		dialect smb2.Dialect
		full    []byte
		cipher  uint16
		want    channel.Keys
	}{"3.1.1 aes-256 short session key", smb2.SMB311, full[:20], smb2.AES256GCM, channel.Keys{
		Signing:     kdf([]byte(sk), "SMBSigningKey\x00", preauth, 128),
		Encryption:  kdf([]byte(padded), "SMBC2SCipherKey\x00", preauth, 256),
		Decryption:  kdf([]byte(padded), "SMBS2CCipherKey\x00", preauth, 256),
		Application: kdf([]byte(sk), "SMBAppKey\x00", preauth, 128),
	}})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := channel.DeriveKeys(tt.dialect, tt.full, tt.cipher, []byte(preauth))
			for _, k := range []struct {
				name      string
				got, want []byte
			}{
				{"signing", got.Signing, tt.want.Signing},
				{"encryption", got.Encryption, tt.want.Encryption},
				{"decryption", got.Decryption, tt.want.Decryption},
				{"application", got.Application, tt.want.Application},
			} {
				if !bytes.Equal(k.got, k.want) {
					t.Errorf("%s key %x want %x", k.name, k.got, k.want)
				}
			}
			if got := channel.ChannelSigningKey(tt.dialect, tt.full, []byte(preauth)); !bytes.Equal(got, tt.want.Signing) {
				t.Errorf("channel signing key %x want %x", got, tt.want.Signing)
			}
		})
	}
}

func TestCipher(t *testing.T) {
	k16 := bytes.Repeat([]byte{0x11}, 16)
	k32 := bytes.Repeat([]byte{0x22}, 32)
	msg := []byte("\xfeSMB a compounded payload of some length")
	tests := []struct {
		name  string
		id    uint16
		key   []byte
		nonce int
	}{
		{"aes-128-ccm", smb2.AES128CCM, k16, 11},
		{"aes-128-gcm", smb2.AES128GCM, k16, 12},
		{"aes-256-ccm", smb2.AES256CCM, k32, 11},
		{"aes-256-gcm", smb2.AES256GCM, k32, 12},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := channel.NewCipher(tt.id, tt.key)
			if err != nil {
				t.Fatal(err)
			}
			frame := c.Seal(0x1122334455667788, msg)
			th, err := smb2.DecodeTransformHeader(frame)
			if err != nil {
				t.Fatal(err)
			}
			if th.OriginalMessageSize != uint32(len(msg)) || th.Flags != 1 || th.SessionID != 0x1122334455667788 {
				t.Fatalf("header %+v", th)
			}
			if !bytes.Equal(th.Nonce[tt.nonce:], make([]byte, 16-tt.nonce)) {
				t.Fatalf("nonce %x: bytes past %d not zero", th.Nonce, tt.nonce)
			}
			if len(frame) != smb2.TransformHeaderSize+len(msg) {
				t.Fatalf("frame length %d", len(frame))
			}
			if bytes.Contains(frame, msg[5:]) {
				t.Fatal("payload in clear")
			}
			if again := c.Seal(0x1122334455667788, msg); bytes.Equal(again[20:36], frame[20:36]) {
				t.Fatal("nonce reused")
			}
			if id, err := channel.TransformSessionID(frame); err != nil || id != 0x1122334455667788 {
				t.Fatalf("session id %x, %v", id, err)
			}
			got, err := c.Open(frame)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("got %q", got)
			}
			for _, off := range []int{4, 20, 36, 44, 52, len(frame) - 1} {
				bad := append([]byte(nil), frame...)
				bad[off] ^= 1
				if _, err := c.Open(bad); err == nil {
					t.Fatalf("tamper at %d accepted", off)
				}
			}
			other, err := channel.NewCipher(tt.id, bytes.Repeat([]byte{0x33}, len(tt.key)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.Open(frame); err == nil {
				t.Fatal("opened with the wrong key")
			}
		})
	}
	t.Run("unknown cipher", func(t *testing.T) {
		if _, err := channel.NewCipher(9, k16); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("bad key", func(t *testing.T) {
		for _, id := range []uint16{smb2.AES128CCM, smb2.AES128GCM} {
			if _, err := channel.NewCipher(id, []byte("short")); err == nil {
				t.Fatalf("cipher %d accepted a 5-byte key", id)
			}
		}
	})
	t.Run("truncated frame", func(t *testing.T) {
		c, err := channel.NewCipher(smb2.AES128GCM, k16)
		if err != nil {
			t.Fatal(err)
		}
		frame := c.Seal(1, msg)
		if _, err := c.Open(frame[:30]); err == nil {
			t.Fatal("Open accepted a truncated header")
		}
		if _, err := channel.TransformSessionID(frame[:30]); err == nil {
			t.Fatal("TransformSessionID accepted a truncated header")
		}
		frame[0] = 0xfe
		if _, err := channel.TransformSessionID(frame); err == nil {
			t.Fatal("TransformSessionID accepted a bad protocol id")
		}
	})
	t.Run("size mismatch", func(t *testing.T) {
		a, err := crypto.NewGCM(k16)
		if err != nil {
			t.Fatal(err)
		}
		th := &smb2.TransformHeader{OriginalMessageSize: uint32(len(msg) + 1), Flags: 1, SessionID: 1}
		copy(th.Nonce[:], "nonce-12byte")
		hdr := th.Encode()
		sealed := a.Seal(nil, th.Nonce[:12], msg, hdr[20:])
		copy(hdr[4:20], sealed[len(msg):])
		frame := append(hdr, sealed[:len(msg)]...)
		c, err := channel.NewCipher(smb2.AES128GCM, k16)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Open(frame); !errors.Is(err, smb2.ErrMalformed) {
			t.Fatalf("got %v, want ErrMalformed", err)
		}
	})
}

func TestDeriveKeysSMB30Vector(t *testing.T) {
	// Microsoft's published SMB 3.0 signing key derivation vector.
	sk := []byte{0x7c, 0xd4, 0x51, 0x82, 0x5d, 0x04, 0x50, 0xd2, 0x35, 0x42, 0x4e, 0x44, 0xba, 0x6e, 0x78, 0xcc}
	want := []byte{0x0b, 0x7e, 0x9c, 0x5c, 0xac, 0x36, 0xc0, 0xf6, 0xea, 0x9a, 0xb2, 0x75, 0x29, 0x8c, 0xed, 0xce}
	if got := channel.DeriveKeys(smb2.SMB300, sk, 0, nil).Signing; !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}
