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

package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCMACRFC4493(t *testing.T) {
	key := "2b7e151628aed2a6abf7158809cf4f3c"
	msg := "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
	tests := []struct {
		name string
		n    int
		want string
	}{
		{"empty", 0, "bb1d6929e95937287fa37d129b756746"},
		{"one block", 16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{"partial", 40, "dfa66747de9ae63030ca32611497c827"},
		{"four blocks", 64, "51f0bebf7e3b9d92fc49741779363cfe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CMAC(unhex(t, key), unhex(t, msg)[:tt.n])
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != tt.want {
				t.Fatalf("got %x want %s", got, tt.want)
			}
		})
	}
	if _, err := CMAC([]byte("short"), nil); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestCCMRFC3610(t *testing.T) {
	// Packet vector #1: 13-byte nonce, 8-byte tag, 8 bytes of AAD.
	key := unhex(t, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf")
	nonce := unhex(t, "00000003020100a0a1a2a3a4a5")
	in := unhex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e")
	aad, plain := in[:8], in[8:]
	want := unhex(t, "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0")
	a, err := newCCM(key, 13, 8)
	if err != nil {
		t.Fatal(err)
	}
	got := a.Seal(nil, nonce, plain, aad)
	if !bytes.Equal(got, want) {
		t.Fatalf("seal got %x want %x", got, want)
	}
	back, err := a.Open(nil, nonce, got, aad)
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatalf("open: %v %x", err, back)
	}
	got[0] ^= 1
	if _, err := a.Open(nil, nonce, got, aad); err != ErrAuth {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := a.Open(nil, nonce, got[:4], aad); err != ErrAuth {
		t.Fatalf("short: %v", err)
	}
}

func TestCCMSMB(t *testing.T) {
	a, err := NewCCM(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	if a.NonceSize() != 11 || a.Overhead() != 16 {
		t.Fatal("sizes")
	}
	nonce := make([]byte, 11)
	plain := bytes.Repeat([]byte("x"), 100)
	ct := a.Seal(nil, nonce, plain, nil)
	back, err := a.Open(nil, nonce, ct, nil)
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatal(err)
	}
	if _, err := NewCCM(nil); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestKDF(t *testing.T) {
	// MS-SMB2 3.0 signing key from the "SMB 3.0 signing" test vector
	// published by Microsoft's Open Specifications team.
	sk := unhex(t, "7cd451825d0450d235424e44ba6e78cc")
	got := KDF(sk, []byte("SMB2AESCMAC\x00"), []byte("SmbSign\x00"), 128)
	if hex.EncodeToString(got) != "0b7e9c5cac36c0f6ea9ab275298cedce" {
		t.Fatalf("got %x", got)
	}
	if len(KDF(sk, nil, nil, 256)) != 32 {
		t.Fatal("256-bit length")
	}
}

func TestGCMAndGMAC(t *testing.T) {
	if _, err := NewGCM(nil); err == nil {
		t.Fatal("bad key accepted")
	}
	if _, err := GMAC(nil, nil, nil); err == nil {
		t.Fatal("bad key accepted")
	}
	tag, err := GMAC(make([]byte, 16), make([]byte, 12), []byte("msg"))
	if err != nil || len(tag) != 16 {
		t.Fatal(err)
	}
	if len(HMACSHA256([]byte("k"), []byte("m"))) != 16 {
		t.Fatal("hmac length")
	}
}
