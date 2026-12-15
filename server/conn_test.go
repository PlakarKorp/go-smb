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

package server_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/PlakarKorp/go-smb/internal/compress"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
)

func smb1Negotiate(dialects ...string) []byte {
	b := make([]byte, 32)
	copy(b, "\xffSMB\x72")
	var data []byte
	for _, d := range dialects {
		data = append(data, 2)
		data = append(data, d...)
		data = append(data, 0)
	}
	b = append(b, 0)
	b = le.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func rawHeader(mod func(*smb2.Header)) []byte {
	h := smb2.Header{Command: smb2.Negotiate, Credits: 1}
	if mod != nil {
		mod(&h)
	}
	return h.Append(nil)
}

// TestFrameRejected covers frames the server drops the connection on.
func TestFrameRejected(t *testing.T) {
	_, addr := newServer(t, nil)
	transform := (&smb2.TransformHeader{OriginalMessageSize: 64, SessionID: 99}).Encode()
	badStruct := rawHeader(nil)
	badStruct[4] = 63
	badNext := rawHeader(func(h *smb2.Header) { h.NextCommand = 12 })
	tests := []struct {
		name      string
		negotiate bool
		frame     []byte
	}{
		{"not smb", false, bytes.Repeat([]byte("x"), 64)},
		{"response flag", false, rawHeader(func(h *smb2.Header) { h.Flags = smb2.FlagServerToRedir })},
		{"bad structure size", false, badStruct},
		{"bad next command", false, badNext},
		{"short message", false, []byte("\xfeSMB@\x00")},
		{"truncated transform", false, append(smb2.TransformProtocolID[:], 1, 2, 3)},
		{"transform unknown session", false, append(transform, make([]byte, 64)...)},
		{"compression not negotiated", false, append(smb2.CompressionProtocolID[:], make([]byte, 12)...)},
		{"smb1 not negotiate", false, append([]byte("\xffSMB\x73"), make([]byte, 40)...)},
		{"smb1 short", false, []byte("\xffSMB\x72")},
		{"smb1 without smb2 dialect", false, smb1Negotiate("NT LM 0.12")},
		{"smb1 after negotiate", true, smb1Negotiate("SMB 2.???")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := dial(t, addr)
			if tt.negotiate {
				want(t, c.negotiate(c.negReq()), 0)
			}
			c.writeRaw(tt.frame)
			c.closed()
		})
	}
}

func TestSMB1Negotiate(t *testing.T) {
	tests := []struct {
		name     string
		dialects []smb2.Dialect
		offer    []string
		want     smb2.Dialect
	}{
		{"wildcard", nil, []string{"NT LM 0.12", "SMB 2.002", "SMB 2.???"}, smb2.SMB2Wild},
		{"2.0.2 only", nil, []string{"SMB 2.002"}, smb2.SMB202},
		{"wildcard without 2.1", []smb2.Dialect{smb2.SMB202, smb2.SMB311}, []string{"SMB 2.???", "SMB 2.002"}, smb2.SMB202},
		{"no smb2 offered by server", []smb2.Dialect{smb2.SMB311}, []string{"SMB 2.???"}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Dialects = tt.dialects })
			c := dial(t, addr)
			c.writeRaw(smb1Negotiate(tt.offer...))
			if tt.want == 0 {
				c.closed()
				return
			}
			msgs := c.readFrame()
			nr, err := smb2.DecodeNegotiateResponse(msgs[0])
			if err != nil {
				t.Fatal(err)
			}
			if nr.DialectRevision != tt.want {
				t.Fatalf("dialect %v, want %v", nr.DialectRevision, tt.want)
			}
			c.next = 1
			if tt.want == smb2.SMB2Wild {
				want(t, c.negotiate(c.negReq()), 0)
				if c.dialect != smb2.SMB311 {
					t.Fatalf("dialect %v after upgrade", c.dialect)
				}
			} else {
				c.neg, c.dialect, c.sigAlg = nr, smb2.SMB202, smb2.HMACSHA256
			}
			want(t, c.login(ntlmUser(testUser, testPass)), 0)
			want(t, c.treeConnect("data"), 0)
		})
	}
}

func TestNegotiate(t *testing.T) {
	ctx := func(typ uint16, data ...byte) smb2.NegotiateContext {
		return smb2.NegotiateContext{Type: typ, Data: data}
	}
	tests := []struct {
		name   string
		mod    func(*server.Server)
		req    func(c *client) []byte
		status smb2.Status
		check  func(t *testing.T, c *client)
	}{
		{name: "malformed", req: func(*client) []byte { return []byte{36, 0, 1} }, status: smb2.StatusInvalidParameter},
		{name: "no dialects", req: func(c *client) []byte {
			r := c.negReq()
			r.Dialects = nil
			return r.Encode()
		}, status: smb2.StatusInvalidParameter},
		{name: "unknown dialect", req: func(c *client) []byte { return c.negReq(0x0999).Encode() }, status: smb2.StatusNotSupported},
		{name: "3.1.1 without preauth", req: func(c *client) []byte {
			r := c.negReq(smb2.SMB311)
			r.Contexts = r.Contexts[1:]
			return r.Encode()
		}, status: smb2.StatusInvalidParameter},
		{name: "3.1.1 preauth without sha512", req: func(c *client) []byte {
			r := c.negReq(smb2.SMB311)
			r.Contexts[0].Data = (&smb2.PreauthIntegrity{HashAlgorithms: []uint16{7}, Salt: []byte{1}}).Encode()
			return r.Encode()
		}, status: smb2.StatusSMBNoPreauthIntegrityHash},
		{name: "bad encryption context", req: func(c *client) []byte {
			r := c.negReq(smb2.SMB311)
			r.Contexts[1] = ctx(smb2.EncryptionCapabilities, 1)
			return r.Encode()
		}, status: smb2.StatusInvalidParameter},
		{name: "bad signing context", req: func(c *client) []byte {
			r := c.negReq(smb2.SMB311)
			r.Contexts = append(r.Contexts, ctx(smb2.SigningCapabilities, 2, 0, 1))
			return r.Encode()
		}, status: smb2.StatusInvalidParameter},
		{name: "bad compression context", req: func(c *client) []byte {
			r := c.negReq(smb2.SMB311)
			r.Contexts = append(r.Contexts, ctx(smb2.CompressionCapabilities, 1))
			return r.Encode()
		}, status: smb2.StatusInvalidParameter},
		{name: "reject unencrypted 2.1", mod: func(s *server.Server) { s.EncryptData, s.RejectUnencrypted = true, true },
			req: func(c *client) []byte { return c.negReq(smb2.SMB210).Encode() }, status: smb2.StatusAccessDenied},
		{name: "reject unencrypted 3.1.1 without cipher", mod: func(s *server.Server) { s.EncryptData, s.RejectUnencrypted = true, true },
			req: func(c *client) []byte {
				r := c.negReq(smb2.SMB311)
				r.Contexts = r.Contexts[:1]
				return r.Encode()
			}, status: smb2.StatusAccessDenied},
		{name: "3.0 with encryption", mod: func(s *server.Server) { s.Multichannel = true },
			req: func(c *client) []byte { return c.negReq(smb2.SMB300).Encode() },
			check: func(t *testing.T, c *client) {
				if c.neg.Capabilities&(smb2.CapEncryption|smb2.CapMultiChannel) != smb2.CapEncryption|smb2.CapMultiChannel {
					t.Fatalf("capabilities %#x", c.neg.Capabilities)
				}
			}},
		{name: "2.0.2 small mtu", mod: func(s *server.Server) { s.RequireSigning = true },
			req: func(c *client) []byte { return c.negReq(smb2.SMB202).Encode() },
			check: func(t *testing.T, c *client) {
				if c.neg.MaxReadSize != 65536 || c.neg.SecurityMode&smb2.SigningRequired == 0 {
					t.Fatalf("max read %d, mode %#x", c.neg.MaxReadSize, c.neg.SecurityMode)
				}
			}},
		{name: "3.1.1 signing and compression", mod: func(s *server.Server) {
			s.Compression = []uint16{smb2.CompressionLZ77}
			s.Ciphers = []uint16{smb2.AES256GCM}
			s.SigningAlgorithms = []uint16{smb2.HMACSHA256}
		}, req: func(c *client) []byte {
			r := c.negReq(smb2.SMB311)
			r.Contexts = append(r.Contexts, idList(smb2.SigningCapabilities, smb2.AESGMAC, smb2.HMACSHA256),
				smb2.NegotiateContext{Type: smb2.CompressionCapabilities, Data: (&smb2.CompressionCaps{
					Flags: uint32(smb2.CompressionFlagChained), Algorithms: []uint16{smb2.CompressionLZ77}}).Encode()})
			return r.Encode()
		}, check: func(t *testing.T, c *client) {
			if c.sigAlg != smb2.HMACSHA256 || c.cipher != 0 {
				t.Fatalf("signing %d cipher %d", c.sigAlg, c.cipher)
			}
			if len(c.neg.Contexts) != 3 {
				t.Fatalf("%d contexts", len(c.neg.Contexts))
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, tt.mod)
			c := dial(t, addr)
			body := tt.req(c)
			if tt.check == nil {
				want(t, c.status(smb2.Negotiate, body), tt.status)
				return
			}
			r, err := smb2.DecodeNegotiateRequest(append(rawHeader(nil), body...))
			if err != nil {
				t.Fatal(err)
			}
			want(t, c.negotiate(r), tt.status)
			tt.check(t, c)
		})
	}
}

// MS-SMB2 3.3.5.4: a NEGOTIATE on a connection that already negotiated a
// dialect is answered by disconnecting, without a reply.
func TestNegotiateTwice(t *testing.T) {
	_, addr := newServer(t, nil)
	c := dial(t, addr)
	want(t, c.negotiate(c.negReq()), 0)
	c.write(c.build(smb2.Negotiate, c.negReq().Encode()))
	c.closed()
}

func TestBeforeNegotiate(t *testing.T) {
	_, addr := newServer(t, nil)
	c := dial(t, addr)
	want(t, c.status(smb2.SessionSetup, (&smb2.SessionSetupRequest{}).Encode()), smb2.StatusInvalidParameter)
}

func TestMessageIDs(t *testing.T) {
	echo := smb2.EncodeEmpty()
	tests := []struct {
		name string
		run  func(c *client) smb2.Status
	}{
		{"below window", func(c *client) smb2.Status {
			return c.status(smb2.Echo, echo, func(h *smb2.Header) { h.MessageID = 0 })
		}},
		{"beyond window", func(c *client) smb2.Status {
			return c.status(smb2.Echo, echo, func(h *smb2.Header) { h.MessageID = c.next + 100000 })
		}},
		{"charge beyond window", func(c *client) smb2.Status {
			return c.status(smb2.Echo, echo, func(h *smb2.Header) { h.CreditCharge = 2000 })
		}},
		{"duplicate", func(c *client) smb2.Status {
			want(c.t, c.status(smb2.Echo, echo, func(h *smb2.Header) { h.MessageID = 10 }), 0)
			return c.status(smb2.Echo, echo, func(h *smb2.Header) { h.MessageID = 10 })
		}},
		{"duplicate inside a charge", func(c *client) smb2.Status {
			want(c.t, c.status(smb2.Echo, echo, func(h *smb2.Header) { h.MessageID = 12 }), 0)
			return c.status(smb2.Echo, echo, func(h *smb2.Header) { h.MessageID, h.CreditCharge = 11, 3 })
		}},
	}
	_, addr := newServer(t, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := dial(t, addr)
			want(t, c.negotiate(c.negReq()), 0)
			want(t, tt.run(c), smb2.StatusInvalidParameter)
		})
	}
	t.Run("zero charge counts as one", func(t *testing.T) {
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq()), 0)
		want(t, c.status(smb2.Echo, echo, func(h *smb2.Header) { h.CreditCharge = 0 }), 0)
		want(t, c.status(smb2.Echo, echo), 0)
	})
}

func TestSessionAndTreeChecks(t *testing.T) {
	_, addr := newServer(t, nil)
	tests := []struct {
		name   string
		cmd    smb2.Command
		body   []byte
		mod    func(*smb2.Header)
		status smb2.Status
	}{
		{"unknown session", smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\x\data`}).Encode(),
			func(h *smb2.Header) { h.SessionID = 999 }, smb2.StatusUserSessionDeleted},
		{"no session", smb2.Create, createReq("a").Encode(), func(h *smb2.Header) { h.SessionID = 0 }, smb2.StatusUserSessionDeleted},
		{"unknown tree", smb2.Create, createReq("a").Encode(), func(h *smb2.Header) { h.TreeID = 77 }, smb2.StatusNetworkNameDeleted},
		{"unknown command", smb2.Command(0x99), smb2.EncodeEmpty(), nil, smb2.StatusInvalidParameter},
		{"echo with unknown session", smb2.Echo, smb2.EncodeEmpty(), func(h *smb2.Header) { h.SessionID = 5 }, 0},
	}
	c := connect(t, addr)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mods []func(*smb2.Header)
			if tt.mod != nil {
				mods = append(mods, tt.mod, func(h *smb2.Header) {})
			}
			sign := c.sign
			c.sign = tt.mod == nil
			defer func() { c.sign = sign }()
			want(t, c.status(tt.cmd, tt.body, mods...), tt.status)
		})
	}
}

func TestSigning(t *testing.T) {
	tests := []struct {
		name    string
		require bool
		mutate  func(msg []byte)
		sign    bool
		status  smb2.Status
	}{
		{"required and unsigned", true, nil, false, smb2.StatusAccessDenied},
		{"required and signed", true, nil, true, 0},
		{"bad signature", false, func(m []byte) { m[60] ^= 1 }, true, smb2.StatusAccessDenied},
		{"unsigned when optional", false, nil, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.RequireSigning = tt.require })
			c := connect(t, addr)
			c.sign = tt.sign
			msg := c.build(smb2.Create, createReq("f").Encode())
			if tt.mutate != nil {
				tt.mutate(msg)
			}
			c.write(msg)
			h, _ := c.recv(hdr(t, msg).MessageID)
			want(t, h.Status, tt.status)
		})
	}
}

func TestEncryption(t *testing.T) {
	t.Run("server requires encryption", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.EncryptData = true })
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq()), 0)
		want(t, c.login(ntlmUser(testUser, testPass)), 0)
		want(t, c.status(smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\x\data`}).Encode()), smb2.StatusAccessDenied)
		c.encrypt = true
		want(t, c.treeConnect("data"), 0)
		fid := c.mustOpen(createReq("f"))
		want(t, c.writeAt(fid, 0, bytes.Repeat([]byte("a"), 100)), 0)
	})
	t.Run("share requires encryption", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Shares[0].Encrypt = true })
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq()), 0)
		want(t, c.login(ntlmUser(testUser, testPass)), 0)
		want(t, c.treeConnect("data"), 0)
		want(t, c.status(smb2.Create, createReq("f").Encode()), smb2.StatusAccessDenied)
		c.encrypt = true
		c.mustOpen(createReq("f"))
	})
	t.Run("share requires encryption, client cannot", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Shares[0].Encrypt = true })
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq(smb2.SMB210)), 0)
		want(t, c.login(ntlmUser(testUser, testPass)), 0)
		want(t, c.treeConnect("data"), smb2.StatusAccessDenied)
	})
	t.Run("header names another session", func(t *testing.T) {
		_, addr := newServer(t, nil)
		c := connect(t, addr)
		c.encrypt = true
		want(t, c.status(smb2.Create, createReq("f").Encode(), func(h *smb2.Header) { h.SessionID = c.sess + 100 }),
			smb2.StatusAccessDenied)
	})
	t.Run("tampered ciphertext", func(t *testing.T) {
		_, addr := newServer(t, nil)
		c := connect(t, addr)
		frame := c.enc.Seal(c.sess, c.build(smb2.Echo, smb2.EncodeEmpty()))
		frame[len(frame)-1] ^= 1
		c.writeRaw(frame)
		c.closed()
	})
	t.Run("session without cipher", func(t *testing.T) {
		_, addr := newServer(t, nil)
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq(smb2.SMB210)), 0)
		want(t, c.login(ntlmUser(testUser, testPass)), 0)
		c.writeRaw(append((&smb2.TransformHeader{OriginalMessageSize: 64, SessionID: c.sess}).Encode(), make([]byte, 64)...))
		c.closed()
	})
	t.Run("3.0 ccm", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.EncryptData = true })
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq(smb2.SMB300)), 0)
		want(t, c.login(ntlmUser(testUser, testPass)), 0)
		c.encrypt = true
		want(t, c.treeConnect("data"), 0)
	})
}

func TestCompression(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Compression = []uint16{smb2.CompressionLZ77} })
	negotiate := func(t *testing.T) *client {
		c := dial(t, addr)
		r := c.negReq()
		r.Contexts = append(r.Contexts, smb2.NegotiateContext{Type: smb2.CompressionCapabilities,
			Data: (&smb2.CompressionCaps{Algorithms: []uint16{smb2.CompressionLZ77}}).Encode()})
		want(t, c.negotiate(r), 0)
		want(t, c.login(ntlmUser(testUser, testPass)), 0)
		want(t, c.treeConnect("data"), 0)
		return c
	}
	t.Run("round trip", func(t *testing.T) {
		c := negotiate(t)
		fid := c.mustOpen(createReq("z"))
		c.sign = false
		data := make([]byte, 16384)
		msg := c.build(smb2.Write, (&smb2.WriteRequest{FileID: fid, Data: data}).Encode())
		z := compress.Encode(msg, smb2.CompressionLZ77, smb2.HeaderSize, false)
		if z == nil {
			t.Fatal("not compressed")
		}
		c.write(z)
		h, _ := c.recv(hdr(t, msg).MessageID)
		want(t, h.Status, 0)
		h, resp := c.call(smb2.Read, (&smb2.ReadRequest{FileID: fid, Length: 16384, Flags: smb2.ReadFlagRequestCompressed}).Encode())
		want(t, h.Status, 0)
		rr, err := smb2.DecodeReadResponse(resp)
		if err != nil || len(rr.Data) != 16384 {
			t.Fatalf("read %v, %d bytes", err, len(rr.Data))
		}
	})
	t.Run("corrupt", func(t *testing.T) {
		c := negotiate(t)
		c.writeRaw(append((&smb2.CompressionHeader{OriginalSize: 100, Algorithm: smb2.CompressionLZ77}).Encode(), 0xff, 0xff))
		c.closed()
	})
}

func TestCompound(t *testing.T) {
	_, addr := newServer(t, nil)
	related := func(h *smb2.Header) {
		h.Flags |= smb2.FlagRelatedOperations
		h.SessionID, h.TreeID = 0xffffffffffffffff, 0xffffffff
	}
	tests := []struct {
		name string
		msgs func(c *client) [][]byte
		want []smb2.Status
	}{
		{"create write close", func(c *client) [][]byte {
			return [][]byte{
				c.build(smb2.Create, createReq("cmp").Encode()),
				c.build(smb2.Write, (&smb2.WriteRequest{FileID: smb2.AnyFileID, Data: []byte("hi")}).Encode(), related),
				c.build(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode(), related),
			}
		}, []smb2.Status{0, 0, 0}},
		{"failed create cascades", func(c *client) [][]byte {
			r := createReq("missing")
			r.CreateDisposition = smb2.FileOpen
			return [][]byte{
				c.build(smb2.Create, r.Encode()),
				c.build(smb2.Read, (&smb2.ReadRequest{FileID: smb2.AnyFileID, Length: 1}).Encode(), related),
				c.build(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode(), related),
				c.build(smb2.Echo, smb2.EncodeEmpty()),
			}
		}, []smb2.Status{smb2.StatusObjectNameNotFound, smb2.StatusObjectNameNotFound, smb2.StatusObjectNameNotFound, 0}},
		{"cascade with a spent message id", func(c *client) [][]byte {
			r := createReq("missing")
			r.CreateDisposition = smb2.FileOpen
			return [][]byte{
				c.build(smb2.Create, r.Encode()),
				c.build(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode(), related,
					func(h *smb2.Header) { h.MessageID = 0 }),
			}
		}, []smb2.Status{smb2.StatusObjectNameNotFound, smb2.StatusInvalidParameter}},
		{"first message related", func(c *client) [][]byte {
			return [][]byte{
				c.build(smb2.Create, createReq("rel").Encode(), related),
				c.build(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode(), related),
				c.build(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode()),
			}
		}, []smb2.Status{smb2.StatusInvalidParameter, smb2.StatusInvalidParameter, smb2.StatusFileClosed}},
		{"related to no session", func(c *client) [][]byte {
			return [][]byte{
				c.build(smb2.Create, createReq("nosess").Encode()),
				c.build(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode(), related),
				c.build(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode(), func(h *smb2.Header) { h.SessionID = 0xffffffffffffffff }),
				c.build(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode(), related),
			}
		}, []smb2.Status{0, 0, smb2.StatusUserSessionDeleted, smb2.StatusInvalidParameter}},
		{"async in the middle", func(c *client) [][]byte {
			return [][]byte{
				c.build(smb2.Create, dirReq("notified").Encode()),
				c.build(smb2.ChangeNotify, (&smb2.ChangeNotifyRequest{OutputBufferLength: 4096, FileID: smb2.AnyFileID,
					CompletionFilter: smb2.FileNotifyChangeFileName}).Encode(), related),
				c.build(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileBasicInformation,
					OutputBufferLength: 4096, FileID: smb2.AnyFileID}).Encode(), related),
			}
		}, []smb2.Status{0, smb2.StatusInternalError, 0}},
		{"cancel in a compound is not answered", func(c *client) [][]byte {
			return [][]byte{
				c.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) { h.MessageID = 5000 }),
				c.build(smb2.Echo, smb2.EncodeEmpty()),
			}
		}, []smb2.Status{0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, addr)
			sign := c.sign
			c.sign = false
			msgs := tt.msgs(c)
			c.sign = sign
			c.write(c.compound(msgs...))
			got := c.readFrame()
			if len(got) != len(tt.want) {
				t.Fatalf("%d responses, want %d", len(got), len(tt.want))
			}
			for i, m := range got {
				want(t, hdr(t, m).Status, tt.want[i])
			}
		})
	}
	t.Run("every response of a compound is padded", func(t *testing.T) {
		c := connect(t, addr)
		fid := c.mustOpen(createReq("pad"))
		want(t, c.writeAt(fid, 0, []byte("abc")), 0)
		read := (&smb2.ReadRequest{FileID: fid, Length: 3}).Encode()
		sign := c.sign
		c.sign = false
		msgs := [][]byte{c.build(smb2.Read, read), c.build(smb2.Read, read)}
		c.sign = sign
		c.write(c.compound(msgs...))
		for _, m := range c.readFrame() {
			if len(m) != smb2.HeaderSize+24 {
				t.Fatalf("compounded read response of %d bytes", len(m))
			}
		}
		h, m := c.call(smb2.Read, read)
		if want(t, h.Status, 0); len(m) != smb2.HeaderSize+19 {
			t.Fatalf("single read response of %d bytes", len(m))
		}
	})
	t.Run("only a cancel", func(t *testing.T) {
		c := connect(t, addr)
		c.write(c.compound(c.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) { h.MessageID = 5000 })))
		want(t, c.status(smb2.Echo, smb2.EncodeEmpty()), 0)
	})
	t.Run("encrypted with a foreign session", func(t *testing.T) {
		c := connect(t, addr)
		c.encrypt = true
		c.write(c.compound(
			c.build(smb2.Echo, smb2.EncodeEmpty()),
			c.build(smb2.Create, createReq("x").Encode(), func(h *smb2.Header) { h.SessionID = 4242 }),
			c.build(smb2.Create, createReq("x").Encode(), func(h *smb2.Header) { h.SessionID, h.MessageID = 4242, 0 }),
		))
		got := c.readFrame()
		want(t, hdr(t, got[1]).Status, smb2.StatusAccessDenied)
		want(t, hdr(t, got[2]).Status, smb2.StatusInvalidParameter)
	})
}

func TestShutdown(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		srv, _ := newServer(t, nil)
		if err := srv.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("live connection", func(t *testing.T) {
		srv, addr := newServer(t, nil)
		c := connect(t, addr)
		c.mustOpen(createReq("f"))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := srv.Shutdown(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("Shutdown: %v", err)
		}
		c.closed()
	})
	t.Run("serve after close", func(t *testing.T) {
		srv := &server.Server{}
		_ = srv.Close() // nothing to close yet
		if err := srv.Serve(nopListener{}); !errors.Is(err, server.ErrServerClosed) {
			t.Fatalf("Serve: %v", err)
		}
	})
	t.Run("listen error", func(t *testing.T) {
		srv := &server.Server{}
		if err := srv.ListenAndServe("256.0.0.1:1"); err == nil {
			t.Fatal("ListenAndServe on a bad address succeeded")
		}
	})
	t.Run("accept error", func(t *testing.T) {
		srv := &server.Server{}
		if err := srv.Serve(nopListener{}); err == nil || errors.Is(err, server.ErrServerClosed) {
			t.Fatalf("Serve: %v", err)
		}
	})
}
