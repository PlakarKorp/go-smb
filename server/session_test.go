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
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

var oidFake = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}

// fakeMech completes in one leg on both sides with a fixed session key.
type fakeMech struct{ fail bool }

func (fakeMech) OID() asn1.ObjectIdentifier { return oidFake }
func (m fakeMech) Step([]byte) ([]byte, bool, error) {
	if m.fail {
		return nil, false, spnego.ErrRejected
	}
	return []byte("ok"), true, nil
}
func (fakeMech) SessionKey() []byte          { return []byte("0123456789abcdef") }
func (fakeMech) MIC([]byte) []byte           { return nil }
func (fakeMech) VerifyMIC(_, _ []byte) bool  { return true }
func (fakeMech) Principal() (string, string) { return testUser, "REALM" }

// anonMech is fakeMech without a principal.
type anonMech struct{ fakeMech }

func (anonMech) Principal() {}

func twoAccounts(user, _ string) ([]byte, bool) {
	switch strings.ToLower(user) {
	case testUser:
		return ntlm.NTHash(testPass), true
	case "other":
		return ntlm.NTHash("otherpass"), true
	}
	return nil, false
}

func TestSessionSetup(t *testing.T) {
	tests := []struct {
		name   string
		mod    func(*server.Server)
		run    func(c *client) smb2.Status
		status smb2.Status
		flags  uint16
	}{
		{name: "malformed", run: func(c *client) smb2.Status {
			return c.status(smb2.SessionSetup, []byte{25, 0})
		}, status: smb2.StatusInvalidParameter},
		{name: "unknown session", run: func(c *client) smb2.Status {
			return c.status(smb2.SessionSetup, (&smb2.SessionSetupRequest{}).Encode(), func(h *smb2.Header) { h.SessionID = 1234 })
		}, status: smb2.StatusUserSessionDeleted},
		{name: "wrong password", run: func(c *client) smb2.Status {
			return c.login(ntlmUser(testUser, "nope"))
		}, status: smb2.StatusLogonFailure},
		{name: "garbage token", run: func(c *client) smb2.Status {
			return c.status(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: []byte{0x60, 1, 2}}).Encode())
		}, status: smb2.StatusLogonFailure},
		{name: "unknown user as guest", mod: func(s *server.Server) { s.Guest = true }, run: func(c *client) smb2.Status {
			return c.login(ntlmUser("nobody", "x"))
		}, flags: smb2.SessionFlagIsGuest},
		{name: "anonymous", mod: func(s *server.Server) { s.Anonymous = true }, run: func(c *client) smb2.Status {
			return c.login(&ntlm.Client{Anonymous: true})
		}, flags: smb2.SessionFlagIsNull},
		{name: "anonymous refused when encryption is mandatory", mod: func(s *server.Server) {
			s.Anonymous, s.EncryptData, s.RejectUnencrypted = true, true, true
		}, run: func(c *client) smb2.Status {
			return c.login(&ntlm.Client{Anonymous: true})
		}, status: smb2.StatusAccessDenied},
		{name: "anonymous refused", run: func(c *client) smb2.Status {
			return c.login(&ntlm.Client{Anonymous: true})
		}, status: smb2.StatusLogonFailure},
		{name: "guest refused when encryption is mandatory", mod: func(s *server.Server) {
			s.Guest, s.EncryptData, s.RejectUnencrypted = true, true, true
		}, run: func(c *client) smb2.Status {
			return c.login(ntlmUser("nobody", "x"))
		}, status: smb2.StatusAccessDenied},
		{name: "extra mechanism", mod: func(s *server.Server) {
			s.Mechs = []func() spnego.Mech{func() spnego.Mech { return fakeMech{} }}
		}, run: func(c *client) smb2.Status {
			return c.loginMechs(fakeMech{})
		}},
		{name: "extra mechanism without principal", mod: func(s *server.Server) {
			s.Mechs = []func() spnego.Mech{func() spnego.Mech { return anonMech{} }}
		}, run: func(c *client) smb2.Status {
			return c.loginMechs(fakeMech{})
		}, status: smb2.StatusLogonFailure},
		{name: "extra mechanism failing", mod: func(s *server.Server) {
			s.Mechs = []func() spnego.Mech{func() spnego.Mech { return fakeMech{fail: true} }}
		}, run: func(c *client) smb2.Status {
			return c.loginMechs(fakeMech{})
		}, status: smb2.StatusLogonFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, tt.mod)
			c := dial(t, addr)
			want(t, c.negotiate(c.negReq()), 0)
			want(t, tt.run(c), tt.status)
			if tt.status != 0 {
				if c.sess != 0 {
					want(t, c.status(smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\x\data`}).Encode()),
						smb2.StatusUserSessionDeleted)
				}
				return
			}
			want(t, c.treeConnect("IPC$"), 0)
		})
	}
}

func TestSessionFlags(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Guest, s.EncryptData = true, true })
	c := dial(t, addr)
	want(t, c.negotiate(c.negReq()), 0)
	ini := &spnego.Initiator{Mechs: []spnego.Mech{spnego.NTLMInitiator{Client: ntlmUser(testUser, testPass)}}}
	tok, _, _ := ini.Step(c.neg.SecurityBuffer)
	h, resp := c.call(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: tok}).Encode())
	want(t, h.Status, smb2.StatusMoreProcessingRequired)
	c.sess = h.SessionID
	sr, _ := smb2.DecodeSessionSetupResponse(resp)
	tok, _, _ = ini.Step(sr.SecurityBuffer)
	h, resp = c.call(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: tok}).Encode())
	want(t, h.Status, 0)
	sr, _ = smb2.DecodeSessionSetupResponse(resp)
	if sr.SessionFlags != smb2.SessionFlagEncryptData {
		t.Fatalf("flags %#x", sr.SessionFlags)
	}
}

func TestRawNTLMSSP(t *testing.T) {
	tests := []struct {
		name  string
		user  string
		guest bool
	}{
		{"known user", testUser, false},
		{"unknown user mapped to guest", "nobody", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Guest = tt.guest })
			c := dial(t, addr)
			want(t, c.negotiate(c.negReq(smb2.SMB302)), 0)
			cl := ntlmUser(tt.user, "pw")
			if !tt.guest {
				cl = ntlmUser(tt.user, testPass)
			}
			h, resp := c.call(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: cl.Negotiate()}).Encode())
			want(t, h.Status, smb2.StatusMoreProcessingRequired)
			c.sess = h.SessionID
			sr, _ := smb2.DecodeSessionSetupResponse(resp)
			auth, err := cl.Authenticate(sr.SecurityBuffer)
			if err != nil {
				t.Fatal(err)
			}
			h, resp = c.call(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: auth}).Encode())
			want(t, h.Status, 0)
			sr, _ = smb2.DecodeSessionSetupResponse(resp)
			if got := sr.SessionFlags&smb2.SessionFlagIsGuest != 0; got != tt.guest {
				t.Fatalf("guest %v", got)
			}
		})
	}
}

func TestReauthenticate(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Accounts = twoAccounts })
	tests := []struct {
		name   string
		user   *ntlm.Client
		status smb2.Status
		after  smb2.Status
	}{
		{"same user", ntlmUser(testUser, testPass), 0, 0},
		{"bad signature", nil, smb2.StatusAccessDenied, 0},
		{"other user", ntlmUser("other", "otherpass"), smb2.StatusAccessDenied, smb2.StatusUserSessionDeleted},
		{"bad password", ntlmUser(testUser, "bad"), smb2.StatusLogonFailure, smb2.StatusUserSessionDeleted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, addr)
			sess, sign := c.sess, c.sign
			if tt.user == nil {
				good := c.signer
				c.signer = &channel.Signer{Algorithm: c.sigAlg, Key: make([]byte, 16)}
				want(t, c.login(ntlmUser(testUser, testPass)), tt.status)
				c.signer = good
			} else {
				c.sign = false
				want(t, c.login(tt.user), tt.status)
			}
			c.sess, c.sign = sess, sign
			want(t, c.status(smb2.Echo, smb2.EncodeEmpty()), 0)
			want(t, c.status(smb2.Create, createReq("after").Encode()), tt.after)
		})
	}
}

// bind authenticates conn b as a new channel of a's session.
func (b *client) bind(a *client, cl *ntlm.Client, signed bool) smb2.Status {
	b.t.Helper()
	b.sess = a.sess
	ini := &spnego.Initiator{Mechs: []spnego.Mech{spnego.NTLMInitiator{Client: cl}}}
	tok, _, _ := ini.Step(b.neg.SecurityBuffer)
	pre := b.preauth
	for {
		msg := b.build(smb2.SessionSetup, (&smb2.SessionSetupRequest{Flags: smb2.SessionFlagBinding, SecurityMode: 1,
			SecurityBuffer: tok}).Encode())
		if signed {
			_ = a.signer.Sign(msg)
		}
		b.write(msg)
		h, resp := b.recv(hdr(b.t, msg).MessageID)
		if b.dialect == smb2.SMB311 {
			pre.Update(msg)
		}
		if h.Status == smb2.StatusMoreProcessingRequired {
			if err := a.signer.Verify(resp); err != nil {
				b.t.Fatalf("binding leg not signed with the session key: %v", err)
			}
			pre.Update(resp)
			sr, _ := smb2.DecodeSessionSetupResponse(resp)
			tok, _, _ = ini.Step(sr.SecurityBuffer)
			continue
		}
		if h.Status != 0 {
			return h.Status
		}
		key := a.keys.Signing
		if b.dialect == smb2.SMB311 {
			key = channel.ChannelSigningKey(b.dialect, ini.SessionKey(), pre[:])
		}
		b.signer, b.sign = &channel.Signer{Algorithm: b.sigAlg, Key: key}, true
		if err := b.signer.Verify(resp); err != nil {
			b.t.Fatalf("binding response: %v", err)
		}
		return 0
	}
}

func TestBinding(t *testing.T) {
	tests := []struct {
		name    string
		multi   bool
		guest   bool
		dialect smb2.Dialect
		sess    uint64
		user    *ntlm.Client
		signed  bool
		status  smb2.Status
	}{
		{name: "bound", multi: true, signed: true},
		{name: "3.0.2", multi: true, signed: true, dialect: smb2.SMB302},
		{name: "no multichannel", signed: true, status: smb2.StatusRequestNotAccepted},
		{name: "unknown session", multi: true, signed: true, sess: 999, status: smb2.StatusUserSessionDeleted},
		{name: "unsigned", multi: true, status: smb2.StatusInvalidParameter},
		{name: "other user", multi: true, signed: true, user: ntlmUser("other", "otherpass"), status: smb2.StatusAccessDenied},
		{name: "bad password", multi: true, signed: true, user: ntlmUser(testUser, "bad"), status: smb2.StatusLogonFailure},
		{name: "guest session", multi: true, guest: true, signed: true, status: smb2.StatusNotSupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) {
				s.Multichannel, s.Accounts, s.Guest = tt.multi, twoAccounts, tt.guest
				s.Shares[0].Guest = true
			})
			d := tt.dialect
			if d == 0 {
				d = smb2.SMB311
			}
			a := dial(t, addr)
			want(t, a.negotiate(a.negReq(d)), 0)
			if tt.guest {
				want(t, a.login(ntlmUser("nobody", "x")), 0)
				a.signer = &channel.Signer{Algorithm: a.sigAlg, Key: make([]byte, 16)}
			} else {
				want(t, a.login(ntlmUser(testUser, testPass)), 0)
			}
			want(t, a.treeConnect("data"), 0)
			b := dial(t, addr)
			want(t, b.negotiate(b.negReq(d)), 0)
			user := tt.user
			if user == nil {
				user = ntlmUser(testUser, testPass)
			}
			if tt.sess != 0 {
				a.sess = tt.sess
			}
			want(t, b.bind(a, user, tt.signed), tt.status)
			if tt.status != 0 {
				return
			}
			b.tree = a.tree
			b.mustOpen(createReq("via-b"))
			want(t, a.status(smb2.Logoff, smb2.EncodeEmpty()), 0)
			want(t, b.status(smb2.Echo, smb2.EncodeEmpty()), 0)
			want(t, b.status(smb2.Create, createReq("x").Encode()), smb2.StatusNetworkSessionExpired)
		})
	}
	t.Run("dialect mismatch", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Multichannel = true })
		a := connect(t, addr)
		b := dial(t, addr)
		want(t, b.negotiate(b.negReq(smb2.SMB302)), 0)
		want(t, b.bind(a, ntlmUser(testUser, testPass), true), smb2.StatusInvalidParameter)
	})
	t.Run("other client GUID", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Multichannel = true })
		a := connect(t, addr)
		b := dial(t, addr)
		b.guid[0]++
		want(t, b.negotiate(b.negReq()), 0)
		want(t, b.bind(a, ntlmUser(testUser, testPass), true), 0)
	})
	t.Run("2.1 cannot bind", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Multichannel = true })
		a := connect(t, addr)
		b := dial(t, addr)
		want(t, b.negotiate(b.negReq(smb2.SMB210)), 0)
		want(t, b.bind(a, ntlmUser(testUser, testPass), true), smb2.StatusRequestNotAccepted)
	})
	t.Run("channel signs with its own connection's algorithm", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Multichannel = true })
		a := connect(t, addr)
		b := dial(t, addr)
		r := b.negReq()
		r.Contexts = append(r.Contexts, idList(smb2.SigningCapabilities, smb2.HMACSHA256))
		want(t, b.negotiate(r), 0)
		want(t, b.bind(a, ntlmUser(testUser, testPass), true), 0)
		b.tree = a.tree
		b.mustOpen(createReq("hmac"))
	})
	t.Run("second channel outlives the first connection", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Multichannel = true })
		a := connect(t, addr)
		b := dial(t, addr)
		want(t, b.negotiate(b.negReq()), 0)
		want(t, b.bind(a, ntlmUser(testUser, testPass), true), 0)
		b.tree = a.tree
		_ = a.nc.Close()
		b.mustOpen(createReq("after-a"))
	})
}

func TestTreeConnect(t *testing.T) {
	ro := memfs.New()
	tests := []struct {
		name   string
		mod    func(*server.Server)
		body   []byte
		status smb2.Status
		check  func(t *testing.T, r *smb2.TreeConnectResponse)
	}{
		{name: "malformed", body: []byte{9, 0}, status: smb2.StatusInvalidParameter},
		{name: "unknown share", body: (&smb2.TreeConnectRequest{Path: `\\x\nope`}).Encode(), status: smb2.StatusBadNetworkName},
		{name: "bare share name", body: (&smb2.TreeConnectRequest{Path: `DATA`}).Encode()},
		{name: "ipc", body: (&smb2.TreeConnectRequest{Path: `\\x\ipc$`}).Encode(), check: func(t *testing.T, r *smb2.TreeConnectResponse) {
			if r.ShareType != smb2.ShareTypePipe {
				t.Fatalf("share type %d", r.ShareType)
			}
		}},
		{name: "user not listed", mod: func(s *server.Server) { s.Shares[0].Users = []string{"alice"} },
			body: (&smb2.TreeConnectRequest{Path: `\\x\data`}).Encode(), status: smb2.StatusAccessDenied},
		{name: "user listed", mod: func(s *server.Server) { s.Shares[0].Users = []string{"TestUser"} },
			body: (&smb2.TreeConnectRequest{Path: `\\x\data`}).Encode()},
		{name: "read-only", mod: func(s *server.Server) { s.Shares = append(s.Shares, &server.Share{Name: "ro", FS: ro, ReadOnly: true}) },
			body: (&smb2.TreeConnectRequest{Path: `\\x\ro`}).Encode(), check: func(t *testing.T, r *smb2.TreeConnectResponse) {
				if r.MaximalAccess != 0x001200a9 {
					t.Fatalf("maximal access %#x", r.MaximalAccess)
				}
			}},
		{name: "encrypted share", mod: func(s *server.Server) { s.Shares[0].Encrypt = true },
			body: (&smb2.TreeConnectRequest{Path: `\\x\data`}).Encode(), check: func(t *testing.T, r *smb2.TreeConnectResponse) {
				if r.ShareFlags&smb2.ShareFlagEncryptData == 0 {
					t.Fatalf("share flags %#x", r.ShareFlags)
				}
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, tt.mod)
			c := dial(t, addr)
			want(t, c.negotiate(c.negReq()), 0)
			want(t, c.login(ntlmUser(testUser, testPass)), 0)
			h, resp := c.call(smb2.TreeConnect, tt.body)
			want(t, h.Status, tt.status)
			if tt.check != nil {
				r, err := smb2.DecodeTreeConnectResponse(resp)
				if err != nil {
					t.Fatal(err)
				}
				tt.check(t, r)
			}
		})
	}
	t.Run("guest on a private share", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Guest = true })
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq()), 0)
		want(t, c.login(ntlmUser("nobody", "x")), 0)
		want(t, c.treeConnect("data"), smb2.StatusAccessDenied)
	})
}

func TestLogoffAndDisconnect(t *testing.T) {
	_, addr := newServer(t, nil)
	t.Run("tree disconnect closes opens", func(t *testing.T) {
		c := connect(t, addr)
		fid := c.mustOpen(createReq("td"))
		tree := c.tree
		want(t, c.status(smb2.TreeDisconnect, smb2.EncodeEmpty()), 0)
		want(t, c.status(smb2.TreeDisconnect, smb2.EncodeEmpty()), smb2.StatusNetworkNameDeleted)
		want(t, c.treeConnect("data"), 0)
		want(t, c.closeFile(fid), smb2.StatusFileClosed)
		c.tree = tree
		want(t, c.closeFile(fid), smb2.StatusNetworkNameDeleted)
	})
	t.Run("logoff ends the session", func(t *testing.T) {
		c := connect(t, addr)
		c.mustOpen(createReq("lo"))
		want(t, c.status(smb2.Logoff, smb2.EncodeEmpty()), 0)
		want(t, c.status(smb2.Create, createReq("lo").Encode()), smb2.StatusUserSessionDeleted)
		want(t, c.status(smb2.SessionSetup, (&smb2.SessionSetupRequest{}).Encode()), smb2.StatusUserSessionDeleted)
	})
}

// MS-SMB2 3.3.5.5.3: PreviousSessionId names a session of the same user to
// end.
func TestPreviousSession(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Accounts, s.Guest = twoAccounts, true })
	tests := []struct {
		name  string
		user  *ntlm.Client
		ended bool
	}{
		{"same user", ntlmUser(testUser, testPass), true},
		{"other user", ntlmUser("other", "otherpass"), false},
		{"guest", ntlmUser("nobody", "x"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := connect(t, addr)
			b := dial(t, addr)
			want(t, b.negotiate(b.negReq()), 0)
			b.prev = a.sess
			want(t, b.login(tt.user), 0)
			st := a.status(smb2.Create, createReq("p").Encode())
			if tt.ended {
				want(t, st, smb2.StatusUserSessionDeleted)
			} else {
				want(t, st, 0)
			}
		})
	}
	t.Run("unknown previous session", func(t *testing.T) {
		b := dial(t, addr)
		want(t, b.negotiate(b.negReq()), 0)
		b.prev = 12345
		want(t, b.login(ntlmUser(testUser, testPass)), 0)
	})
}

// bindLeg sends b's first binding leg for a's session, signed with the
// session's key when sign.
func (b *client) bindLeg(a *client, sign bool) (*smb2.Header, []byte) {
	b.t.Helper()
	b.sess = a.sess
	ini := &spnego.Initiator{Mechs: []spnego.Mech{spnego.NTLMInitiator{Client: ntlmUser(testUser, testPass)}}}
	tok, _, _ := ini.Step(b.neg.SecurityBuffer)
	msg := b.build(smb2.SessionSetup, (&smb2.SessionSetupRequest{Flags: smb2.SessionFlagBinding, SecurityMode: 1,
		SecurityBuffer: tok}).Encode())
	if sign {
		_ = a.signer.Sign(msg)
	}
	b.write(msg)
	return b.recv(hdr(b.t, msg).MessageID)
}

// Binding refusals come in Samba's order, signed with the session's key
// as clients binding a channel demand.
func TestBindingRefusals(t *testing.T) {
	ccm := func(c *client) *smb2.NegotiateRequest {
		r := c.negReq()
		r.Contexts = []smb2.NegotiateContext{preauthCtx(), idList(smb2.EncryptionCapabilities, smb2.AES128CCM)}
		return r
	}
	signing := func(alg uint16) func(c *client) *smb2.NegotiateRequest {
		return func(c *client) *smb2.NegotiateRequest {
			r := c.negReq()
			r.Contexts = append(r.Contexts, idList(smb2.SigningCapabilities, alg))
			return r
		}
	}
	tests := []struct {
		name    string
		single  bool
		dialect smb2.Dialect
		first   func(c *client) *smb2.NegotiateRequest
		neg     func(c *client) *smb2.NegotiateRequest
		bound   bool
		own     bool
		unsign  bool
		forge   bool
		status  smb2.Status
	}{
		{name: "first leg", status: smb2.StatusMoreProcessingRequired},
		{name: "no multichannel", single: true, status: smb2.StatusRequestNotAccepted},
		{name: "2.1 channel", neg: func(c *client) *smb2.NegotiateRequest { return c.negReq(smb2.SMB210) },
			status: smb2.StatusRequestNotAccepted},
		{name: "unsigned", unsign: true, status: smb2.StatusInvalidParameter},
		{name: "bad signature", forge: true, status: smb2.StatusAccessDenied},
		{name: "other cipher", neg: ccm, status: smb2.StatusInvalidParameter},
		{name: "session GMAC, channel CMAC", first: signing(smb2.AESGMAC), neg: signing(smb2.AESCMAC),
			status: smb2.StatusRequestOutOfSequence},
		{name: "session CMAC, channel GMAC", first: signing(smb2.AESCMAC), neg: signing(smb2.AESGMAC),
			status: smb2.StatusNotSupported},
		{name: "bound already", dialect: smb2.SMB302, bound: true, status: smb2.StatusRequestNotAccepted},
		{name: "bound already, own channel key", bound: true, status: smb2.StatusAccessDenied},
		{name: "own connection", own: true, status: smb2.StatusRequestNotAccepted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Multichannel = !tt.single })
			d := tt.dialect
			if d == 0 {
				d = smb2.SMB311
			}
			a := dial(t, addr)
			first := a.negReq(d)
			if tt.first != nil {
				first = tt.first(a)
			}
			want(t, a.negotiate(first), 0)
			want(t, a.login(ntlmUser(testUser, testPass)), 0)
			b := a
			if !tt.own {
				b = dial(t, addr)
				neg := b.negReq(d)
				if tt.neg != nil {
					neg = tt.neg(b)
				}
				want(t, b.negotiate(neg), 0)
			}
			if tt.bound {
				want(t, b.bind(a, ntlmUser(testUser, testPass), true), 0)
			}
			signer := a.signer
			if tt.forge {
				a.signer = &channel.Signer{Algorithm: a.sigAlg, Key: make([]byte, 16)}
			}
			h, resp := b.bindLeg(a, !tt.unsign)
			a.signer = signer
			want(t, h.Status, tt.status)
			if tt.status != smb2.StatusAccessDenied {
				if err := a.signer.Verify(resp); err != nil {
					t.Fatalf("refusal not signed with the session key: %v", err)
				}
			}
		})
	}
}

// A request for another connection's session is refused, signed with that
// session's key when it was signed with it.
func TestForeignSession(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Multichannel = true })
	a := connect(t, addr)
	b := dial(t, addr)
	want(t, b.negotiate(b.negReq()), 0)
	b.sess = a.sess
	for _, m := range [][]byte{
		b.build(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityMode: 1}).Encode()),
		b.build(smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\x\data`}).Encode()),
	} {
		_ = a.signer.Sign(m)
		b.write(m)
		h, resp := b.recv(hdr(t, m).MessageID)
		want(t, h.Status, smb2.StatusUserSessionDeleted)
		if err := a.signer.Verify(resp); err != nil {
			t.Fatalf("%v refusal not signed: %v", h.Command, err)
		}
	}
}

// Anonymous sessions may sign and encrypt with the anonymous key, and
// encryption needs a user session on the connection first.
func TestAnonymousKey(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Anonymous = true })
	anonymous := func(c *client) channel.Keys {
		ini := &spnego.Initiator{Mechs: []spnego.Mech{spnego.NTLMInitiator{Client: &ntlm.Client{Anonymous: true}}}}
		tok, _, _ := ini.Step(c.neg.SecurityBuffer)
		c.sess = 0
		h, resp := c.call(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: tok}).Encode())
		want(t, h.Status, smb2.StatusMoreProcessingRequired)
		c.sess = h.SessionID
		sr, _ := smb2.DecodeSessionSetupResponse(resp)
		tok, _, _ = ini.Step(sr.SecurityBuffer)
		h, _ = c.call(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: tok}).Encode())
		want(t, h.Status, 0)
		if h.Flags&smb2.FlagSigned != 0 {
			t.Fatal("anonymous session setup response signed")
		}
		keys := channel.DeriveKeys(smb2.SMB302, make([]byte, 16), smb2.AES128CCM, nil)
		c.signer, c.sign = &channel.Signer{Algorithm: smb2.AESCMAC, Key: keys.Signing}, true
		c.enc, _ = channel.NewCipher(smb2.AES128CCM, keys.Encryption)
		c.dec, _ = channel.NewCipher(smb2.AES128CCM, keys.Decryption)
		return keys
	}
	t.Run("signed", func(t *testing.T) {
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq(smb2.SMB302)), 0)
		anonymous(c)
		h, resp := c.call(smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\x\IPC$`}).Encode())
		want(t, h.Status, 0)
		if err := c.signer.Verify(resp); err != nil {
			t.Fatal(err)
		}
		good := c.signer
		c.signer = &channel.Signer{Algorithm: smb2.AESCMAC, Key: make([]byte, 16)}
		h, resp = c.call(smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\x\IPC$`}).Encode())
		want(t, h.Status, smb2.StatusAccessDenied)
		if err := good.Verify(resp); err != nil {
			t.Fatalf("refusal not signed: %v", err)
		}
		c.sign = false
		want(t, c.treeConnect("IPC$"), 0)
	})
	t.Run("encrypted after a user session", func(t *testing.T) {
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq(smb2.SMB302)), 0)
		want(t, c.login(ntlmUser(testUser, testPass)), 0)
		anonymous(c)
		c.encrypt = true
		want(t, c.treeConnect("IPC$"), 0)
	})
	t.Run("encrypted on a constrained connection", func(t *testing.T) {
		c := dial(t, addr)
		want(t, c.negotiate(c.negReq(smb2.SMB302)), 0)
		anonymous(c)
		c.encrypt = true
		c.write(c.build(smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\x\IPC$`}).Encode()))
		c.closed()
	})
}

// An NTLMv2 response that does not parse fails as malformed, and the
// failed reauthentication ends the session.
func TestMalformedNTLMv2(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	cl := ntlmUser(testUser, testPass)
	h, resp := c.call(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: cl.Negotiate()}).Encode())
	want(t, h.Status, smb2.StatusMoreProcessingRequired)
	sr, _ := smb2.DecodeSessionSetupResponse(resp)
	auth, err := cl.Authenticate(sr.SecurityBuffer)
	if err != nil {
		t.Fatal(err)
	}
	nt := int(le.Uint32(auth[24:]))
	auth[nt+16+28+2], auth[nt+16+28+3] = 0xff, 0xff // first AV pair overruns
	want(t, c.status(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityBuffer: auth}).Encode()), smb2.StatusInvalidParameter)
	want(t, c.status(smb2.Create, createReq("gone").Encode()), smb2.StatusUserSessionDeleted)
}
