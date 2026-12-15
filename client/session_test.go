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

package client

import (
	"context"
	"testing"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
)

// signedSetup311 completes a 3.1.1 session with a correctly signed final
// response, keyed for cipher.
func signedSetup311(cipher uint16) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		var p channel.Preauth
		p.Update(f.negReq)
		p.Update(f.negResp)
		p.Update(msg)
		keys := channel.DeriveKeys(smb2.SMB311, testKey, cipher, p[:])
		resp := f.response(h, smb2.StatusSuccess, (&smb2.SessionSetupResponse{}).Encode())
		_ = (&channel.Signer{Algorithm: smb2.AESCMAC, Key: keys.Signing}).Sign(resp)
		f.send(resp)
	}
}

func idList(typ uint16, ids ...uint16) smb2.NegotiateContext {
	return smb2.NegotiateContext{Type: typ, Data: smb2.EncodeIDList(ids)}
}

func TestDialFails(t *testing.T) {
	junk := (&smb2.SessionSetupResponse{SecurityBuffer: []byte("junk")}).Encode()
	badPreauth := smb2.NegotiateContext{Type: smb2.PreauthIntegrityCapabilities,
		Data: (&smb2.PreauthIntegrity{HashAlgorithms: []uint16{2}}).Encode()}
	tests := []struct {
		name string
		d    Dialer
		sc   script
		// writes is how many writes succeed, all when 0.
		writes int32
		err    error
	}{
		{name: "negotiate refused", sc: script{smb2.Negotiate: fail(smb2.StatusAccessDenied)}, err: smb2.StatusAccessDenied},
		{name: "negotiate malformed", sc: script{smb2.Negotiate: ok([]byte{1})}, err: smb2.ErrMalformed},
		{name: "negotiate dropped", sc: script{smb2.Negotiate: hangup}, err: ErrClosed},
		{name: "negotiate not sent", writes: -1, err: errBoom},
		{name: "dialect not offered", d: Dialer{Dialects: []smb2.Dialect{smb2.SMB210}},
			sc: script{smb2.Negotiate: negotiate(smb2.SMB300, 0)}, err: ErrDialect},
		{name: "no cipher", d: Dialer{RequireEncryption: true}, err: ErrNoEncryption},
		{name: "no preauth context", sc: script{smb2.Negotiate: negotiate(smb2.SMB311, 0)}, err: errMsg("no preauth")},
		{name: "bad preauth context", sc: script{smb2.Negotiate: negotiate(smb2.SMB311, 0, badPreauth)},
			err: errMsg("bad preauth")},
		{name: "bad encryption context", err: errMsg("bad encryption"), sc: script{
			smb2.Negotiate: negotiate(smb2.SMB311, 0, preauthCtx(), idList(smb2.EncryptionCapabilities, 1, 2))}},
		{name: "bad signing context", err: errMsg("bad signing"), sc: script{
			smb2.Negotiate: negotiate(smb2.SMB311, 0, preauthCtx(), idList(smb2.SigningCapabilities, 1, 2))}},
		{name: "bad compression context", err: errMsg("bad compression"), sc: script{
			smb2.Negotiate: negotiate(smb2.SMB311, 0, preauthCtx(), smb2.NegotiateContext{Type: smb2.CompressionCapabilities, Data: []byte{1}})}},
		{name: "no credentials", d: Dialer{Auth: testAuth{err: errBoom}}, err: errBoom},
		{name: "no mechanism", d: Dialer{Auth: testAuth{}}, err: spnego.ErrNoMech},
		{name: "session setup not sent", writes: 1, err: errBoom},
		{name: "session setup dropped", sc: script{smb2.SessionSetup: hangup}, err: ErrClosed},
		{name: "session setup malformed", sc: script{smb2.SessionSetup: ok([]byte{1})}, err: smb2.ErrMalformed},
		{name: "bad continuation token", sc: script{smb2.SessionSetup: reply(smb2.StatusMoreProcessingRequired, junk)},
			err: errMsg("session setup")},
		{name: "bad final token", sc: script{smb2.SessionSetup: ok(junk)}, err: errMsg("session setup")},
		{name: "bad final signature", err: channel.ErrBadSignature, sc: script{smb2.SessionSetup: func(f *fake, h *smb2.Header, _ []byte) {
			m := f.response(h, smb2.StatusSuccess, (&smb2.SessionSetupResponse{}).Encode())
			le.PutUint32(m[16:], le.Uint32(m[16:])|smb2.FlagSigned)
			f.send(m)
		}}},
		{name: "unsigned final on 3.1.1", sc: script{smb2.Negotiate: negotiate(smb2.SMB311, 0, preauthCtx())},
			err: errMsg("not signed")},
		{name: "unknown cipher", err: errMsg("unknown cipher"), sc: script{
			smb2.Negotiate:    negotiate(smb2.SMB311, 0, preauthCtx(), idList(smb2.EncryptionCapabilities, 0x99)),
			smb2.SessionSetup: signedSetup311(0x99)}},
		{name: "guest cannot sign", d: Dialer{RequireSigning: true}, sc: script{smb2.SessionSetup: setup(smb2.SessionFlagIsGuest)},
			err: ErrNoSigning},
		{name: "encryption required without cipher", sc: script{smb2.SessionSetup: setup(smb2.SessionFlagEncryptData)},
			err: ErrNoEncryption},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.d.Auth == nil {
				tc.d.Auth = keyed
			}
			nc := serveFake(t, with(tc.sc))
			if tc.writes != 0 {
				nc = breakAfter(nc, max(tc.writes, 0))
			}
			s, err := tc.d.DialConn(ctxT(t), nc, "srv")
			if err == nil {
				_ = s.Close()
			}
			checkErr(t, err, tc.err)
		})
	}
}

func TestDialSucceeds(t *testing.T) {
	t.Run("anonymous", func(t *testing.T) {
		s := dialFake(t, &Dialer{}, with(script{smb2.SessionSetup: setup(smb2.SessionFlagIsNull)}))
		if !s.IsAnonymous() || s.SessionKey() != nil {
			t.Fatal("session is not anonymous")
		}
	})
	t.Run("3.1.1 signed", func(t *testing.T) {
		s := dialFake(t, &Dialer{Auth: keyed}, with(script{
			smb2.Negotiate:    negotiate(smb2.SMB311, 0, preauthCtx(), idList(smb2.EncryptionCapabilities, smb2.AES128GCM)),
			smb2.SessionSetup: signedSetup311(smb2.AES128GCM)}))
		if !s.Signed() || s.Cipher() != smb2.AES128GCM {
			t.Fatalf("signed %v cipher %d", s.Signed(), s.Cipher())
		}
	})
}

func TestBindFails(t *testing.T) {
	enc := negotiate(smb2.SMB300, smb2.CapEncryption)
	signedBadly := func(f *fake, h *smb2.Header, _ []byte) {
		m := f.response(h, smb2.StatusSuccess, (&smb2.SessionSetupResponse{}).Encode())
		le.PutUint32(m[16:], le.Uint32(m[16:])|smb2.FlagSigned)
		f.send(m)
	}
	tests := []struct {
		name   string
		sc     script
		cancel bool
		err    error
	}{
		{name: "dial fails", cancel: true, err: context.Canceled},
		{name: "negotiate refused", sc: script{smb2.Negotiate: fail(smb2.StatusAccessDenied)}, err: smb2.StatusAccessDenied},
		{name: "other cipher", sc: script{smb2.Negotiate: negotiate(smb2.SMB300, 0)}, err: ErrNoMultichannel},
		{name: "unsigned binding", sc: script{smb2.Negotiate: enc}, err: errMsg("not signed")},
		{name: "bad binding signature", sc: script{smb2.Negotiate: enc, smb2.SessionSetup: signedBadly},
			err: channel.ErrBadSignature},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := dialFake(t, &Dialer{Auth: keyed}, with(script{smb2.Negotiate: enc}))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			ch, err := s.Bind(ctx, &Dialer{Auth: keyed}, listenFake(t, with(tc.sc)))
			if err == nil {
				_ = ch.Close()
			}
			checkErr(t, err, tc.err)
		})
	}
}

func TestDialAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// No port: the dialer adds 445 before failing on the cancelled ctx.
	_, err := (&Dialer{}).Dial(ctx, "127.0.0.1")
	checkErr(t, err, context.Canceled)
}
