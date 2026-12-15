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
	"crypto/rand"
	"testing"
	"testing/synctest"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/smb2"
)

func encryptedScript() script {
	return script{smb2.Negotiate: negotiate(smb2.SMB300, smb2.CapEncryption), smb2.SessionSetup: encryptedSetup}
}

func signedScript() script {
	return script{smb2.Negotiate: negotiateMode(smb2.SMB210, 0, smb2.SigningRequired)}
}

func TestConnRejectsBadResponses(t *testing.T) {
	signed := func(f *fake, h *smb2.Header) []byte {
		m := f.response(h, smb2.StatusSuccess, smb2.EncodeEmpty())
		le.PutUint32(m[16:], le.Uint32(m[16:])|smb2.FlagSigned)
		return m
	}
	tests := []struct {
		name   string
		sc     script
		answer func(f *fake, h *smb2.Header) []byte
		err    error
	}{
		{name: "short transform", err: smb2.ErrMalformed,
			answer: func(*fake, *smb2.Header) []byte { return append(smb2.TransformProtocolID[:], 0, 0, 0, 0) }},
		{name: "transform for unknown session", err: errMsg("unknown session"),
			answer: func(*fake, *smb2.Header) []byte { return (&smb2.TransformHeader{SessionID: 99}).Encode() }},
		{name: "transform that does not decrypt", sc: encryptedScript(), err: errMsg("decrypt"),
			answer: func(*fake, *smb2.Header) []byte {
				th := &smb2.TransformHeader{SessionID: fakeSessionID, OriginalMessageSize: 64, Flags: 1}
				return append(th.Encode(), make([]byte, 64)...)
			}},
		{name: "corrupt compression", err: errMsg("corrupt"),
			answer: func(*fake, *smb2.Header) []byte {
				return append(smb2.CompressionProtocolID[:], 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0, 0, 0, 0, 0)
			}},
		{name: "short frame", err: smb2.ErrMalformed,
			answer: func(*fake, *smb2.Header) []byte { return []byte{1, 2, 3} }},
		{name: "not a header", err: smb2.ErrMalformed,
			answer: func(*fake, *smb2.Header) []byte { return make([]byte, smb2.HeaderSize) }},
		{name: "request from the server", err: errMsg("server sent a request"),
			answer: func(f *fake, h *smb2.Header) []byte {
				return append((&smb2.Header{Command: smb2.Echo, MessageID: h.MessageID}).Append(nil), smb2.EncodeEmpty()...)
			}},
		{name: "unknown message", err: errMsg("unknown message"),
			answer: func(f *fake, h *smb2.Header) []byte {
				rh := &smb2.Header{Command: smb2.Echo, Flags: smb2.FlagServerToRedir, MessageID: h.MessageID + 100}
				return append(rh.Append(nil), smb2.EncodeEmpty()...)
			}},
		{name: "bad signature", sc: signedScript(), answer: signed, err: channel.ErrBadSignature},
		{name: "unsigned on a signed session", sc: signedScript(), err: errMsg("unsigned"),
			answer: func(f *fake, h *smb2.Header) []byte { return f.response(h, smb2.StatusSuccess, smb2.EncodeEmpty()) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc := with(tc.sc)
			sc[smb2.Echo] = func(f *fake, h *smb2.Header, _ []byte) { f.raw(tc.answer(f, h)) }
			s := dialFake(t, &Dialer{Auth: keyed}, sc)
			checkErr(t, s.Echo(ctxT(t)), tc.err)
			checkErr(t, s.Echo(ctxT(t)), tc.err)
		})
	}
}

func TestConnLost(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		s := dialFake(t, &Dialer{Auth: keyed}, with(script{smb2.Echo: hangup}))
		checkErr(t, s.Echo(ctxT(t)), ErrClosed)
	})
	t.Run("write", func(t *testing.T) {
		d := &Dialer{Auth: keyed}
		s, err := d.DialConn(ctxT(t), breakAfter(serveFake(t, defaults()), 2), "srv")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		checkErr(t, s.Echo(ctxT(t)), errBoom)
		checkErr(t, s.Echo(ctxT(t)), ErrClosed)
	})
}

func TestConnCreditsExhausted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := dialFake(t, &Dialer{Auth: keyed}, defaults())
		s.c.mu.Lock()
		s.c.credits = 0
		s.c.mu.Unlock()
		ctx, cancel := context.WithCancel(context.Background())
		errc := make(chan error, 1)
		go func() { errc <- s.Echo(ctx) }()
		synctest.Wait()
		cancel()
		checkErr(t, <-errc, context.Canceled)
	})
}

func TestConnCancelEncrypted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cancels := make(chan *smb2.Header, 1)
		sc := with(encryptedScript())
		sc[smb2.ChangeNotify] = func(f *fake, h *smb2.Header, _ []byte) {
			rh := &smb2.Header{Command: h.Command, Status: smb2.StatusPending, Credits: 1, MessageID: h.MessageID,
				Flags: smb2.FlagServerToRedir | smb2.FlagAsyncCommand, AsyncID: 5, SessionID: h.SessionID}
			f.send(append(rh.Append(nil), (&smb2.ErrorResponse{}).Encode()...))
		}
		sc[smb2.Cancel] = func(f *fake, h *smb2.Header, _ []byte) { cancels <- h }
		s := dialFake(t, &Dialer{Auth: keyed}, sc)
		if !s.Encrypted() {
			t.Fatal("session is not encrypted")
		}
		ctx := ctxT(t)
		sh, err := s.Mount(ctx, "data")
		if err != nil {
			t.Fatal(err)
		}
		f, err := sh.Open(ctx, "dir")
		if err != nil {
			t.Fatal(err)
		}
		nctx, cancel := context.WithCancel(ctx)
		errc := make(chan error, 1)
		go func() {
			_, err := f.Notify(nctx, smb2.FileNotifyChangeFileName, false)
			errc <- err
		}()
		synctest.Wait()
		cancel()
		checkErr(t, <-errc, context.Canceled)
		if h := <-cancels; !h.IsAsync() || h.AsyncID != 5 {
			t.Fatalf("cancel sent for %+v, want async id 5", h)
		}
	})
}

// A response can land between ctx expiring and wait looking at the call.
func TestConnWaitAfterResponse(t *testing.T) {
	s := dialFake(t, &Dialer{Auth: keyed}, defaults())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	want := &response{}
	for range 64 {
		cl := &call{ch: make(chan *response, 1)}
		cl.ch <- want
		if got, err := s.c.wait(ctx, 1<<40, cl, s); got != want || err != nil {
			t.Fatalf("wait = %v, %v", got, err)
		}
	}
}

func TestConnIncompressibleWrite(t *testing.T) {
	comp := smb2.NegotiateContext{Type: smb2.CompressionCapabilities,
		Data: (&smb2.CompressionCaps{Algorithms: []uint16{smb2.CompressionLZ77}}).Encode()}
	s := dialFake(t, &Dialer{Auth: keyed, Compression: []uint16{smb2.CompressionLZ77}}, with(script{
		smb2.Negotiate:    negotiate(smb2.SMB311, 0, preauthCtx(), comp),
		smb2.SessionSetup: setup(smb2.SessionFlagIsGuest),
	}))
	ctx := ctxT(t)
	sh, err := s.Mount(ctx, "data")
	if err != nil {
		t.Fatal(err)
	}
	f, err := sh.Create(ctx, "f", &OpenOptions{DesiredAccess: smb2.GenericWrite, CreateDisposition: smb2.FileOpenIf})
	if err != nil {
		t.Fatal(err)
	}
	p := make([]byte, 2*minCompress)
	_, _ = rand.Read(p)
	if n, err := f.WriteAt(p, 0); n != len(p) || err != nil {
		t.Fatalf("WriteAt = %d, %v", n, err)
	}
}
