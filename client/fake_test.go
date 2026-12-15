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
	"encoding/asn1"
	"errors"
	"maps"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
)

// The fake server answers each request through a responder looked up by
// command, so a test only scripts the exchange it is about.

const fakeSessionID = 0x77

var (
	fakeGUID = smb2.GUID{1, 2, 3}
	testKey  = []byte("0123456789abcdef")
	fakeFID  = smb2.FileID{9}
	errBoom  = errors.New("boom")
)

type responder func(f *fake, h *smb2.Header, msg []byte)

type script map[smb2.Command]responder

type fake struct {
	srv net.Conn
	sc  script
	// in opens client frames and out seals replies once a responder
	// turned encryption on.
	in, out *channel.Cipher
	// negReq and negResp feed a 3.1.1 preauth hash.
	negReq, negResp []byte
}

// serveFake runs a fake server on one end of a pipe and returns the other.
func serveFake(t *testing.T, sc script) net.Conn {
	cli, srv := net.Pipe()
	f := &fake{srv: srv, sc: sc}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.loop()
	}()
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
		<-done
	})
	return cli
}

// listenFake serves the script on a loopback listener, for Bind which
// dials by address.
func listenFake(t *testing.T, sc script) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				(&fake{srv: nc, sc: sc}).loop()
				_ = nc.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		wg.Wait()
	})
	return l.Addr().String()
}

func (f *fake) loop() {
	for {
		frame, err := channel.ReadFrame(f.srv)
		if err != nil {
			return
		}
		if f.in != nil && len(frame) >= 4 && [4]byte(frame[:4]) == smb2.TransformProtocolID {
			if frame, err = f.in.Open(frame); err != nil {
				return
			}
		}
		msgs, err := smb2.SplitCompound(frame)
		if err != nil {
			return
		}
		for _, m := range msgs {
			h, err := smb2.DecodeHeader(m)
			if err != nil {
				return
			}
			if r := f.sc[h.Command]; r != nil {
				r(f, h, m)
			} else if h.Command != smb2.Cancel {
				f.reply(h, smb2.StatusNotSupported, nil)
			}
		}
	}
}

func (f *fake) response(h *smb2.Header, st smb2.Status, body []byte) []byte {
	if body == nil {
		body = (&smb2.ErrorResponse{}).Encode()
	}
	credits := max(h.CreditCharge, 1)
	if h.Command == smb2.Negotiate {
		credits = 64
	}
	rh := smb2.Header{Command: h.Command, Status: st, Credits: credits, Flags: smb2.FlagServerToRedir,
		MessageID: h.MessageID, TreeID: h.TreeID, SessionID: h.SessionID}
	switch h.Command {
	case smb2.SessionSetup:
		rh.SessionID = fakeSessionID
	case smb2.TreeConnect:
		rh.TreeID = 1
	}
	return append(rh.Append(nil), body...)
}

func (f *fake) reply(h *smb2.Header, st smb2.Status, body []byte) {
	f.send(f.response(h, st, body))
}

func (f *fake) send(msg []byte) {
	if f.out != nil {
		msg = f.out.Seal(fakeSessionID, msg)
	}
	f.raw(msg)
}

func (f *fake) raw(frame []byte) { _ = channel.WriteFrame(f.srv, frame) }

func ok(body []byte) responder { return reply(smb2.StatusSuccess, body) }

func fail(st smb2.Status) responder { return reply(st, nil) }

func reply(st smb2.Status, body []byte) responder {
	return func(f *fake, h *smb2.Header, _ []byte) { f.reply(h, st, body) }
}

// seq answers the nth request with rs[n], repeating the last one.
func seq(rs ...responder) responder {
	n := 0
	return func(f *fake, h *smb2.Header, msg []byte) {
		r := rs[min(n, len(rs)-1)]
		n++
		r(f, h, msg)
	}
}

func hangup(f *fake, _ *smb2.Header, _ []byte) { _ = f.srv.Close() }

// ioctls routes IOCTL requests by control code.
func ioctls(m map[uint32]responder) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		req, err := smb2.DecodeIoctlRequest(msg)
		if r := m[req.CtlCode]; err == nil && r != nil {
			r(f, h, msg)
			return
		}
		f.reply(h, smb2.StatusNotSupported, nil)
	}
}

func ioctlOut(out []byte) []byte { return (&smb2.IoctlResponse{Output: out}).Encode() }

func buffer(b []byte) []byte { return (&smb2.BufferResponse{Buffer: b}).Encode() }

func allInfo(attrs uint32, size uint64) []byte {
	return buffer((&smb2.FileAllInfo{Basic: smb2.FileBasicInfo{FileAttributes: attrs},
		Standard: smb2.FileStandardInfo{EndOfFile: size}}).Encode())
}

func treeResp(shareType uint8, flags uint32) []byte {
	return (&smb2.TreeConnectResponse{ShareType: shareType, ShareFlags: flags}).Encode()
}

func negotiate(d smb2.Dialect, caps uint32, ctxs ...smb2.NegotiateContext) responder {
	return negotiateMode(d, caps, 0, ctxs...)
}

func negotiateMode(d smb2.Dialect, caps uint32, mode uint16, ctxs ...smb2.NegotiateContext) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		resp := f.response(h, smb2.StatusSuccess, (&smb2.NegotiateResponse{DialectRevision: d, SecurityMode: mode,
			ServerGUID: fakeGUID, Capabilities: caps | smb2.CapLargeMTU | smb2.CapLeasing,
			MaxTransactSize: 1 << 20, MaxReadSize: 1 << 20, MaxWriteSize: 1 << 20, Contexts: ctxs}).Encode())
		f.negReq, f.negResp = msg, resp
		f.send(resp)
	}
}

func preauthCtx() smb2.NegotiateContext {
	return smb2.NegotiateContext{Type: smb2.PreauthIntegrityCapabilities,
		Data: (&smb2.PreauthIntegrity{HashAlgorithms: []uint16{smb2.HashSHA512}, Salt: make([]byte, 32)}).Encode()}
}

func setup(flags uint16) responder {
	return ok((&smb2.SessionSetupResponse{SessionFlags: flags}).Encode())
}

// encryptedSetup completes a 3.0 session that encrypts all its traffic.
func encryptedSetup(f *fake, h *smb2.Header, _ []byte) {
	keys := channel.DeriveKeys(smb2.SMB300, testKey, smb2.AES128CCM, nil)
	f.reply(h, smb2.StatusSuccess, (&smb2.SessionSetupResponse{SessionFlags: smb2.SessionFlagEncryptData}).Encode())
	f.in, _ = channel.NewCipher(smb2.AES128CCM, keys.Encryption)
	f.out, _ = channel.NewCipher(smb2.AES128CCM, keys.Decryption)
}

func writeAll(f *fake, h *smb2.Header, msg []byte) {
	req, err := smb2.DecodeWriteRequest(msg)
	if err != nil {
		f.reply(h, smb2.StatusInvalidParameter, nil)
		return
	}
	f.reply(h, smb2.StatusSuccess, (&smb2.WriteResponse{Count: uint32(len(req.Data))}).Encode())
}

// defaults is a server that accepts everything without doing anything.
func defaults() script {
	empty := ok(smb2.EncodeEmpty())
	return script{
		smb2.Negotiate:      negotiate(smb2.SMB210, 0),
		smb2.SessionSetup:   setup(0),
		smb2.Logoff:         empty,
		smb2.Echo:           empty,
		smb2.Flush:          empty,
		smb2.Lock:           empty,
		smb2.TreeConnect:    ok(treeResp(smb2.ShareTypeDisk, 0)),
		smb2.TreeDisconnect: empty,
		smb2.Create:         ok((&smb2.CreateResponse{FileID: fakeFID}).Encode()),
		smb2.Close:          ok((&smb2.CloseResponse{}).Encode()),
		smb2.SetInfo:        ok(smb2.EncodeSetInfoResponse()),
		smb2.Write:          writeAll,
	}
}

func with(over script) script {
	s := defaults()
	maps.Copy(s, over)
	return s
}

// testMech is a GSS mechanism that is done after one token.
type testMech struct{ key []byte }

func (testMech) OID() asn1.ObjectIdentifier        { return spnego.OIDNTLMSSP }
func (testMech) Step([]byte) ([]byte, bool, error) { return []byte("token"), true, nil }
func (m testMech) SessionKey() []byte              { return m.key }
func (testMech) MIC([]byte) []byte                 { return nil }
func (testMech) VerifyMIC(msg, mic []byte) bool    { return true }

type testAuth struct {
	mechs []spnego.Mech
	err   error
}

func (a testAuth) Mechs(string) ([]spnego.Mech, error) { return a.mechs, a.err }

var keyed = testAuth{mechs: []spnego.Mech{testMech{key: testKey}}}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx
}

// dialFake sets up a session with the fake server.
func dialFake(t *testing.T, d *Dialer, sc script) *Session {
	t.Helper()
	s, err := d.DialConn(ctxT(t), serveFake(t, sc), "srv")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// fakeShare mounts a share on a keyed 2.1 session, which neither signs nor
// validates the negotiation.
func fakeShare(t *testing.T, sc script) *Share {
	t.Helper()
	sh, err := dialFake(t, &Dialer{Auth: keyed}, sc).Mount(ctxT(t), "data")
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	return sh
}

// brokenConn fails its writes once ok of them went through.
type brokenConn struct {
	net.Conn
	ok atomic.Int32
}

func (b *brokenConn) Write(p []byte) (int, error) {
	if b.ok.Add(-1) < 0 {
		return 0, errBoom
	}
	return b.Conn.Write(p)
}

func breakAfter(nc net.Conn, ok int32) net.Conn {
	b := &brokenConn{Conn: nc}
	b.ok.Store(ok)
	return b
}

// errMsg matches errors by message, for those without a sentinel.
type errMsg string

func (e errMsg) Error() string { return string(e) }

func checkErr(t *testing.T, err, want error) {
	t.Helper()
	switch m, isMsg := want.(errMsg); {
	case want == nil:
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	case isMsg:
		if err == nil || !strings.Contains(err.Error(), string(m)) {
			t.Fatalf("error %v, want one containing %q", err, m)
		}
	case !errors.Is(err, want):
		t.Fatalf("error %v, want %v", err, want)
	}
}

// opCase runs one operation against a share of the fake server.
type opCase struct {
	name string
	sc   script
	run  func(ctx context.Context, sh *Share) (any, error)
	want any
	err  error
}

func runOps(t *testing.T, tests []opCase, share func(*testing.T, script) *Share) {
	t.Helper()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.run(ctxT(t), share(t, with(tc.sc)))
			checkErr(t, err, tc.err)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}

// onFile opens "f" and runs fn on it.
func onFile(fn func(ctx context.Context, f *File) (any, error)) func(context.Context, *Share) (any, error) {
	return func(ctx context.Context, sh *Share) (any, error) {
		f, err := sh.Open(ctx, "f")
		if err != nil {
			return nil, err
		}
		return fn(ctx, f)
	}
}

// only and only2 adapt calls made for their error to opCase.run.
func only(err error) (any, error) { return nil, err }

func only2[T any](_ T, err error) (any, error) { return nil, err }
