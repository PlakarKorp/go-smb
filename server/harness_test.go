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
	"encoding/binary"
	"errors"
	"io/fs"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/internal/compress"
	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

var le = binary.LittleEndian

type fsMode = fs.FileMode

const (
	testUser = "testuser"
	testPass = "testpass"
)

func accounts(user, _ string) ([]byte, bool) {
	if strings.EqualFold(user, testUser) {
		return ntlm.NTHash(testPass), true
	}
	return nil, false
}

// newServer returns a server with one memfs share "data", adjusted by mod.
func newServer(t *testing.T, mod func(*server.Server)) (*server.Server, string) {
	t.Helper()
	srv := &server.Server{Accounts: accounts, Logf: func(string, ...any) {},
		Shares: []*server.Share{{Name: "data", FS: memfs.New()}}}
	if mod != nil {
		mod(srv)
	}
	return srv, serve(t, srv)
}

func serve(t *testing.T, srv *server.Server) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		_ = srv.Close() // Serve reports the shutdown
		if err := <-done; !errors.Is(err, server.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	})
	return l.Addr().String()
}

// client speaks raw SMB2 to the server.
type client struct {
	t       *testing.T
	nc      net.Conn
	next    uint64
	sess    uint64
	tree    uint32
	guid    smb2.GUID
	dialect smb2.Dialect
	neg     *smb2.NegotiateResponse
	cipher  uint16
	sigAlg  uint16
	preauth channel.Preauth
	keyFull []byte
	keys    channel.Keys
	signer  *channel.Signer
	sign    bool
	enc     *channel.Cipher
	dec     *channel.Cipher
	encrypt bool
	// breaks collects unsolicited OPLOCK_BREAK messages seen by call.
	breaks [][]byte
	// lastAsync is the AsyncID of the last interim response call skipped.
	lastAsync uint64
	// prev is sent as PreviousSessionId by login.
	prev uint64
	// early holds final responses that arrived before they were awaited.
	early map[uint64][]byte
}

func dial(t *testing.T, addr string) *client {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = nc.SetDeadline(time.Now().Add(20 * time.Second)) // a hung server fails the test, not the run
	t.Cleanup(func() { _ = nc.Close() })
	c := &client{t: t, nc: nc}
	c.guid[0] = 0x42
	return c
}

// build encodes a request with the next message id; mods may rewrite the
// header before it is signed.
func (c *client) build(cmd smb2.Command, body []byte, mods ...func(*smb2.Header)) []byte {
	h := smb2.Header{CreditCharge: 1, Command: cmd, Credits: 256, MessageID: c.next, SessionID: c.sess, TreeID: c.tree}
	for _, m := range mods {
		m(&h)
	}
	if h.CreditCharge == 0 {
		c.next++
	} else if h.MessageID == c.next {
		c.next += uint64(h.CreditCharge)
	}
	msg := append(h.Append(nil), body...)
	if c.sign && c.signer != nil && h.Flags&smb2.FlagSigned == 0 {
		if err := c.signer.Sign(msg); err != nil {
			c.t.Fatal(err)
		}
	}
	return msg
}

// compound joins messages built unsigned, then signs each one.
func (c *client) compound(msgs ...[]byte) []byte {
	var out []byte
	for i, m := range msgs {
		m = append([]byte(nil), m...)
		if i < len(msgs)-1 {
			for len(m)%8 != 0 {
				m = append(m, 0)
			}
			le.PutUint32(m[20:24], uint32(len(m)))
		}
		if c.sign && c.signer != nil {
			_ = c.signer.Sign(m)
		}
		out = append(out, m...)
	}
	return out
}

func (c *client) write(payload []byte) {
	c.t.Helper()
	if c.encrypt {
		payload = c.enc.Seal(c.sess, payload)
	}
	if err := channel.WriteFrame(c.nc, payload); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

func (c *client) writeRaw(payload []byte) {
	c.t.Helper()
	if err := channel.WriteFrame(c.nc, payload); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

// readFrame returns the messages of the next frame.
func (c *client) readFrame() [][]byte {
	c.t.Helper()
	frame, err := channel.ReadFrame(c.nc)
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	if bytes.HasPrefix(frame, smb2.TransformProtocolID[:]) {
		if frame, err = c.dec.Open(frame); err != nil {
			c.t.Fatalf("decrypt: %v", err)
		}
	}
	if bytes.HasPrefix(frame, smb2.CompressionProtocolID[:]) {
		if frame, err = compress.Decode(frame); err != nil {
			c.t.Fatalf("decompress: %v", err)
		}
	}
	msgs, err := smb2.SplitCompound(frame)
	if err != nil {
		c.t.Fatalf("split: %v", err)
	}
	return msgs
}

// recv returns the final response to message id, skipping interim
// responses and collecting breaks.
func (c *client) recv(id uint64) (*smb2.Header, []byte) {
	c.t.Helper()
	if m, ok := c.early[id]; ok {
		delete(c.early, id)
		return hdr(c.t, m), m
	}
	for {
		msgs := c.readFrame()
		for i, m := range msgs {
			h := hdr(c.t, m)
			if h.MessageID == 0xffffffffffffffff && h.Command == smb2.OplockBreak {
				c.breaks = append(c.breaks, m)
				continue
			}
			if h.MessageID != id && (h.Status != smb2.StatusPending || !h.IsAsync()) {
				if c.early == nil {
					c.early = map[uint64][]byte{}
				}
				c.early[h.MessageID] = m
				continue
			}
			if h.MessageID != id {
				c.t.Fatalf("interim response to %d (%v), want %d", h.MessageID, h.Command, id)
			}
			if h.Status == smb2.StatusPending && h.IsAsync() {
				c.lastAsync = h.AsyncID
				continue
			}
			for _, rest := range msgs[i+1:] {
				if c.early == nil {
					c.early = map[uint64][]byte{}
				}
				c.early[hdr(c.t, rest).MessageID] = rest
			}
			return h, m
		}
	}
}

// interim reads the STATUS_PENDING response to id.
func (c *client) interim(id uint64) uint64 {
	c.t.Helper()
	msgs := c.readFrame()
	h := hdr(c.t, msgs[0])
	if h.MessageID != id || h.Status != smb2.StatusPending || !h.IsAsync() {
		c.t.Fatalf("interim: got %d %v, want pending for %d", h.MessageID, h.Status, id)
	}
	return h.AsyncID
}

func hdr(t *testing.T, m []byte) *smb2.Header {
	t.Helper()
	h, err := smb2.DecodeHeader(m)
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	return h
}

// call sends one request and returns its final response.
func (c *client) call(cmd smb2.Command, body []byte, mods ...func(*smb2.Header)) (*smb2.Header, []byte) {
	c.t.Helper()
	msg := c.build(cmd, body, mods...)
	c.write(msg)
	return c.recv(hdr(c.t, msg).MessageID)
}

// status sends one request and returns the status of its response.
func (c *client) status(cmd smb2.Command, body []byte, mods ...func(*smb2.Header)) smb2.Status {
	c.t.Helper()
	h, _ := c.call(cmd, body, mods...)
	return h.Status
}

// closed asserts the server dropped the connection.
func (c *client) closed() {
	c.t.Helper()
	for {
		if _, err := channel.ReadFrame(c.nc); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				c.t.Fatal("connection still open")
			}
			return
		}
	}
}

func want(t *testing.T, got, want smb2.Status) {
	t.Helper()
	if got != want {
		t.Fatalf("status %v (%#x), want %v (%#x)", got, uint32(got), want, uint32(want))
	}
}

func preauthCtx() smb2.NegotiateContext {
	return smb2.NegotiateContext{Type: smb2.PreauthIntegrityCapabilities,
		Data: (&smb2.PreauthIntegrity{HashAlgorithms: []uint16{smb2.HashSHA512}, Salt: make([]byte, 32)}).Encode()}
}

func idList(typ uint16, ids ...uint16) smb2.NegotiateContext {
	return smb2.NegotiateContext{Type: typ, Data: smb2.EncodeIDList(ids)}
}

// negReq is a 3.1.1 NEGOTIATE offering AES-128-GCM.
func (c *client) negReq(dialects ...smb2.Dialect) *smb2.NegotiateRequest {
	if len(dialects) == 0 {
		dialects = []smb2.Dialect{smb2.SMB202, smb2.SMB210, smb2.SMB300, smb2.SMB302, smb2.SMB311}
	}
	r := &smb2.NegotiateRequest{SecurityMode: smb2.SigningEnabled, Capabilities: smb2.CapEncryption | smb2.CapLargeMTU,
		ClientGUID: c.guid, Dialects: dialects}
	for _, d := range dialects {
		if d == smb2.SMB311 {
			r.Contexts = []smb2.NegotiateContext{preauthCtx(), idList(smb2.EncryptionCapabilities, smb2.AES128GCM)}
		}
	}
	return r
}

// negotiate runs NEGOTIATE and records what the client needs to know.
func (c *client) negotiate(req *smb2.NegotiateRequest) smb2.Status {
	c.t.Helper()
	msg := c.build(smb2.Negotiate, req.Encode())
	c.write(msg)
	h, resp := c.recv(hdr(c.t, msg).MessageID)
	if h.Status != 0 {
		return h.Status
	}
	nr, err := smb2.DecodeNegotiateResponse(resp)
	if err != nil {
		c.t.Fatal(err)
	}
	c.neg, c.dialect = nr, nr.DialectRevision
	switch {
	case c.dialect == smb2.SMB311:
		c.preauth.Update(msg)
		c.preauth.Update(resp)
		c.sigAlg = smb2.AESCMAC
		for _, nc := range nr.Contexts {
			ids, _ := smb2.DecodeIDList(nc.Data)
			switch nc.Type {
			case smb2.EncryptionCapabilities:
				c.cipher = ids[0]
			case smb2.SigningCapabilities:
				c.sigAlg = ids[0]
			}
		}
	case c.dialect >= smb2.SMB300:
		c.sigAlg = smb2.AESCMAC
		if nr.Capabilities&smb2.CapEncryption != 0 {
			c.cipher = smb2.AES128CCM
		}
	default:
		c.sigAlg = smb2.HMACSHA256
	}
	return 0
}

func ntlmUser(user, pass string) *ntlm.Client {
	return &ntlm.Client{User: user, Password: pass, TargetSPN: "cifs/test"}
}

// login runs SESSION_SETUP with cl and derives the session keys.
func (c *client) login(cl *ntlm.Client) smb2.Status {
	c.t.Helper()
	return c.loginMechs(spnego.NTLMInitiator{Client: cl})
}

// loginMechs runs SESSION_SETUP over SPNEGO with mechs.
func (c *client) loginMechs(mechs ...spnego.Mech) smb2.Status {
	c.t.Helper()
	ini := &spnego.Initiator{Mechs: mechs}
	tok, _, err := ini.Step(c.neg.SecurityBuffer)
	if err != nil {
		c.t.Fatal(err)
	}
	pre := c.preauth
	for {
		msg := c.build(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityMode: 1, SecurityBuffer: tok, PreviousSessionID: c.prev}).Encode())
		c.write(msg)
		h, resp := c.recv(hdr(c.t, msg).MessageID)
		if c.sess == 0 {
			c.sess = h.SessionID
		}
		if c.dialect == smb2.SMB311 {
			pre.Update(msg)
		}
		switch h.Status {
		case smb2.StatusMoreProcessingRequired:
			if c.dialect == smb2.SMB311 {
				pre.Update(resp)
			}
			sr, err := smb2.DecodeSessionSetupResponse(resp)
			if err != nil {
				c.t.Fatal(err)
			}
			if tok, _, err = ini.Step(sr.SecurityBuffer); err != nil {
				c.t.Fatal(err)
			}
			continue
		case 0:
		default:
			return h.Status
		}
		sr, err := smb2.DecodeSessionSetupResponse(resp)
		if err != nil {
			c.t.Fatal(err)
		}
		if len(sr.SecurityBuffer) > 0 {
			_, _, _ = ini.Step(sr.SecurityBuffer)
		}
		full := ini.SessionKey()
		if len(full) == 0 || sr.SessionFlags&(smb2.SessionFlagIsGuest|smb2.SessionFlagIsNull) != 0 {
			return 0
		}
		if c.signer != nil {
			// Reauthentication keeps the session's keys.
			if err := c.signer.Verify(resp); err != nil {
				c.t.Fatalf("session setup response: %v", err)
			}
			return 0
		}
		c.keyFull = full
		c.keys = channel.DeriveKeys(c.dialect, full, c.cipher, pre[:])
		c.signer = &channel.Signer{Algorithm: c.sigAlg, Key: c.keys.Signing}
		if err := c.signer.Verify(resp); err != nil {
			c.t.Fatalf("session setup response: %v", err)
		}
		if c.cipher != 0 && c.dialect >= smb2.SMB300 {
			c.enc, _ = channel.NewCipher(c.cipher, c.keys.Encryption)
			c.dec, _ = channel.NewCipher(c.cipher, c.keys.Decryption)
		}
		c.sign = true
		return 0
	}
}

func (c *client) treeConnect(share string) smb2.Status {
	c.t.Helper()
	h, resp := c.call(smb2.TreeConnect, (&smb2.TreeConnectRequest{Path: `\\127.0.0.1\` + share}).Encode())
	if h.Status == 0 {
		c.tree = h.TreeID
		if _, err := smb2.DecodeTreeConnectResponse(resp); err != nil {
			c.t.Fatal(err)
		}
	}
	return h.Status
}

// connect dials, negotiates 3.1.1, logs in and connects to share "data".
func connect(t *testing.T, addr string) *client {
	t.Helper()
	c := dial(t, addr)
	want(t, c.negotiate(c.negReq()), 0)
	want(t, c.login(ntlmUser(testUser, testPass)), 0)
	want(t, c.treeConnect("data"), 0)
	return c
}

// createReq opens name for read/write, creating it.
func createReq(name string) *smb2.CreateRequest {
	return &smb2.CreateRequest{ImpersonationLevel: smb2.Impersonation, DesiredAccess: smb2.GenericRead | smb2.GenericWrite | smb2.Delete,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete, CreateDisposition: smb2.FileOpenIf, Name: name}
}

func dirReq(name string) *smb2.CreateRequest {
	r := createReq(name)
	r.CreateOptions = smb2.FileDirectoryFile
	r.DesiredAccess = smb2.GenericRead | smb2.Delete
	return r
}

// open runs CREATE and returns the response.
func (c *client) open(req *smb2.CreateRequest) (smb2.Status, *smb2.CreateResponse) {
	c.t.Helper()
	h, resp := c.call(smb2.Create, req.Encode())
	if h.Status != 0 {
		return h.Status, nil
	}
	cr, err := smb2.DecodeCreateResponse(resp)
	if err != nil {
		c.t.Fatal(err)
	}
	return 0, cr
}

// mustOpen runs CREATE and fails the test unless it succeeds.
func (c *client) mustOpen(req *smb2.CreateRequest) smb2.FileID {
	c.t.Helper()
	st, cr := c.open(req)
	want(c.t, st, 0)
	return cr.FileID
}

func (c *client) closeFile(fid smb2.FileID) smb2.Status {
	c.t.Helper()
	return c.status(smb2.Close, (&smb2.CloseRequest{FileID: fid}).Encode())
}

func (c *client) writeAt(fid smb2.FileID, off uint64, data []byte) smb2.Status {
	c.t.Helper()
	return c.status(smb2.Write, (&smb2.WriteRequest{FileID: fid, Offset: off, Data: data}).Encode())
}

func (c *client) ioctl(fid smb2.FileID, code uint32, in []byte, max uint32) (*smb2.Header, []byte) {
	c.t.Helper()
	return c.call(smb2.Ioctl, (&smb2.IoctlRequest{CtlCode: code, FileID: fid, Input: in, MaxOutputResponse: max,
		Flags: smb2.IoctlIsFSCTL}).Encode())
}

func (c *client) queryInfo(fid smb2.FileID, typ, class uint8, max uint32) (*smb2.Header, []byte) {
	c.t.Helper()
	return c.call(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: typ, FileInfoClass: class, OutputBufferLength: max,
		FileID: fid}).Encode())
}

func (c *client) setInfo(fid smb2.FileID, typ, class uint8, buf []byte) smb2.Status {
	c.t.Helper()
	return c.status(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: typ, FileInfoClass: class, Buffer: buf, FileID: fid}).Encode())
}

// errFS wraps a vfs.FS and fails the named operations.
type errFS struct {
	vfs.FS
	mu   sync.Mutex
	fail map[string]error
}

func (e *errFS) err(op string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.fail[op]
}

// set fails op with err until the returned function runs.
func (e *errFS) set(op string, err error) func() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fail == nil {
		e.fail = map[string]error{}
	}
	e.fail[op] = err
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		delete(e.fail, op)
	}
}

func (e *errFS) Stat(name string) (*vfs.Info, error) {
	if err := e.err("stat:" + name); err != nil {
		return nil, err
	}
	fi, err := e.FS.Stat(name)
	if err == nil && e.err("notimes:"+name) != nil {
		c := *fi
		c.BirthTime, c.AccessTime, c.ModTime, c.ChangeTime = time.Time{}, time.Time{}, time.Time{}, time.Time{}
		return &c, nil
	}
	return fi, err
}

func (e *errFS) OpenFile(name string, flag int, perm fsMode) (vfs.File, error) {
	if err := e.err("open"); err != nil {
		return nil, err
	}
	f, err := e.FS.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	return &errFile{File: f, fs: e}, nil
}

func (e *errFS) ReadDir(name string) ([]*vfs.Info, error) {
	if err := e.err("readdir"); err != nil {
		return nil, err
	}
	return e.FS.ReadDir(name)
}

func (e *errFS) Remove(name string) error {
	if err := e.err("remove"); err != nil {
		return err
	}
	return e.FS.Remove(name)
}

func (e *errFS) Chtimes(name string, a, m time.Time) error {
	if err := e.err("chtimes"); err != nil {
		return err
	}
	return e.FS.Chtimes(name, a, m)
}

func (e *errFS) Chmod(name string, mode fsMode) error {
	if err := e.err("chmod"); err != nil {
		return err
	}
	return e.FS.Chmod(name, mode)
}

func (e *errFS) Rename(o, n string) error {
	if err := e.err("rename"); err != nil {
		return err
	}
	return e.FS.Rename(o, n)
}

func (e *errFS) Mkdir(name string, mode fsMode) error {
	if err := e.err("mkdir"); err != nil {
		return err
	}
	return e.FS.Mkdir(name, mode)
}

type errFile struct {
	vfs.File
	fs *errFS
}

func (f *errFile) ReadAt(p []byte, off int64) (int, error) {
	if err := f.fs.err("read"); err != nil {
		return 0, err
	}
	return f.File.ReadAt(p, off)
}

func (f *errFile) WriteAt(p []byte, off int64) (int, error) {
	if err := f.fs.err("write"); err != nil {
		return 0, err
	}
	return f.File.WriteAt(p, off)
}

func (f *errFile) Stat() (*vfs.Info, error) {
	if err := f.fs.err("fstat"); err != nil {
		return nil, err
	}
	fi, err := f.File.Stat()
	if err == nil && f.fs.err("notimes:fstat") != nil {
		c := *fi
		c.BirthTime, c.AccessTime, c.ModTime, c.ChangeTime = time.Time{}, time.Time{}, time.Time{}, time.Time{}
		return &c, nil
	}
	return fi, err
}

func (f *errFile) Truncate(n int64) error {
	if err := f.fs.err("truncate"); err != nil {
		return err
	}
	return f.File.Truncate(n)
}

func (f *errFile) Sync() error {
	if err := f.fs.err("sync"); err != nil {
		return err
	}
	return f.File.Sync()
}

func (f *errFile) Close() error {
	if err := f.fs.err("close"); err != nil {
		_ = f.File.Close() // the injected error is what the test checks
		return err
	}
	return f.File.Close()
}

// nopListener fails every Accept.
type nopListener struct{}

func (nopListener) Accept() (net.Conn, error) { return nil, errors.New("no connections") }
func (nopListener) Close() error              { return nil }
func (nopListener) Addr() net.Addr            { return &net.TCPAddr{} }

// richFS adds the optional capabilities memfs lacks.
type richFS struct {
	*memfs.FS
	mu    sync.Mutex
	sd    map[string][]byte
	snaps []time.Time
	fail  error
	// sdFail fails GetSecurity alone: every CREATE reads descriptors.
	sdFail error
}

func newRichFS() *richFS { return &richFS{FS: memfs.New(), sd: map[string][]byte{}} }

func (r *richFS) SetAttributes(string, uint32) error { return r.fail }

func (r *richFS) GetSecurity(name string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sd[name], r.sdFail
}

func (r *richFS) SetSecurity(name string, sd []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sd[name] = append([]byte(nil), sd...)
	return r.fail
}

func (r *richFS) Statfs() (*vfs.FsInfo, error) {
	if r.fail != nil {
		return nil, r.fail
	}
	return &vfs.FsInfo{TotalBytes: 1 << 30, FreeBytes: 1 << 29, AvailableBytes: 1 << 29, BlockSize: 4096}, nil
}

func (r *richFS) Snapshots() ([]time.Time, error) { return r.snaps, r.fail }

func (r *richFS) At(t time.Time) (vfs.FS, error) {
	for _, s := range r.snaps {
		if s.Equal(t) {
			return r.FS, nil
		}
	}
	return nil, fs.ErrNotExist
}

// streamErrFS is errFS keeping the wrapped memfs's streams, links and
// extended attributes.
type streamErrFS struct{ *errFS }

func (s streamErrFS) mem() *memfs.FS { return s.FS.(*memfs.FS) }

func (s streamErrFS) Link(o, n string) error {
	if err := s.err("link"); err != nil {
		return err
	}
	return s.mem().Link(o, n)
}

func (s streamErrFS) Symlink(o, n string) error {
	if err := s.err("symlink"); err != nil {
		return err
	}
	return s.mem().Symlink(o, n)
}

func (s streamErrFS) Readlink(n string) (string, error) {
	if err := s.err("readlink"); err != nil {
		return "", err
	}
	return s.mem().Readlink(n)
}

func (s streamErrFS) ListXattr(n string) ([]string, error) {
	if err := s.err("listxattr"); err != nil {
		return nil, err
	}
	return s.mem().ListXattr(n)
}

func (s streamErrFS) GetXattr(n, a string) ([]byte, error) {
	if err := s.err("getxattr"); err != nil {
		return nil, err
	}
	return s.mem().GetXattr(n, a)
}

func (s streamErrFS) SetXattr(n, a string, v []byte) error {
	if err := s.err("setxattr"); err != nil {
		return err
	}
	return s.mem().SetXattr(n, a, v)
}

func (s streamErrFS) RemoveXattr(n, a string) error {
	if err := s.err("removexattr"); err != nil {
		return err
	}
	return s.mem().RemoveXattr(n, a)
}

func (s streamErrFS) ListStreams(name string) ([]*vfs.Info, error) {
	if err := s.err("liststreams"); err != nil {
		return nil, err
	}
	return s.mem().ListStreams(name)
}

func (s streamErrFS) OpenStream(name, stream string, flag int) (vfs.File, error) {
	if err := s.err("openstream"); err != nil {
		return nil, err
	}
	return s.mem().OpenStream(name, stream, flag)
}

func (s streamErrFS) RemoveStream(name, stream string) error {
	return s.mem().RemoveStream(name, stream)
}

// testSD is a self-relative descriptor with an owner, a group, an empty
// SACL and an empty DACL.
func testSD() []byte {
	sid := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0}
	acl := []byte{2, 0, 8, 0, 0, 0, 0, 0}
	b := []byte{1, 0}
	b = le.AppendUint16(b, 0x8000|0x0004|0x0010|0x0001)
	b = le.AppendUint32(b, 20)
	b = le.AppendUint32(b, 36)
	b = le.AppendUint32(b, 52)
	b = le.AppendUint32(b, 60)
	b = append(b, sid...)
	b = append(b, sid...)
	b = append(b, acl...)
	return append(b, acl...)
}
