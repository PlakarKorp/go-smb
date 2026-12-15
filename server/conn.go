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

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/internal/compress"
	"github.com/PlakarKorp/go-smb/smb2"
)

var le = binary.LittleEndian

var randRead = rand.Read

const (
	maxIO      = 8 << 20
	creditMax  = 8192
	smb1Header = 32
)

// conn is one client connection.
type conn struct {
	srv *Server
	nc  net.Conn

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	wmu    sync.Mutex

	mu             sync.Mutex
	negotiated     bool
	dialect        smb2.Dialect
	clientGUID     smb2.GUID
	clientCaps     uint32
	clientMode     uint16
	clientDialects []smb2.Dialect
	serverMode     uint16
	capabilities   uint32
	cipherID       uint16
	signingAlg     uint16
	compression    []uint16
	compChained    bool
	posix          bool // SMB3 POSIX extensions negotiated
	preauth        channel.Preauth
	sessions       map[uint64]*binding
	async          map[uint64]*asyncOp
	seqLow         uint64
	seqMax         uint64
	used           map[uint64]struct{}
	closed         bool
	// authenticated is set by the first user, not guest or anonymous,
	// session; until then the connection is constrained.
	authenticated bool
}

// binding is a session as seen on one connection: its own signing key
// when the connection was bound to an existing session.
type binding struct {
	s       *session
	signer  *channel.Signer
	preauth channel.Preauth
	auth    *authenticator
	// binding is set while a new channel authenticates.
	binding bool
}

func newConn(s *Server, nc net.Conn) *conn {
	c := &conn{srv: s, nc: nc, sessions: map[uint64]*binding{}, async: map[uint64]*asyncOp{},
		seqMax: 1, used: map[uint64]struct{}{}}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c
}

func (c *conn) close() {
	c.cancel()
	_ = c.nc.Close() // the read loop sees the error and cleans up
}

func (c *conn) serve() {
	defer c.cleanup()
	for {
		frame, err := channel.ReadFrame(c.nc)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && c.ctx.Err() == nil {
				c.srv.logf("smb: %s: %v", c.nc.RemoteAddr(), err)
			}
			return
		}
		if err := c.handleFrame(frame); err != nil {
			c.srv.logf("smb: %s: %v", c.nc.RemoteAddr(), err)
			return
		}
	}
}

func (c *conn) cleanup() {
	c.cancel()
	_ = c.nc.Close() // already failing or closed
	c.wg.Wait()
	c.mu.Lock()
	c.closed = true
	bs := make([]*binding, 0, len(c.sessions))
	for _, b := range c.sessions {
		bs = append(bs, b)
	}
	c.sessions = map[uint64]*binding{}
	c.mu.Unlock()
	for _, b := range bs {
		b.s.dropConn(c)
	}
}

// write sends one frame; responses from async operations interleave whole.
func (c *conn) write(payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return channel.WriteFrame(c.nc, payload)
}

// request is one message being processed.
type request struct {
	c         *conn
	hdr       *smb2.Header
	msg       []byte
	encrypted bool
	compress  bool
	// compound pads the response, even the last, as Samba does.
	compound bool
	b        *binding
	sess     *session
	tree     *tree
	fileID   smb2.FileID
	asyncID  uint64
	ctx      context.Context
	// rest is what follows this message in its compound: a CREATE that
	// goes async runs it once it completes.
	rest *compound
}

// reply is a handler's answer.
type reply struct {
	status  smb2.Status
	body    []byte
	errData []byte
	errCtx  uint8
	// async means the handler continues in the background and the
	// connection sends an interim response now.
	async bool
	// none means nothing is sent (CANCEL).
	none bool
	// preauthed folds the response into the preauth hash (3.1.1
	// NEGOTIATE and SESSION_SETUP).
	preauthed bool
	// fileID is the open a CREATE made, for related operations.
	fileID *smb2.FileID
}

func fail(st smb2.Status) reply { return reply{status: st} }

func ok(body []byte) reply { return reply{body: body} }

var (
	transformMagic   = []byte{0xfd, 'S', 'M', 'B'}
	compressionMagic = []byte{0xfc, 'S', 'M', 'B'}
	smb2Magic        = []byte{0xfe, 'S', 'M', 'B'}
	smb1Magic        = []byte{0xff, 'S', 'M', 'B'}
)

func (c *conn) handleFrame(frame []byte) error {
	encrypted, compressed := false, false
	var encSess *session
	if bytes.HasPrefix(frame, transformMagic) {
		sid, err := channel.TransformSessionID(frame)
		if err != nil {
			return err
		}
		c.mu.Lock()
		b, constrained := c.sessions[sid], !c.authenticated
		c.mu.Unlock()
		if constrained {
			// MS-SMB2 3.3.5.2.1: no decryption before a user session.
			return errors.New("encrypted message on a constrained connection")
		}
		if b == nil || b.s.decrypt() == nil {
			return errors.New("encrypted message for an unknown session")
		}
		frame, err = b.s.decrypt().Open(frame)
		if err != nil {
			return err
		}
		encrypted, encSess = true, b.s
	}
	if bytes.HasPrefix(frame, compressionMagic) {
		c.mu.Lock()
		negotiated := len(c.compression) > 0
		c.mu.Unlock()
		if !negotiated {
			return errors.New("compressed message without negotiated compression")
		}
		var err error
		if frame, err = compress.Decode(frame); err != nil {
			return err
		}
		compressed = true
	}
	if bytes.HasPrefix(frame, smb1Magic) {
		return c.smb1Negotiate(frame)
	}
	if !bytes.HasPrefix(frame, smb2Magic) {
		return errors.New("not an SMB2 message")
	}
	msgs, err := smb2.SplitCompound(frame)
	if err != nil {
		return err
	}
	return c.runCompound(&compound{msgs: msgs, encrypted: encrypted, compressed: compressed, encSess: encSess, size: len(msgs)})
}

// compound is the state of a compound being answered.
type compound struct {
	msgs       [][]byte
	encrypted  bool
	compressed bool
	encSess    *session
	size       int
	out        [][]byte
	outSess    *session
	prev       *request
	cascade    smb2.Status
}

// runCompound answers cs.msgs and sends the responses. It stops after a
// request that went async: that request runs what follows when it completes.
func (c *conn) runCompound(cs *compound) error {
	encrypted, encSess := cs.encrypted, cs.encSess
	for i, msg := range cs.msgs {
		hdr, err := smb2.DecodeHeader(msg)
		if err != nil {
			return err
		}
		if hdr.IsResponse() {
			return errors.New("response sent to server")
		}
		r := &request{c: c, hdr: hdr, msg: msg, encrypted: encrypted, compress: cs.compressed, compound: cs.size > 1, ctx: c.ctx}
		if i+1 < len(cs.msgs) {
			r.rest = &compound{msgs: cs.msgs[i+1:], encrypted: encrypted, compressed: cs.compressed, encSess: encSess, size: cs.size}
		}
		related := hdr.Flags&smb2.FlagRelatedOperations != 0
		var rep reply
		if !related {
			cs.cascade = 0
		}
		if hdr.Command == smb2.Negotiate {
			c.mu.Lock()
			again := c.negotiated
			c.mu.Unlock()
			if again {
				return errors.New("second NEGOTIATE") // MS-SMB2 3.3.5.4: disconnect
			}
		}
		switch {
		case related && cs.cascade != 0:
			// A failed CREATE fails what follows: it has no open. The
			// message ID is spent all the same.
			rep = fail(cs.cascade)
			if st := c.consume(hdr); st != 0 {
				rep = fail(st)
			}
		case encrypted && hdr.SessionID != encSess.id && !related:
			rep = fail(smb2.StatusAccessDenied)
			if st := c.consume(hdr); st != 0 {
				rep = fail(st)
			}
		default:
			if related {
				// The first message has nothing to relate to.
				r.hdr.SessionID, r.hdr.TreeID = 0, 0
				if cs.prev != nil {
					r.hdr.SessionID, r.hdr.TreeID, r.fileID = cs.prev.hdr.SessionID, cs.prev.hdr.TreeID, cs.prev.fileID
				}
			}
			rep = c.process(r)
		}
		if rep.none {
			continue
		}
		if rep.fileID != nil {
			r.fileID = *rep.fileID
		}
		cs.prev = r
		if hdr.Command == smb2.Create && rep.status.IsError() {
			cs.cascade = rep.status
		}
		resp := c.response(r, rep)
		if rep.preauthed {
			if hdr.Command == smb2.Negotiate {
				c.preauth.Update(resp)
			} else if r.b != nil {
				r.b.preauth.Update(resp)
			}
		}
		if r.sess != nil && cs.outSess == nil {
			cs.outSess = r.sess
		}
		cs.out = append(cs.out, resp)
		if rep.async {
			break
		}
	}
	if len(cs.out) == 0 {
		return nil
	}
	return c.send(cs.out, encrypted, cs.outSess, cs.prev)
}

// send compounds, signs (already done per message), compresses and
// encrypts responses.
func (c *conn) send(msgs [][]byte, encrypted bool, s *session, last *request) error {
	payload := compoundSigned(msgs)
	if last != nil && last.compress {
		c.mu.Lock()
		algs, chained := c.compression, c.compChained
		c.mu.Unlock()
		if len(algs) > 0 && len(msgs) == 1 && len(payload) > 4096 {
			if z := compress.Encode(payload, algs[0], compressSkip(payload), chained); z != nil {
				payload = z
			}
		}
	}
	if encrypted && s != nil && s.encrypt() != nil {
		payload = s.encrypt().Seal(s.id, payload)
	}
	return c.write(payload)
}

// compressSkip leaves the header and a READ response's fixed part alone.
func compressSkip(msg []byte) int {
	if smb2.Command(le.Uint16(msg[12:])) == smb2.Read {
		return smb2.HeaderSize + 16
	}
	return smb2.HeaderSize
}

// compoundSigned joins already padded and signed messages.
func compoundSigned(msgs [][]byte) []byte {
	if len(msgs) == 1 {
		return msgs[0]
	}
	var out []byte
	for _, m := range msgs {
		out = append(out, m...)
	}
	return out
}

// process validates a message's sequence number, session, signature and
// tree, and runs its handler.
func (c *conn) process(r *request) reply {
	h := r.hdr
	if h.Command != smb2.Cancel {
		if st := c.consume(h); st != 0 {
			return fail(st)
		}
	}
	if h.Command > smb2.OplockBreak {
		return fail(smb2.StatusInvalidParameter)
	}
	switch h.Command {
	case smb2.Negotiate:
		return c.negotiate(r)
	case smb2.Cancel:
		c.cancelOp(h)
		return reply{none: true}
	}
	c.mu.Lock()
	negotiated := c.negotiated
	c.mu.Unlock()
	if !negotiated {
		return fail(smb2.StatusInvalidParameter)
	}
	if h.Command == smb2.SessionSetup {
		return c.sessionSetup(r)
	}
	if h.Command == smb2.Echo {
		r.b = c.binding(h.SessionID)
		if r.b != nil {
			r.sess = r.b.s
		}
		return ok(echoBody)
	}
	b := c.binding(h.SessionID)
	if b == nil || b.binding || !b.s.valid() {
		if b != nil && b.s.expired() {
			return fail(smb2.StatusNetworkSessionExpired)
		}
		if h.Flags&smb2.FlagRelatedOperations != 0 {
			// What it inherits is no session, as Samba answers.
			return fail(smb2.StatusInvalidParameter)
		}
		if b == nil {
			c.signRefusal(r)
		}
		return fail(smb2.StatusUserSessionDeleted)
	}
	r.b, r.sess = b, b.s
	if st := c.verify(r); st != 0 {
		return fail(st) // signed all the same, as Samba does
	}
	if r.sess.encryptData && !r.encrypted {
		return fail(smb2.StatusAccessDenied)
	}
	switch h.Command {
	case smb2.Logoff:
		return c.logoff(r)
	case smb2.TreeConnect:
		return c.treeConnect(r)
	case smb2.OplockBreak:
		return c.breakAck(r)
	}
	t := r.sess.tree(h.TreeID)
	if t == nil {
		return fail(smb2.StatusNetworkNameDeleted)
	}
	r.tree = t
	if t.share != nil && t.share.Encrypt && r.sess.encrypt() != nil && !r.encrypted {
		return fail(smb2.StatusAccessDenied)
	}
	switch h.Command {
	case smb2.TreeDisconnect:
		return c.treeDisconnect(r)
	case smb2.Create:
		return c.create(r)
	case smb2.Close:
		return c.closeFile(r)
	case smb2.Flush:
		return c.flush(r)
	case smb2.Read:
		return c.read(r)
	case smb2.Write:
		return c.writeFile(r)
	case smb2.Lock:
		return c.lock(r)
	case smb2.Ioctl:
		return c.ioctl(r)
	case smb2.QueryDirectory:
		return c.queryDirectory(r)
	case smb2.ChangeNotify:
		return c.changeNotify(r)
	case smb2.QueryInfo:
		return c.queryInfo(r)
	}
	return c.setInfo(r) // the only command left
}

var echoBody = []byte{4, 0, 0, 0}

func (c *conn) binding(id uint64) *binding {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessions[id]
}

// consume checks a message id against the credit window and marks it
// used, MS-SMB2 3.3.5.2.3.
func (c *conn) consume(h *smb2.Header) smb2.Status {
	charge := uint64(h.CreditCharge)
	if charge == 0 {
		charge = 1
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h.MessageID < c.seqLow || h.MessageID+charge > c.seqMax {
		return smb2.StatusInvalidParameter
	}
	for id := h.MessageID; id < h.MessageID+charge; id++ {
		if _, dup := c.used[id]; dup {
			return smb2.StatusInvalidParameter
		}
	}
	for id := h.MessageID; id < h.MessageID+charge; id++ {
		c.used[id] = struct{}{}
	}
	for {
		if _, ok := c.used[c.seqLow]; !ok {
			break
		}
		delete(c.used, c.seqLow)
		c.seqLow++
	}
	return 0
}

// grant returns the credits to hand out with a response.
func (c *conn) grant(h *smb2.Header) uint16 {
	want := uint64(max(h.Credits, 1))
	c.mu.Lock()
	defer c.mu.Unlock()
	room := uint64(creditMax) - (c.seqMax - c.seqLow)
	g := min(want, room)
	if g == 0 && c.seqMax == c.seqLow {
		g = 1
	}
	c.seqMax += g
	return uint16(g)
}

// verify checks a request's signature when the session demands one.
func (c *conn) verify(r *request) smb2.Status {
	signed := r.hdr.Flags&smb2.FlagSigned != 0
	if r.encrypted {
		return 0
	}
	signer := r.b.signer
	if signer == nil {
		return 0
	}
	if !signed {
		if r.sess.signRequired {
			return smb2.StatusAccessDenied
		}
		return 0
	}
	if err := signer.Verify(r.msg); err != nil {
		return smb2.StatusAccessDenied
	}
	return 0
}

// response builds and signs one response message.
func (c *conn) response(r *request, rep reply) []byte {
	h := r.hdr
	st, body := rep.status, rep.body
	if rep.async {
		st, body = smb2.StatusPending, nil
	}
	out := smb2.Header{
		CreditCharge: h.CreditCharge,
		Status:       st,
		Command:      h.Command,
		Flags:        smb2.FlagServerToRedir | h.Flags&smb2.FlagRelatedOperations,
		MessageID:    h.MessageID,
		TreeID:       h.TreeID,
		SessionID:    h.SessionID,
	}
	if r.asyncID != 0 {
		out.Flags |= smb2.FlagAsyncCommand
		out.AsyncID = r.asyncID
	}
	out.Credits = c.grant(h)
	if body == nil {
		body = (&smb2.ErrorResponse{ErrorContextCount: rep.errCtx, ErrorData: rep.errData}).Encode()
	}
	msg := out.Append(make([]byte, 0, smb2.HeaderSize+len(body)+8))
	msg = append(msg, body...)
	return c.finishMessage(r, msg, h.NextCommand != 0 && !rep.async)
}

// finishMessage pads a compounded message and signs it.
func (c *conn) finishMessage(r *request, msg []byte, more bool) []byte {
	if more || r.compound {
		for len(msg)%8 != 0 {
			msg = append(msg, 0)
		}
	}
	if more {
		le.PutUint32(msg[20:24], uint32(len(msg)))
	}
	if r.b != nil && r.b.signer != nil && !r.encrypted && r.sess != nil &&
		(r.hdr.Flags&smb2.FlagSigned != 0 || r.sess.signRequired || r.hdr.Command == smb2.SessionSetup) {
		le.PutUint32(msg[16:20], le.Uint32(msg[16:20])|smb2.FlagSigned)
		_ = r.b.signer.Sign(msg) // the key was derived and checked at session setup
	}
	return msg
}

// asyncOp is a request completing in the background.
type asyncOp struct {
	id     uint64
	msgID  uint64
	sessID uint64
	cancel context.CancelFunc
}

// goAsync runs fn in the background and returns the reply that makes the
// connection send an interim response; fn's reply is sent when it returns.
func (r *request) goAsync(fn func(ctx context.Context) reply) reply {
	if r.hdr.NextCommand != 0 && r.hdr.Command != smb2.Create {
		// Only a CREATE or the last of a compound may go async,
		// MS-SMB2 3.3.5.2.7; Windows and Samba fail the others.
		return fail(smb2.StatusInternalError)
	}
	c := r.c
	ctx, cancel := context.WithCancel(c.ctx)
	op := &asyncOp{id: c.srv.state.newID(), msgID: r.hdr.MessageID, sessID: r.hdr.SessionID, cancel: cancel}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		cancel()
		return fail(smb2.StatusCancelled)
	}
	c.async[op.id] = op
	c.wg.Add(1)
	c.mu.Unlock()
	r.asyncID = op.id
	final := *r
	final.compound = false
	final.ctx = ctx
	go func() {
		defer c.wg.Done()
		defer cancel()
		rep := fn(ctx)
		c.mu.Lock()
		delete(c.async, op.id)
		c.mu.Unlock()
		if c.ctx.Err() != nil {
			return
		}
		final.hdr = &smb2.Header{}
		*final.hdr = *r.hdr
		final.hdr.Credits = 0
		final.hdr.NextCommand = 0
		final.hdr.Flags &^= smb2.FlagRelatedOperations
		cs := final.rest
		if cs == nil {
			msg := c.asyncResponse(&final, rep, false)
			_ = c.send([][]byte{msg}, final.encrypted, final.sess, &final) // a failed write ends the read loop too
			return
		}
		// The rest of the compound relates to this CREATE's open.
		final.compound = true
		if rep.fileID != nil {
			final.fileID = *rep.fileID
		}
		cs.out, cs.outSess, cs.prev = [][]byte{c.asyncResponse(&final, rep, true)}, final.sess, &final
		if rep.status.IsError() {
			cs.cascade = rep.status
		}
		if err := c.runCompound(cs); err != nil {
			_ = c.nc.Close() // a malformed tail ends the connection, as in the read loop
		}
	}()
	return reply{async: true}
}

// asyncResponse is response without granting credits.
func (c *conn) asyncResponse(r *request, rep reply, more bool) []byte {
	h := r.hdr
	body := rep.body
	if body == nil {
		body = (&smb2.ErrorResponse{ErrorContextCount: rep.errCtx, ErrorData: rep.errData}).Encode()
	}
	out := smb2.Header{CreditCharge: h.CreditCharge, Status: rep.status, Command: h.Command,
		Flags: smb2.FlagServerToRedir | smb2.FlagAsyncCommand, MessageID: h.MessageID, AsyncID: r.asyncID, SessionID: h.SessionID}
	msg := append(out.Append(nil), body...)
	return c.finishMessage(r, msg, more)
}

// cancelOp cancels the operation a CANCEL names.
func (c *conn) cancelOp(h *smb2.Header) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, op := range c.async {
		if (h.IsAsync() && op.id == h.AsyncID) || (!h.IsAsync() && op.msgID == h.MessageID) {
			op.cancel()
			return
		}
	}
}

// notify sends an unsolicited message (an oplock or lease break).
func (c *conn) notify(cmd smb2.Command, body []byte, s *session) {
	h := smb2.Header{Command: cmd, Flags: smb2.FlagServerToRedir, MessageID: 0xffffffffffffffff}
	msg := append(h.Append(nil), body...)
	enc := s != nil && s.encryptData && s.encrypt() != nil
	_ = c.send([][]byte{msg}, enc, s, nil) // a dead connection is noticed by its read loop
}

// smb1Negotiate answers a multi-protocol SMB1 NEGOTIATE with an SMB2
// NEGOTIATE response, MS-SMB2 3.3.5.3.
func (c *conn) smb1Negotiate(frame []byte) error {
	c.mu.Lock()
	negotiated := c.negotiated
	c.mu.Unlock()
	if negotiated || len(frame) < smb1Header+3 || frame[4] != 0x72 {
		return errors.New("unexpected SMB1 message")
	}
	data := frame[smb1Header+3:]
	var dialects []string
	for _, d := range bytes.Split(data, []byte{0}) {
		if len(d) > 1 && d[0] == 2 {
			dialects = append(dialects, string(d[1:]))
		}
	}
	var dialect smb2.Dialect
	switch {
	case slices.Contains(dialects, "SMB 2.???") && c.srv.offers(smb2.SMB210):
		dialect = smb2.SMB2Wild
	case slices.Contains(dialects, "SMB 2.002") && c.srv.offers(smb2.SMB202):
		dialect = smb2.SMB202
	default:
		return errors.New("client offers no SMB2 dialect")
	}
	resp := c.negotiateResponse(dialect, nil)
	h := smb2.Header{Command: smb2.Negotiate, Flags: smb2.FlagServerToRedir, Credits: 1}
	c.mu.Lock()
	c.seqLow, c.seqMax = 1, 2
	if dialect == smb2.SMB202 {
		c.negotiated = true
		c.dialect = smb2.SMB202
	}
	c.mu.Unlock()
	return c.write(append(h.Append(nil), resp...))
}
