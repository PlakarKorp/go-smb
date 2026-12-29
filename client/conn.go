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
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/smb2"
)

// ErrClosed is returned once the connection is gone.
var ErrClosed = errors.New("smb: connection closed")

// notificationID is the MessageId of unsolicited server messages.
const notificationID = ^uint64(0)

// request is one message to send, possibly part of a compound.
type request struct {
	cmd     smb2.Command
	body    []byte
	sess    *Session
	treeID  uint32
	related bool
	// payload is the data size the request moves, for CreditCharge.
	payload int
	flags   uint32
	encrypt bool
	// sign forces signing, for FSCTL_VALIDATE_NEGOTIATE_INFO.
	sign bool
}

// response is a decoded reply.
type response struct {
	hdr *smb2.Header
	msg []byte
	err error
}

type call struct {
	ch      chan *response
	asyncID uint64
	async   bool
	// cancelled calls still absorb their late response, for its credits.
	cancelled bool
	pending   *pendingSignal
}

type pendingSignal struct {
	once sync.Once
	ch   chan struct{}
}

type pendingKey struct{}

// Pending returns a context whose requests close the returned channel
// once the server answers STATUS_PENDING, telling the request is queued:
// a blocking lock waits for its range, a change notification is armed.
func Pending(ctx context.Context) (context.Context, <-chan struct{}) {
	p := &pendingSignal{ch: make(chan struct{})}
	return context.WithValue(ctx, pendingKey{}, p), p.ch
}

// conn is one transport connection, shared by its sessions.
type conn struct {
	nc         net.Conn
	serverName string

	dialect      smb2.Dialect
	serverGUID   smb2.GUID
	clientGUID   smb2.GUID
	securityMode uint16 // ours
	serverMode   uint16
	capabilities uint32 // server's
	maxTransact  uint32
	maxRead      uint32
	maxWrite     uint32
	cipherID     uint16
	signingAlg   uint16
	compression  []uint16
	compChained  bool
	posix        bool // SMB3 POSIX extensions negotiated
	preauth      channel.Preauth
	offeredCaps  uint32 // for FSCTL_VALIDATE_NEGOTIATE_INFO
	securityBlob []byte // the NEGOTIATE response's SPNEGO hint
	offered      []smb2.Dialect

	wmu sync.Mutex // serializes writes

	mu       sync.Mutex
	cond     *sync.Cond
	credits  int
	nextID   uint64
	calls    map[uint64]*call
	sessions map[uint64]*Session
	err      error

	breaks func(any)
	wg     sync.WaitGroup
}

func newConn(nc net.Conn, serverName string) *conn {
	c := &conn{nc: nc, serverName: serverName, credits: 1,
		calls: map[uint64]*call{}, sessions: map[uint64]*Session{}}
	c.cond = sync.NewCond(&c.mu)
	c.wg.Add(1)
	go c.readLoop()
	return c
}

func (c *conn) close() error {
	err := c.nc.Close()
	c.wg.Wait()
	return err
}

func (c *conn) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
	}
	for id, cl := range c.calls {
		cl.ch <- &response{err: c.err}
		delete(c.calls, id)
	}
	c.cond.Broadcast()
}

func (c *conn) readLoop() {
	defer c.wg.Done()
	for {
		frame, err := channel.ReadFrame(c.nc)
		if err != nil {
			c.fail(fmt.Errorf("%w: %w", ErrClosed, err))
			return
		}
		if err := c.dispatch(frame); err != nil {
			c.fail(err)
			_ = c.nc.Close() // the failure is reported
			return
		}
	}
}

func (c *conn) dispatch(frame []byte) error {
	encrypted := false
	if len(frame) >= 4 && [4]byte(frame[:4]) == smb2.TransformProtocolID {
		sid, err := channel.TransformSessionID(frame)
		if err != nil {
			return err
		}
		c.mu.Lock()
		s := c.sessions[sid]
		c.mu.Unlock()
		if s == nil || s.decrypt == nil {
			return fmt.Errorf("smb: encrypted message for unknown session %#x", sid)
		}
		if frame, err = s.decrypt.Open(frame); err != nil {
			return fmt.Errorf("smb: decrypt: %w", err)
		}
		encrypted = true
	}
	if len(frame) >= 4 && [4]byte(frame[:4]) == smb2.CompressionProtocolID {
		var err error
		if frame, err = decompress(frame); err != nil {
			return err
		}
	}
	msgs, err := smb2.SplitCompound(frame)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if err := c.handle(m, encrypted); err != nil {
			return err
		}
	}
	return nil
}

func (c *conn) handle(msg []byte, encrypted bool) error {
	hdr, err := smb2.DecodeHeader(msg)
	if err != nil {
		return err
	}
	if !hdr.IsResponse() {
		return fmt.Errorf("smb: server sent a request")
	}
	if hdr.MessageID == notificationID {
		if hdr.Command == smb2.OplockBreak && c.breaks != nil {
			if b, err := smb2.DecodeBreak(msg); err == nil {
				c.breaks(b)
			}
		}
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.credits += int(hdr.Credits)
	c.cond.Broadcast()
	cl := c.calls[hdr.MessageID]
	if cl == nil {
		return fmt.Errorf("smb: response to unknown message %d (cmd %v status %v flags %#x async %d)", hdr.MessageID, hdr.Command, hdr.Status, hdr.Flags, hdr.AsyncID)
	}
	if hdr.Status == smb2.StatusPending && hdr.IsAsync() {
		// Interim response: unsigned by design (MS-SMB2 3.3.4.1.1).
		cl.async, cl.asyncID = true, hdr.AsyncID
		if p := cl.pending; p != nil {
			p.once.Do(func() { close(p.ch) })
		}
		return nil
	}
	// Session setup checks its final response itself: a binding's is
	// signed with the channel's key, not the session's.
	if !encrypted && hdr.Command != smb2.SessionSetup {
		if s := c.sessions[hdr.SessionID]; s != nil && s.signer != nil {
			if hdr.Flags&smb2.FlagSigned != 0 {
				if err := s.signer.Verify(msg); err != nil {
					return fmt.Errorf("smb: %v response: %w", hdr.Command, err)
				}
			} else if s.signRequired && hdr.Status != smb2.StatusPending && hdr.Status != smb2.StatusNetworkSessionExpired {
				// A server may not sign for an expired session. Forging
				// that status only gains a reauthentication.
				return fmt.Errorf("smb: unsigned %v response on a signed session", hdr.Command)
			}
		}
	}
	delete(c.calls, hdr.MessageID)
	if !cl.cancelled {
		cl.ch <- &response{hdr: hdr, msg: msg}
	}
	return nil
}

func creditCharge(payload int) int {
	if payload <= 0 {
		return 1
	}
	return (payload-1)/65536 + 1
}

// send writes reqs as one compound and returns the response channels.
// It also returns the messages as sent, for the preauth hash.
func (c *conn) send(ctx context.Context, reqs []*request) ([]uint64, []*call, [][]byte, error) {
	largeMTU := c.dialect != smb2.SMB202 && c.capabilities&smb2.CapLargeMTU != 0
	charges := make([]int, len(reqs))
	total := 0
	for i, r := range reqs {
		charges[i] = 1
		if largeMTU {
			charges[i] = creditCharge(r.payload)
		}
		total += charges[i]
	}

	stop := context.AfterFunc(ctx, func() {
		c.mu.Lock()
		c.cond.Broadcast()
		c.mu.Unlock()
	})
	defer stop()
	c.mu.Lock()
	for c.err == nil && c.credits < total && ctx.Err() == nil {
		c.cond.Wait()
	}
	if c.err != nil || ctx.Err() != nil {
		err := c.err
		if err == nil {
			err = fmt.Errorf("smb: waiting for credits: %w", ctx.Err())
		}
		c.mu.Unlock()
		return nil, nil, nil, err
	}
	c.credits -= total
	ids := make([]uint64, len(reqs))
	calls := make([]*call, len(reqs))
	for i := range reqs {
		ids[i] = c.nextID
		c.nextID += uint64(charges[i])
		calls[i] = &call{ch: make(chan *response, 1)}
		calls[i].pending, _ = ctx.Value(pendingKey{}).(*pendingSignal)
		c.calls[ids[i]] = calls[i]
	}
	c.mu.Unlock()

	msgs := make([][]byte, len(reqs))
	encrypt := false
	var encSess *Session
	for i, r := range reqs {
		h := &smb2.Header{Command: r.cmd, MessageID: ids[i], TreeID: r.treeID, Flags: r.flags, Credits: 256}
		if c.dialect != smb2.SMB202 {
			h.CreditCharge = uint16(charges[i])
		}
		if r.sess != nil {
			h.SessionID = r.sess.id
		}
		if r.related {
			h.Flags |= smb2.FlagRelatedOperations
		}
		m := append(h.Append(make([]byte, 0, smb2.HeaderSize+len(r.body)+8)), r.body...)
		if i < len(reqs)-1 {
			for len(m)%8 != 0 {
				m = append(m, 0)
			}
			le.PutUint32(m[20:], uint32(len(m)))
		}
		if r.sess != nil && (r.encrypt || r.sess.encryptAll) && r.sess.encrypt != nil {
			encrypt, encSess = true, r.sess
		}
		if r.sess != nil && r.sess.signer != nil && !encrypt && (r.sess.signOutgoing || r.sign) {
			_ = r.sess.signer.Sign(m) // the algorithm and key were valid at setup
		}
		msgs[i] = m
	}
	payload := []byte(nil)
	for _, m := range msgs {
		payload = append(payload, m...)
	}
	payload = c.compressWrite(reqs, payload)
	if encrypt {
		payload = encSess.encrypt.Seal(encSess.id, payload)
	}

	c.wmu.Lock()
	err := channel.WriteFrame(c.nc, payload)
	c.wmu.Unlock()
	if err != nil {
		c.fail(fmt.Errorf("%w: %w", ErrClosed, err))
		return nil, nil, nil, err
	}
	return ids, calls, msgs, nil
}

// wait returns the response to a call, cancelling it on ctx.
func (c *conn) wait(ctx context.Context, id uint64, cl *call, sess *Session) (*response, error) {
	select {
	case r := <-cl.ch:
		return r, r.err
	case <-ctx.Done():
	}
	c.mu.Lock()
	_, pending := c.calls[id]
	cl.cancelled = pending
	async, asyncID := cl.async, cl.asyncID
	c.mu.Unlock()
	if !pending {
		r := <-cl.ch
		return r, r.err
	}
	c.sendCancel(id, async, asyncID, sess)
	return nil, ctx.Err()
}

func (c *conn) sendCancel(id uint64, async bool, asyncID uint64, sess *Session) {
	h := &smb2.Header{Command: smb2.Cancel, MessageID: id}
	if async {
		h.Flags |= smb2.FlagAsyncCommand
		h.AsyncID = asyncID
	}
	if sess != nil {
		h.SessionID = sess.id
	}
	m := append(h.Append(nil), smb2.EncodeEmpty()...)
	if sess != nil && sess.signer != nil && sess.signOutgoing {
		_ = sess.signer.Sign(m) // the algorithm and key were valid at setup
	}
	if sess != nil && sess.encryptAll && sess.encrypt != nil {
		m = sess.encrypt.Seal(sess.id, m)
	}
	c.wmu.Lock()
	_ = channel.WriteFrame(c.nc, m) // a write error also fails the read loop
	c.wmu.Unlock()
}

// roundTrip sends one request and waits for its response, turning error
// statuses into errors. Statuses in ok are returned as successes.
func (c *conn) roundTrip(ctx context.Context, r *request, ok ...smb2.Status) (*response, error) {
	resps, err := c.compound(ctx, []*request{r}, ok...)
	if err != nil {
		return nil, err
	}
	return resps[0], resps[0].err
}

// compound sends reqs as one compound and waits for all responses. The
// returned slice always has one entry per request; each carries its own err.
// It reauthenticates a session that expired, as one does with its Kerberos
// ticket, and sends reqs again: the server ran none of them.
func (c *conn) compound(ctx context.Context, reqs []*request, ok ...smb2.Status) ([]*response, error) {
	s := reqs[0].sess
	for try := 0; ; try++ {
		var reauths uint64
		if s != nil {
			reauths = s.reauths.Load()
		}
		out, err := c.compoundOnce(ctx, reqs, ok...)
		if err != nil || s == nil || !errors.Is(out[0].err, smb2.StatusNetworkSessionExpired) || try > len(reauthDelays) {
			return out, err
		}
		if try > 0 {
			// Our clock is behind the server's: the ticket that just
			// expired there is still good here, and was used again.
			select {
			case <-time.After(reauthDelays[try-1]):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if err := s.reauthenticate(ctx, reauths); err != nil {
			return nil, err
		}
	}
}

// reauthDelays space the reauthentications of a session that stays expired.
var reauthDelays = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

func (c *conn) compoundOnce(ctx context.Context, reqs []*request, ok ...smb2.Status) ([]*response, error) {
	ids, calls, _, err := c.send(ctx, reqs)
	if err != nil {
		return nil, err
	}
	out := make([]*response, len(reqs))
	var first error
	for i := range reqs {
		r, err := c.wait(ctx, ids[i], calls[i], reqs[i].sess)
		if err != nil {
			if first == nil {
				first = err
			}
			out[i] = &response{err: err}
			continue
		}
		r.err = statusError(r, reqs[i].cmd, ok)
		out[i] = r
	}
	return out, first
}

func statusError(r *response, cmd smb2.Command, ok []smb2.Status) error {
	st := r.hdr.Status
	if st == smb2.StatusSuccess {
		return nil
	}
	for _, s := range ok {
		if st == s {
			return nil
		}
	}
	return &Error{Command: cmd, Status: st, msg: r.msg}
}

// Error is a failed SMB request.
type Error struct {
	Command smb2.Command
	Status  smb2.Status
	msg     []byte
}

func (e *Error) Error() string { return fmt.Sprintf("smb: %v: %v", e.Command, e.Status) }

// Unwrap makes errors.Is(err, smb2.StatusAccessDenied) work.
func (e *Error) Unwrap() error { return e.Status }
