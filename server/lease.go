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
	"context"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
)

const (
	leaseR = smb2.LeaseReadCaching
	leaseH = smb2.LeaseHandleCaching
	leaseW = smb2.LeaseWriteCaching
)

// lease is the caching state granted to one client lease key.
type lease struct {
	key      leaseKey
	client   smb2.GUID
	file     *file
	state    uint32
	epoch    uint16
	v2       bool
	parent   smb2.GUID
	opens    []*open
	breaking bool
	breakTo  uint32
	acked    chan struct{}
	timer    *time.Timer
}

type leaseRequest struct {
	key    smb2.GUID
	state  uint32
	v2     bool
	parent smb2.GUID
	epoch  uint16
}

func parseLeaseRequest(req *smb2.CreateRequest) *leaseRequest {
	if req.RequestedOplockLevel != smb2.OplockLevelLease {
		return nil
	}
	return parseLeaseContext(req)
}

// parseLeaseContext reads the lease context whatever the oplock level, as
// a durable reconnect does.
func parseLeaseContext(req *smb2.CreateRequest) *leaseRequest {
	d, ok := smb2.FindContext(req.Contexts, smb2.CreateRequestLease)
	if !ok || len(d) < 32 {
		return nil
	}
	lr := &leaseRequest{state: le.Uint32(d[16:]) & (leaseR | leaseH | leaseW)}
	copy(lr.key[:], d)
	if lr.key == (smb2.GUID{}) {
		return nil
	}
	if len(d) >= 52 {
		lr.v2 = true
		if le.Uint32(d[20:])&smb2.LeaseFlagParentKeySet != 0 {
			copy(lr.parent[:], d[32:48])
		}
		lr.epoch = le.Uint16(d[48:])
	}
	return lr
}

func (l *lease) encode(v2 bool) []byte {
	d := append([]byte(nil), l.key.key[:]...)
	d = le.AppendUint32(d, l.state)
	var flags uint32
	if l.breaking {
		flags |= smb2.LeaseFlagBreakInProgress
	}
	if v2 && l.parent != (smb2.GUID{}) {
		flags |= smb2.LeaseFlagParentKeySet
	}
	d = le.AppendUint32(d, flags)
	d = le.AppendUint64(d, 0)
	if v2 {
		d = append(d, l.parent[:]...)
		d = le.AppendUint16(d, l.epoch)
		d = le.AppendUint16(d, 0)
	}
	return d
}

func (l *lease) detach(o *open) {
	for i, x := range l.opens {
		if x == o {
			l.opens = append(l.opens[:i], l.opens[i+1:]...)
			break
		}
	}
	if len(l.opens) == 0 && l.breaking {
		l.finishBreak(l.breakTo)
	}
}

// finishBreak completes a break; the caller holds the state lock.
func (l *lease) finishBreak(state uint32) {
	l.state = state
	l.breaking = false
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	if l.acked != nil {
		close(l.acked)
		l.acked = nil
	}
}

// conflicting is the access that takes part in share mode checks.
const conflicting = smb2.FileReadData | smb2.FileExecute | smb2.FileWriteData | smb2.FileAppendData | smb2.Delete

// conflicts reports whether two opens' access and sharing modes clash.
func conflicts(a, b *open) bool {
	if a.access&conflicting == 0 || b.access&conflicting == 0 {
		return false
	}
	clash := func(x, y *open) bool {
		return (x.access&(smb2.FileReadData|smb2.FileExecute) != 0 && y.shareAccess&smb2.FileShareRead == 0) ||
			(x.access&(smb2.FileWriteData|smb2.FileAppendData) != 0 && y.shareAccess&smb2.FileShareWrite == 0) ||
			(x.access&smb2.Delete != 0 && y.shareAccess&smb2.FileShareDelete == 0)
	}
	return clash(a, b) || clash(b, a)
}

// statOpen reports an access mask that neither breaks nor gets an oplock;
// withControl widens it to what does not break a lease.
func statOpen(access uint32, withControl bool) bool {
	bits := smb2.Synchronize | smb2.FileReadAttributes | smb2.FileWriteAttributes
	if withControl {
		bits |= smb2.ReadControl
	}
	return access&bits != 0 && access&^bits == 0
}

// oplockState maps an oplock level to the caching it grants.
func oplockState(level uint8) uint32 {
	switch level {
	case smb2.OplockLevelBatch:
		return leaseR | leaseW | leaseH
	case smb2.OplockLevelExclusive:
		return leaseR | leaseW
	case smb2.OplockLevelII:
		return leaseR
	}
	return 0
}

func oplockLevel(state uint32) uint8 {
	switch state {
	case leaseR | leaseW | leaseH:
		return smb2.OplockLevelBatch
	case leaseR | leaseW:
		return smb2.OplockLevelExclusive
	case leaseR, leaseR | leaseH:
		return smb2.OplockLevelII
	}
	return smb2.OplockLevelNone
}

// caching is the caching an open holds through its lease or oplock.
func (o *open) caching() uint32 {
	if o.lease != nil {
		return o.lease.state
	}
	return oplockState(o.oplock)
}

// link returns o's session and a connection to reach it, or nil once it
// is disconnected.
func (o *open) link() (*session, *conn) {
	o.mu.Lock()
	sess := o.sess
	o.mu.Unlock()
	if sess == nil {
		return nil, nil
	}
	return sess, sess.anyConn()
}

// admit checks sharing, breaks conflicting caching, registers o and grants
// it a lease, an oplock and durability, as Samba's open_file_ntcreate does.
// first is false when the open is retried after waiting for breaks.
func (s *Server) admit(o *open, key fileKey, req *smb2.CreateRequest, lr *leaseRequest, first bool, client smb2.GUID) ([]chan struct{}, smb2.Status) {
	st := &s.state
	var sends []func()
	var stale []*open
	defer func() {
		for _, send := range sends {
			send()
		}
		for _, x := range stale {
			_ = x.closeFinal() // a disconnected open that cannot be told to break
		}
	}()
	st.mu.Lock()
	defer st.mu.Unlock()
	f := st.fileLocked(key)
	// A refused open never held its base's last stream: nothing to purge.
	drop := func() { _ = st.dropLocked(f) }
	if f.deletePending || (f.base != nil && f.base.deletePending) {
		drop()
		return nil, smb2.StatusDeletePending
	}
	var myKey *leaseKey
	if lr != nil && !o.isDir {
		myKey = &leaseKey{client: client, key: lr.key}
		if l := st.leases[*myKey]; l != nil && l.file != f {
			drop()
			return nil, smb2.StatusInvalidParameter
		}
	}
	stat := statOpen(o.access, false)
	violation := false
	if !stat {
		for _, x := range f.opens {
			if sess, _ := x.link(); sess != nil && conflicts(x, o) {
				violation = true
			}
		}
		// Deleting a file needs its open streams to share delete.
		for _, sf := range f.streams {
			for _, x := range sf.opens {
				if sess, _ := x.link(); sess != nil && o.access&smb2.Delete != 0 && x.shareAccess&smb2.FileShareDelete == 0 {
					violation = true
				}
			}
		}
		var waits []chan struct{}
		waits, sends, stale = s.breaksLocked(f, o, myKey, req.CreateDisposition, violation, first)
		if len(stale) > 0 {
			done := make(chan struct{})
			close(done)
			waits = append(waits, done)
		}
		if len(waits) > 0 {
			drop()
			return waits, 0
		}
	}
	if violation {
		drop()
		return nil, smb2.StatusSharingViolation
	}

	requested := oplockState(req.RequestedOplockLevel)
	if myKey != nil {
		requested = lr.state
	} else if stat || o.isDir || lr != nil {
		requested = 0
	}
	granted := requested
	if myKey != nil && (granted&(leaseR|leaseW) == 0 || granted&^leaseH == leaseW) {
		granted = 0
	}
	if len(f.locks) > 0 {
		granted &^= leaseR
	}
	gotOplock, gotHandle := false, false
	if !stat {
		for _, x := range f.opens {
			c := x.caching()
			gotHandle = gotHandle || c&leaseH != 0
			gotOplock = gotOplock || (x.lease == nil && x.oplock != smb2.OplockLevelNone)
			same := myKey != nil && x.lease != nil && x.lease.key == *myKey
			if !same && (x.lease != nil || x.oplock != smb2.OplockLevelNone || !statOpen(x.access, false)) {
				granted &^= leaseW
			}
		}
	}

	o.access &^= o.implicit
	o.id = st.id()
	le.PutUint64(o.fid[:8], o.id)
	le.PutUint64(o.fid[8:], o.id)
	o.file = f
	f.opens = append(f.opens, o)
	st.opens[o.id] = o

	if myKey != nil {
		if gotOplock {
			granted &^= leaseH
		}
		l := st.leases[*myKey]
		if l == nil {
			l = &lease{key: *myKey, client: client, file: f, v2: lr.v2, parent: lr.parent, state: granted}
			if lr.v2 {
				l.epoch = lr.epoch + 1
			}
			st.leases[*myKey] = l
		} else if l.state&requested == l.state && granted != l.state && granted == requested && !l.breaking {
			l.state = granted
			l.epoch++
		}
		l.opens = append(l.opens, o)
		o.lease = l
	} else if !gotHandle {
		o.oplock = oplockLevel(granted)
	}

	durable := o.stream == "" && o.caching()&leaseH != 0
	if d, ok := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleRequestV2); ok && durable {
		o.durable = true
		o.durableTimeout = s.durableV2Timeout(le.Uint32(d))
		copy(o.createGUID[:], d[16:32])
	} else if _, ok := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleRequest); ok && durable {
		o.durable = true
		o.durableTimeout = s.durableTimeout()
	}
	return nil, 0
}

// durableV2Timeout is the timeout granted to a durable v2 request asking
// for ms milliseconds: Samba's, capped at 300 seconds or at DurableTimeout.
func (s *Server) durableV2Timeout(ms uint32) time.Duration {
	limit := 300 * time.Second
	if s.DurableTimeout > 0 {
		limit = s.DurableTimeout
	}
	t := time.Duration(ms) * time.Millisecond
	if ms == 0 {
		t = s.durableTimeout()
	}
	return min(t, limit)
}

// breaksLocked starts the breaks a new open needs, Samba's
// delay_for_oplock, and returns what to wait for, the notifications to send
// once the lock is released and the disconnected opens to close instead.
func (s *Server) breaksLocked(f *file, n *open, myKey *leaseKey, disp uint32, violation, first bool) ([]chan struct{}, []func(), []*open) {
	overwrite := disp == smb2.FileOverwrite || disp == smb2.FileOverwriteIf || disp == smb2.FileSupersede
	delayMask := leaseW
	if violation {
		delayMask = leaseH
	}
	leaseStat := statOpen(n.access, true)
	var waits []chan struct{}
	var sends []func()
	var stale []*open
	seen := map[*lease]bool{}
	for _, x := range f.opens {
		l := x.lease
		if l != nil {
			if (myKey != nil && l.key == *myKey) || seen[l] || leaseStat {
				continue
			}
			seen[l] = true
		}
		cur := x.caching()
		to := cur &^ delayMask
		if overwrite {
			to &^= leaseH | leaseR
		}
		if cur&^to == 0 {
			if l != nil && l.breaking && l.acked != nil {
				waits = append(waits, l.acked)
			}
			continue
		}
		if l != nil && !leaseReachable(l) {
			stale = append(stale, l.opens...)
			continue
		}
		if l == nil {
			if sess, _ := x.link(); sess == nil {
				stale = append(stale, x)
				continue
			}
		}
		if overwrite {
			to &^= leaseR | leaseW
		}
		delay := cur&delayMask != 0
		if l != nil {
			if l.breaking {
				if l.acked != nil && (delay || !first) {
					waits = append(waits, l.acked)
				}
				continue
			}
			ch, send := s.breakLease(l, to)
			sends = append(sends, send)
			if ch != nil && delay {
				waits = append(waits, ch)
			}
			continue
		}
		if x.breaking != nil {
			if delay {
				waits = append(waits, x.breaking)
			}
			continue
		}
		level := uint8(smb2.OplockLevelNone)
		if to&leaseR != 0 {
			level = smb2.OplockLevelII
		}
		if cur&leaseW == 0 {
			x.oplock = level
			sends = append(sends, s.oplockBreak(x, level))
			continue
		}
		x.breaking = make(chan struct{})
		x.breakTo = level
		sends = append(sends, s.oplockBreak(x, level))
		ox := x
		time.AfterFunc(s.breakTimeout(), func() { s.forceOplock(ox) })
		if delay {
			waits = append(waits, x.breaking)
		}
	}
	return waits, sends, stale
}

// leaseReachable reports whether one of l's opens has a connection.
func leaseReachable(l *lease) bool {
	for _, o := range l.opens {
		if _, c := o.link(); c != nil {
			return true
		}
	}
	return false
}

// breakReaders drops the read caching of every other lease and of every
// level II oplock, o's own included, once o changes the data, MS-FSA
// 2.1.5.3; nobody waits for those breaks.
func (s *Server) breakReaders(o *open) {
	s.state.mu.Lock()
	var sends []func()
	if f := o.file; f != nil {
		seen := map[*lease]bool{}
		for _, x := range f.opens {
			if l := x.lease; l != nil {
				if l == o.lease || seen[l] || l.breaking || l.state&leaseR == 0 {
					continue
				}
				seen[l] = true
				_, send := s.breakLease(l, l.state&^(leaseR|leaseW))
				sends = append(sends, send)
			} else if x.oplock == smb2.OplockLevelII {
				x.oplock = smb2.OplockLevelNone
				sends = append(sends, s.oplockBreak(x, smb2.OplockLevelNone))
			}
		}
	}
	s.state.mu.Unlock()
	for _, send := range sends {
		send()
	}
}

// breakHandles breaks the handle caching of every lease on o's file but
// o's own, as a rename does, and returns the acknowledgements to wait for.
func (s *Server) breakHandles(o *open) []chan struct{} {
	s.state.mu.Lock()
	var waits []chan struct{}
	var sends []func()
	if f := o.file; f != nil {
		seen := map[*lease]bool{}
		for _, x := range f.opens {
			l := x.lease
			if l == nil || seen[l] || (o.lease != nil && l.key == o.lease.key) || l.state&leaseH == 0 {
				continue
			}
			seen[l] = true
			if l.breaking {
				if l.acked != nil {
					waits = append(waits, l.acked)
				}
				continue
			}
			ch, send := s.breakLease(l, l.state&^leaseH)
			sends = append(sends, send)
			if ch != nil {
				waits = append(waits, ch)
			}
		}
	}
	s.state.mu.Unlock()
	for _, send := range sends {
		send()
	}
	return waits
}

// breakLease starts breaking l to target; the caller holds the state lock.
func (s *Server) breakLease(l *lease, target uint32) (chan struct{}, func()) {
	ack := l.state&(leaseW|leaseH) != 0
	cur := l.state
	if l.v2 {
		l.epoch++
	}
	n := &smb2.LeaseBreakNotification{NewEpoch: l.epoch, LeaseKey: l.key.key, CurrentLeaseState: cur, NewLeaseState: target}
	var c *conn
	var sess *session
	for _, o := range l.opens {
		if sess, c = o.link(); c != nil {
			break
		}
	}
	send := func() {
		if c != nil {
			c.notify(smb2.OplockBreak, n.Encode(), sess)
		}
	}
	if !ack || c == nil {
		l.state = target
		return nil, send
	}
	n.Flags = smb2.LeaseBreakAckRequired
	l.breaking = true
	l.breakTo = target
	l.acked = make(chan struct{})
	l.timer = time.AfterFunc(s.breakTimeout(), func() {
		s.state.mu.Lock()
		defer s.state.mu.Unlock()
		if l.breaking {
			l.finishBreak(l.breakTo)
		}
	})
	return l.acked, send
}

func (s *Server) oplockBreak(o *open, to uint8) func() {
	sess, c := o.link()
	body := (&smb2.OplockBreakMsg{OplockLevel: to, FileID: o.fid}).Encode()
	return func() {
		if c != nil {
			c.notify(smb2.OplockBreak, body, sess)
		}
	}
}

func (s *Server) forceOplock(o *open) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if o.breaking != nil {
		o.oplock = o.breakTo
		close(o.breaking)
		o.breaking = nil
	}
}

// waitBreaks waits for acknowledgements or their timeouts.
func (s *Server) waitBreaks(ctx context.Context, waits []chan struct{}) {
	for _, w := range waits {
		select {
		case <-w:
		case <-ctx.Done():
			return
		}
	}
}

func (c *conn) breakAck(r *request) reply {
	msg, err := smb2.DecodeBreak(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	st := &c.srv.state
	switch m := msg.(type) {
	case *smb2.LeaseBreakAck:
		c.mu.Lock()
		client := c.clientGUID
		c.mu.Unlock()
		st.mu.Lock()
		defer st.mu.Unlock()
		l := st.leases[leaseKey{client: client, key: m.LeaseKey}]
		switch {
		case l == nil:
			return fail(smb2.StatusObjectNameNotFound)
		case !l.breaking:
			return fail(smb2.StatusUnsuccessful)
		case m.LeaseState&^l.breakTo != 0:
			return fail(smb2.StatusRequestNotAccepted)
		}
		l.finishBreak(m.LeaseState)
		return ok((&smb2.LeaseBreakAck{LeaseKey: m.LeaseKey, LeaseState: m.LeaseState}).Encode())
	case *smb2.OplockBreakMsg:
		tr := r.sess.tree(r.hdr.TreeID)
		if tr == nil {
			return fail(smb2.StatusNetworkNameDeleted)
		}
		r.tree = tr
		o, s := r.open(m.FileID)
		if s != 0 {
			return fail(s)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		if o.breaking == nil {
			return fail(smb2.StatusInvalidOplockProtocol)
		}
		if m.OplockLevel > o.breakTo {
			return fail(smb2.StatusInvalidParameter)
		}
		o.oplock = m.OplockLevel
		close(o.breaking)
		o.breaking = nil
		return ok((&smb2.OplockBreakMsg{OplockLevel: o.oplock, FileID: o.fid}).Encode())
	}
	return fail(smb2.StatusInvalidParameter)
}
