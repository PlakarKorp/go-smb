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
	"errors"
	"io"
	"math"

	"github.com/PlakarKorp/go-smb/smb2"
)

// byteLock is one byte-range lock.
type byteLock struct {
	open   *open
	off    uint64
	length uint64
	excl   bool
}

func overlap(aOff, aLen, bOff, bLen uint64) bool {
	return aLen > 0 && bLen > 0 && aOff < bOff+bLen && bOff < aOff+aLen
}

// chargeOK checks CreditCharge against a payload size, MS-SMB2 3.3.5.2.5.
func (c *conn) chargeOK(h *smb2.Header, n uint32) bool {
	c.mu.Lock()
	large := c.capabilities&smb2.CapLargeMTU != 0
	c.mu.Unlock()
	if !large {
		return n <= 65536
	}
	need := (uint64(n) + 65535) / 65536
	return uint64(max(h.CreditCharge, 1)) >= need
}

// ioConflict reports whether another open's lock blocks this access.
func (s *Server) ioConflict(o *open, off, n uint64, write bool) bool {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if o.file == nil {
		return false
	}
	for _, l := range o.file.locks {
		if !overlap(off, n, l.off, l.length) {
			continue
		}
		if write && (l.open != o || !l.excl) {
			return true
		}
		if !write && l.open != o && l.excl {
			return true
		}
	}
	return false
}

func (c *conn) read(r *request) reply {
	req, err := smb2.DecodeReadRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	if req.Length > maxIO || !c.chargeOK(r.hdr, req.Length) || req.Offset > math.MaxInt64 {
		return fail(smb2.StatusInvalidParameter)
	}
	if o.pipe != nil {
		return o.pipe.read(r, req)
	}
	if o.isDir || o.f == nil {
		return fail(smb2.StatusInvalidDeviceRequest)
	}
	if o.access&(smb2.FileReadData|smb2.FileExecute) == 0 {
		return fail(smb2.StatusAccessDenied)
	}
	if c.srv.ioConflict(o, req.Offset, uint64(req.Length), false) {
		return fail(smb2.StatusFileLockConflict)
	}
	buf := make([]byte, req.Length)
	n, err := o.f.ReadAt(buf, int64(req.Offset))
	if err != nil && !errors.Is(err, io.EOF) {
		return fail(statusOf(err))
	}
	if (n == 0 && req.Length > 0) || uint32(n) < req.MinimumCount {
		return fail(smb2.StatusEndOfFile)
	}
	if req.Flags&smb2.ReadFlagRequestCompressed != 0 {
		r.compress = true
	}
	return ok((&smb2.ReadResponse{Data: buf[:n]}).Encode())
}

func (c *conn) writeFile(r *request) reply {
	req, err := smb2.DecodeWriteRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	if len(req.Data) > maxIO || !c.chargeOK(r.hdr, uint32(len(req.Data))) {
		return fail(smb2.StatusInvalidParameter)
	}
	if o.pipe != nil {
		return o.pipe.write(r, req)
	}
	if o.isDir || o.f == nil {
		return fail(smb2.StatusInvalidDeviceRequest)
	}
	off := req.Offset
	switch {
	case off == math.MaxUint64 && o.access&smb2.FileAppendData != 0:
		fi, err := o.f.Stat()
		if err != nil {
			return fail(statusOf(err))
		}
		off = uint64(fi.Size)
	case o.access&smb2.FileWriteData == 0:
		return fail(smb2.StatusAccessDenied)
	case off > math.MaxInt64-uint64(len(req.Data)):
		return fail(smb2.StatusInvalidParameter)
	}
	if c.srv.ioConflict(o, off, uint64(len(req.Data)), true) {
		return fail(smb2.StatusFileLockConflict)
	}
	n, err := o.f.WriteAt(req.Data, int64(off))
	if err != nil {
		return fail(statusOf(err))
	}
	c.srv.breakReaders(o)
	if req.Flags&smb2.WriteFlagWriteThrough != 0 || o.options&smb2.FileWriteThrough != 0 {
		if err := o.f.Sync(); err != nil {
			return fail(statusOf(err))
		}
	}
	c.srv.changed(o.tree.share, o.name, actionFor(smb2.FileActionModified, o.stream), false)
	return ok((&smb2.WriteResponse{Count: uint32(n)}).Encode())
}

func (c *conn) lock(r *request) reply {
	req, err := smb2.DecodeLockRequest(r.msg)
	if err != nil || len(req.Locks) == 0 {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	if o.file == nil {
		return fail(smb2.StatusInvalidDeviceRequest)
	}
	unlock := req.Locks[0].Flags&smb2.LockFlagUnlock != 0
	for i, l := range req.Locks {
		if l.Length > 0 && l.Offset > math.MaxUint64-l.Length+1 {
			return fail(smb2.StatusInvalidLockRange)
		}
		if (l.Flags&smb2.LockFlagUnlock != 0) != unlock {
			// Windows applies the unlocks before the offending element.
			if unlock {
				if rep := c.srv.unlock(o, req.Locks[:i]); rep.status != 0 {
					return rep
				}
			}
			return fail(smb2.StatusInvalidParameter)
		}
		if !unlock {
			switch l.Flags &^ smb2.LockFlagFailImmediately {
			case smb2.LockFlagShared, smb2.LockFlagExclusive:
			default:
				return fail(smb2.StatusInvalidParameter)
			}
			if len(req.Locks) > 1 && l.Flags&smb2.LockFlagFailImmediately == 0 {
				return fail(smb2.StatusInvalidParameter)
			}
		} else if l.Flags != smb2.LockFlagUnlock {
			return fail(smb2.StatusInvalidParameter)
		}
	}
	replay, granted := o.lockSequence(req.LockSequence, c.srv.Multichannel && r.sess.dialect >= smb2.SMB300)
	if replay {
		return ok(echoBody)
	}
	if unlock {
		rep := c.srv.unlock(o, req.Locks)
		if rep.status == 0 {
			granted()
		}
		return rep
	}
	waiter, st := c.srv.tryLock(o, req.Locks)
	if waiter == nil {
		if st != 0 {
			return fail(st)
		}
		granted()
		c.srv.breakReaders(o) // a byte-range lock breaks level II caching, MS-FSA 2.1.4.12
		return ok(echoBody)
	}
	return r.goAsync(func(ctx context.Context) reply {
		for {
			select {
			case <-waiter:
			case <-ctx.Done():
				return fail(smb2.StatusCancelled)
			}
			if o.isClosed() {
				return fail(smb2.StatusRangeNotLocked)
			}
			if waiter, st = c.srv.tryLock(o, req.Locks); waiter == nil {
				if st != 0 {
					return fail(st)
				}
				granted()
				c.srv.breakReaders(o)
				return ok(echoBody)
			}
		}
	})
}

func (o *open) isClosed() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.closed
}

// tryLock grants all of locks or none. A blocking request that conflicts
// returns a channel closed when locks change.
func (s *Server) tryLock(o *open, locks []smb2.LockElement) (chan struct{}, smb2.Status) {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	f := o.file
	for i, l := range locks {
		excl := l.Flags&smb2.LockFlagExclusive != 0
		for _, h := range f.locks {
			// A shared lock may stack on the same open's exclusive one.
			if overlap(l.Offset, l.Length, h.off, h.length) && (excl || h.excl && h.open != o) {
				if l.Flags&smb2.LockFlagFailImmediately != 0 {
					return nil, smb2.StatusLockNotGranted
				}
				w := make(chan struct{})
				f.waiters = append(f.waiters, w)
				return w, 0
			}
		}
		for _, p := range locks[:i] {
			if overlap(l.Offset, l.Length, p.Offset, p.Length) && (excl || p.Flags&smb2.LockFlagExclusive != 0) {
				return nil, smb2.StatusLockNotGranted
			}
		}
	}
	for _, l := range locks {
		f.locks = append(f.locks, &byteLock{open: o, off: l.Offset, length: l.Length, excl: l.Flags&smb2.LockFlagExclusive != 0})
	}
	return nil, 0
}

func (s *Server) unlock(o *open, locks []smb2.LockElement) reply {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	f := o.file
	for _, l := range locks {
		found := false
		for i, h := range f.locks {
			if h.open == o && h.off == l.Offset && h.length == l.Length {
				f.locks = append(f.locks[:i], f.locks[i+1:]...)
				found = true
				break
			}
		}
		if !found {
			f.wake()
			return fail(smb2.StatusRangeNotLocked)
		}
	}
	f.wake()
	return ok(echoBody)
}
