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
	"io/fs"
	"math"
	"testing"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func TestReadWrite(t *testing.T) {
	m := memfs.New()
	seed(t, m, "f", "hello world")
	efs := &errFS{FS: m, fail: map[string]error{}}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = efs })
	c := connect(t, addr)
	rw := c.mustOpen(createReq("f"))
	wo := c.mustOpen(oplockReq("f", 0, smb2.FileWriteData))
	ao := c.mustOpen(oplockReq("f", 0, smb2.FileAppendData))
	ro := c.mustOpen(oplockReq("f", 0, smb2.FileReadData))
	dir := c.mustOpen(dirReq(""))
	other := connect(t, addr)
	locked := other.mustOpen(createReq("locked"))
	want(t, other.status(smb2.Lock, (&smb2.LockRequest{FileID: locked, Locks: []smb2.LockElement{
		{Offset: 0, Length: 4, Flags: smb2.LockFlagExclusive | smb2.LockFlagFailImmediately}}}).Encode()), 0)
	lk := c.mustOpen(createReq("locked"))

	read := func(fid smb2.FileID, off uint64, n, min uint32, mods ...func(*smb2.Header)) smb2.Status {
		return c.status(smb2.Read, (&smb2.ReadRequest{FileID: fid, Offset: off, Length: n, MinimumCount: min}).Encode(), mods...)
	}
	write := func(fid smb2.FileID, off uint64, n int, flags uint32, mods ...func(*smb2.Header)) smb2.Status {
		return c.status(smb2.Write, (&smb2.WriteRequest{FileID: fid, Offset: off, Data: make([]byte, n), Flags: flags}).Encode(), mods...)
	}
	fail := func(op string, err error, run func() smb2.Status) func() smb2.Status {
		return func() smb2.Status {
			defer efs.set(op, err)()
			return run()
		}
	}
	tests := []struct {
		name   string
		run    func() smb2.Status
		status smb2.Status
	}{
		{"read", func() smb2.Status { return read(rw, 0, 5, 5) }, 0},
		{"read malformed", func() smb2.Status { return c.status(smb2.Read, []byte{49, 0}) }, smb2.StatusInvalidParameter},
		{"read unknown", func() smb2.Status { return read(smb2.FileID{3}, 0, 1, 0) }, smb2.StatusFileClosed},
		{"read too large", func() smb2.Status { return read(rw, 0, 16<<20, 0) }, smb2.StatusInvalidParameter},
		{"read charge too small", func() smb2.Status { return read(rw, 0, 1<<20, 0) }, smb2.StatusInvalidParameter},
		{"read with enough charge", func() smb2.Status {
			return read(rw, 0, 1<<17, 0, func(h *smb2.Header) { h.CreditCharge = 2 })
		}, 0},
		{"read directory", func() smb2.Status { return read(dir, 0, 1, 0) }, smb2.StatusInvalidDeviceRequest},
		{"read without access", func() smb2.Status { return read(wo, 0, 1, 0) }, smb2.StatusAccessDenied},
		{"read locked range", func() smb2.Status { return read(lk, 0, 2, 0) }, smb2.StatusFileLockConflict},
		{"read offset past MaxInt64", func() smb2.Status { return read(rw, math.MaxUint64, 1, 0) }, smb2.StatusInvalidParameter},
		{"read after a rejected offset", func() smb2.Status { return read(rw, 0, 1, 0) }, 0},
		{"read past end", func() smb2.Status { return read(rw, 100, 2, 0) }, smb2.StatusEndOfFile},
		{"read short of minimum", func() smb2.Status { return read(rw, 8, 10, 5) }, smb2.StatusEndOfFile},
		{"read fails", fail("read", fs.ErrPermission, func() smb2.Status { return read(rw, 0, 1, 0) }), smb2.StatusAccessDenied},
		{"write", func() smb2.Status { return write(rw, 0, 3, 0) }, 0},
		{"write malformed", func() smb2.Status { return c.status(smb2.Write, []byte{49, 0}) }, smb2.StatusInvalidParameter},
		{"write unknown", func() smb2.Status { return write(smb2.FileID{3}, 0, 1, 0) }, smb2.StatusFileClosed},
		{"write charge too small", func() smb2.Status { return write(rw, 0, 1<<17, 0) }, smb2.StatusInvalidParameter},
		{"write directory", func() smb2.Status { return write(dir, 0, 1, 0) }, smb2.StatusInvalidDeviceRequest},
		{"write without access", func() smb2.Status { return write(ro, 0, 1, 0) }, smb2.StatusAccessDenied},
		{"append", func() smb2.Status { return write(ao, math.MaxUint64, 2, 0) }, 0},
		{"append without append access", func() smb2.Status { return write(wo, math.MaxUint64, 2, 0) }, smb2.StatusInvalidParameter},
		{"append, stat fails", fail("fstat", fs.ErrInvalid, func() smb2.Status { return write(ao, math.MaxUint64, 2, 0) }),
			smb2.StatusInvalidParameter},
		{"write locked range", func() smb2.Status { return write(lk, 2, 4, 0) }, smb2.StatusFileLockConflict},
		{"write fails", fail("write", vfs.ErrNoSpace, func() smb2.Status { return write(rw, 0, 1, 0) }), smb2.StatusDiskFull},
		{"write through", func() smb2.Status { return write(rw, 0, 1, smb2.WriteFlagWriteThrough) }, 0},
		{"write through fails", fail("sync", vfs.ErrNoSpace, func() smb2.Status {
			return write(rw, 0, 1, smb2.WriteFlagWriteThrough)
		}), smb2.StatusDiskFull},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { want(t, tt.run(), tt.status) })
	}
}

func TestReadSmallMTU(t *testing.T) {
	m := memfs.New()
	seed(t, m, "f", "x")
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := dial(t, addr)
	want(t, c.negotiate(c.negReq(smb2.SMB202)), 0)
	want(t, c.login(ntlmUser(testUser, testPass)), 0)
	want(t, c.treeConnect("data"), 0)
	fid := c.mustOpen(createReq("f"))
	want(t, c.status(smb2.Read, (&smb2.ReadRequest{FileID: fid, Length: 65537}).Encode()), smb2.StatusInvalidParameter)
	want(t, c.status(smb2.Read, (&smb2.ReadRequest{FileID: fid, Length: 65536}).Encode()), 0)
}

func lockReq(fid smb2.FileID, locks ...smb2.LockElement) []byte {
	return (&smb2.LockRequest{FileID: fid, Locks: locks}).Encode()
}

func TestLock(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	fid := c.mustOpen(createReq("f"))
	other := c.mustOpen(createReq("f"))
	excl := uint32(smb2.LockFlagExclusive | smb2.LockFlagFailImmediately)
	shared := uint32(smb2.LockFlagShared | smb2.LockFlagFailImmediately)
	tests := []struct {
		name   string
		body   []byte
		status smb2.Status
	}{
		{"malformed", []byte{48, 0, 0, 0}, smb2.StatusInvalidParameter},
		{"unknown", lockReq(smb2.FileID{2}, smb2.LockElement{Length: 1, Flags: excl}), smb2.StatusFileClosed},
		{"range overflow", lockReq(fid, smb2.LockElement{Offset: math.MaxUint64, Length: 2, Flags: excl}), smb2.StatusInvalidLockRange},
		{"mixed lock and unlock", lockReq(fid, smb2.LockElement{Length: 1, Flags: excl}, smb2.LockElement{Offset: 5, Length: 1, Flags: smb2.LockFlagUnlock}),
			smb2.StatusInvalidParameter},
		{"shared and exclusive", lockReq(fid, smb2.LockElement{Length: 1, Flags: smb2.LockFlagShared | smb2.LockFlagExclusive}),
			smb2.StatusInvalidParameter},
		{"several blocking", lockReq(fid, smb2.LockElement{Length: 1, Flags: smb2.LockFlagExclusive},
			smb2.LockElement{Offset: 4, Length: 1, Flags: smb2.LockFlagExclusive}), smb2.StatusInvalidParameter},
		{"unlock with extra flags", lockReq(fid, smb2.LockElement{Length: 1, Flags: smb2.LockFlagUnlock | smb2.LockFlagFailImmediately}),
			smb2.StatusInvalidParameter},
		{"unlock not locked", lockReq(fid, smb2.LockElement{Length: 1, Flags: smb2.LockFlagUnlock}), smb2.StatusRangeNotLocked},
		{"lock", lockReq(fid, smb2.LockElement{Offset: 0, Length: 10, Flags: excl}), 0},
		{"conflict", lockReq(other, smb2.LockElement{Offset: 5, Length: 10, Flags: shared}), smb2.StatusLockNotGranted},
		{"overlap within one request", lockReq(other, smb2.LockElement{Offset: 20, Length: 10, Flags: excl},
			smb2.LockElement{Offset: 25, Length: 1, Flags: shared}), smb2.StatusLockNotGranted},
		{"shared locks coexist", lockReq(other, smb2.LockElement{Offset: 100, Length: 10, Flags: shared},
			smb2.LockElement{Offset: 105, Length: 10, Flags: shared}), 0},
		{"zero length", lockReq(other, smb2.LockElement{Offset: 5, Length: 0, Flags: excl}), 0},
		{"shared on the same open's exclusive", lockReq(fid, smb2.LockElement{Offset: 0, Length: 10, Flags: smb2.LockFlagShared}), 0},
		{"exclusive on the same open's exclusive", lockReq(fid, smb2.LockElement{Offset: 0, Length: 10, Flags: excl}), smb2.StatusLockNotGranted},
		{"unlock the shared one", lockReq(fid, smb2.LockElement{Offset: 0, Length: 10, Flags: smb2.LockFlagUnlock}), 0},
		{"unlock then lock", lockReq(fid, smb2.LockElement{Offset: 0, Length: 10, Flags: smb2.LockFlagUnlock},
			smb2.LockElement{Offset: 50, Length: 1, Flags: excl}), smb2.StatusInvalidParameter},
		{"failed unlock then lock", lockReq(fid, smb2.LockElement{Offset: 0, Length: 10, Flags: smb2.LockFlagUnlock},
			smb2.LockElement{Offset: 50, Length: 1, Flags: excl}), smb2.StatusRangeNotLocked},
		{"the unlock took effect", lockReq(fid, smb2.LockElement{Offset: 0, Length: 10, Flags: smb2.LockFlagUnlock}), smb2.StatusRangeNotLocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { want(t, c.status(smb2.Lock, tt.body), tt.status) })
	}
}

func TestBlockingLock(t *testing.T) {
	_, addr := newServer(t, nil)
	excl := smb2.LockElement{Offset: 0, Length: 10, Flags: smb2.LockFlagExclusive | smb2.LockFlagFailImmediately}
	blocking := smb2.LockElement{Offset: 0, Length: 10, Flags: smb2.LockFlagExclusive}
	// start locks [0,10) on holder and queues a blocking lock on waiter.
	start := func(t *testing.T) (*client, smb2.FileID, smb2.FileID, uint64) {
		c := connect(t, addr)
		holder := c.mustOpen(createReq("f"))
		waiter := c.mustOpen(createReq("f"))
		want(t, c.status(smb2.Lock, lockReq(holder, excl)), 0)
		msg := c.build(smb2.Lock, lockReq(waiter, blocking))
		c.write(msg)
		id := hdr(t, msg).MessageID
		c.lastAsync = c.interim(id)
		return c, holder, waiter, id
	}
	t.Run("granted on unlock", func(t *testing.T) {
		c, holder, _, id := start(t)
		want(t, c.status(smb2.Lock, lockReq(holder, smb2.LockElement{Offset: 50, Length: 1, Flags: smb2.LockFlagExclusive | smb2.LockFlagFailImmediately})), 0)
		want(t, c.status(smb2.Lock, lockReq(holder, smb2.LockElement{Offset: 50, Length: 1, Flags: smb2.LockFlagUnlock})), 0)
		want(t, c.status(smb2.Lock, lockReq(holder, smb2.LockElement{Offset: 0, Length: 10, Flags: smb2.LockFlagUnlock})), 0)
		h, _ := c.recv(id)
		want(t, h.Status, 0)
	})
	t.Run("granted when the holder closes", func(t *testing.T) {
		c, holder, _, id := start(t)
		want(t, c.closeFile(holder), 0)
		h, _ := c.recv(id)
		want(t, h.Status, 0)
	})
	t.Run("waiter closed", func(t *testing.T) {
		c, _, waiter, id := start(t)
		want(t, c.closeFile(waiter), 0)
		h, _ := c.recv(id)
		want(t, h.Status, smb2.StatusRangeNotLocked)
	})
	t.Run("cancelled by async id", func(t *testing.T) {
		c, _, _, id := start(t)
		c.write(c.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) {
			h.Flags, h.AsyncID, h.MessageID, h.CreditCharge = smb2.FlagAsyncCommand, c.lastAsync, id, 0
		}))
		h, _ := c.recv(id)
		want(t, h.Status, smb2.StatusCancelled)
	})
	t.Run("cancelled by message id", func(t *testing.T) {
		c, _, _, id := start(t)
		c.write(c.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) { h.MessageID, h.CreditCharge = id, 0 }))
		h, _ := c.recv(id)
		want(t, h.Status, smb2.StatusCancelled)
	})
	t.Run("cancel of nothing", func(t *testing.T) {
		c, _, _, id := start(t)
		c.write(c.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) { h.MessageID, h.CreditCharge = id+1000, 0 }))
		want(t, c.status(smb2.Echo, smb2.EncodeEmpty()), 0)
		c.write(c.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) { h.MessageID, h.CreditCharge = id, 0 }))
		h, _ := c.recv(id)
		want(t, h.Status, smb2.StatusCancelled)
	})
	t.Run("connection drops while waiting", func(t *testing.T) {
		c, _, _, _ := start(t)
		_ = c.nc.Close()
	})
}
