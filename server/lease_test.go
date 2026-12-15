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
	"fmt"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
)

const leaseRWH = smb2.LeaseReadCaching | smb2.LeaseWriteCaching | smb2.LeaseHandleCaching

func leaseCtx(key smb2.GUID, state uint32, v2 bool) smb2.CreateContext {
	d := append([]byte(nil), key[:]...)
	d = le.AppendUint32(d, state)
	d = le.AppendUint32(d, 0)
	d = le.AppendUint64(d, 0)
	if v2 {
		d = append(d, 0xaa)
		d = append(d, make([]byte, 19)...)
	}
	return smb2.CreateContext{Name: smb2.CreateRequestLease, Data: d}
}

func leaseReq(name string, key smb2.GUID, state uint32, v2 bool) *smb2.CreateRequest {
	return modReq(name, func(r *smb2.CreateRequest) {
		r.RequestedOplockLevel = smb2.OplockLevelLease
		r.Contexts = []smb2.CreateContext{leaseCtx(key, state, v2)}
	})
}

func oplockReq(name string, level uint8, access uint32) *smb2.CreateRequest {
	return modReq(name, func(r *smb2.CreateRequest) { r.RequestedOplockLevel, r.DesiredAccess = level, access })
}

// grantedLease returns the lease state of a CREATE response, -1 if none.
func grantedLease(r *smb2.CreateResponse) int {
	d, ok := smb2.FindContext(r.Contexts, smb2.CreateRequestLease)
	if !ok {
		return -1
	}
	return int(le.Uint32(d[16:]))
}

// pair connects two clients with distinct client GUIDs.
func pair(t *testing.T, addr string) (*client, *client) {
	t.Helper()
	a := connect(t, addr)
	b := dial(t, addr)
	b.guid[0] = 0x43
	want(t, b.negotiate(b.negReq()), 0)
	want(t, b.login(ntlmUser(testUser, testPass)), 0)
	want(t, b.treeConnect("data"), 0)
	return a, b
}

// startCreate sends a CREATE expected to wait for a break and returns its
// message id once the interim response arrived.
func (c *client) startCreate(req *smb2.CreateRequest) uint64 {
	c.t.Helper()
	msg := c.build(smb2.Create, req.Encode())
	c.write(msg)
	id := hdr(c.t, msg).MessageID
	c.lastAsync = c.interim(id)
	return id
}

// breakMsg reads the next unsolicited OPLOCK_BREAK.
func (c *client) breakMsg() any {
	c.t.Helper()
	var m []byte
	if len(c.breaks) > 0 {
		m, c.breaks = c.breaks[0], c.breaks[1:]
	} else {
		m = c.readFrame()[0]
	}
	if h := hdr(c.t, m); h.Command != smb2.OplockBreak || h.MessageID != 0xffffffffffffffff {
		c.t.Fatalf("got %v %d, want a break", h.Command, h.MessageID)
	}
	b, err := smb2.DecodeBreak(m)
	if err != nil {
		c.t.Fatal(err)
	}
	return b
}

func (c *client) leaseAck(key smb2.GUID, state uint32) smb2.Status {
	c.t.Helper()
	return c.status(smb2.OplockBreak, (&smb2.LeaseBreakAck{LeaseKey: key, LeaseState: state}).Encode())
}

func (c *client) oplockAck(fid smb2.FileID, level uint8, mods ...func(*smb2.Header)) smb2.Status {
	c.t.Helper()
	return c.status(smb2.OplockBreak, (&smb2.OplockBreakMsg{OplockLevel: level, FileID: fid}).Encode(), mods...)
}

func TestLeaseBreak(t *testing.T) {
	_, addr := newServer(t, nil)
	k1 := smb2.GUID{1}
	a, b := pair(t, addr)
	st, cr := a.open(leaseReq("f", k1, leaseRWH, true))
	want(t, st, 0)
	if grantedLease(cr) != int(leaseRWH) {
		t.Fatalf("lease %#x", grantedLease(cr))
	}
	want(t, a.leaseAck(smb2.GUID{0xee}, 0), smb2.StatusObjectNameNotFound)
	want(t, a.leaseAck(k1, 0), smb2.StatusUnsuccessful)

	id := b.startCreate(createReq("f"))
	n, ok := a.breakMsg().(*smb2.LeaseBreakNotification)
	if !ok || n.NewLeaseState != smb2.LeaseReadCaching|smb2.LeaseHandleCaching || n.Flags&smb2.LeaseBreakAckRequired == 0 {
		t.Fatalf("break %+v", n)
	}
	want(t, a.leaseAck(k1, leaseRWH), smb2.StatusRequestNotAccepted)
	want(t, a.leaseAck(k1, n.NewLeaseState), 0)
	h, _ := b.recv(id)
	want(t, h.Status, 0)

	// Same key, same file: shares the lease; same key elsewhere: refused.
	st, cr = a.open(leaseReq("f", k1, leaseRWH, true))
	want(t, st, 0)
	if grantedLease(cr) < 0 {
		t.Fatal("no lease on the second open")
	}
	st, _ = a.open(leaseReq("g", k1, leaseRWH, true))
	want(t, st, smb2.StatusInvalidParameter)
	st, cr = a.open(modReq("dir", func(r *smb2.CreateRequest) {
		r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, smb2.GenericRead
		r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelLease, []smb2.CreateContext{leaseCtx(smb2.GUID{3}, leaseRWH, false)}
	}))
	want(t, st, 0)
	if grantedLease(cr) >= 0 {
		t.Fatal("lease on a directory")
	}
}

func TestLeaseBreakOnWrite(t *testing.T) {
	_, addr := newServer(t, nil)
	a, b := pair(t, addr)
	st, _ := a.open(leaseReq("f", smb2.GUID{1}, smb2.LeaseReadCaching, false))
	want(t, st, 0)
	fid := b.mustOpen(createReq("f"))
	want(t, b.writeAt(fid, 0, []byte("x")), 0)
	n, ok := a.breakMsg().(*smb2.LeaseBreakNotification)
	if !ok || n.NewLeaseState != 0 || n.Flags&smb2.LeaseBreakAckRequired != 0 {
		t.Fatalf("break %+v", n)
	}
}

func TestLeaseBreakWaiters(t *testing.T) {
	tests := []struct {
		name string
		// resolve ends a's lease break.
		resolve func(t *testing.T, a *client, fid smb2.FileID)
		timeout time.Duration
	}{
		{"acknowledged", func(t *testing.T, a *client, _ smb2.FileID) {
			want(t, a.leaseAck(smb2.GUID{1}, smb2.LeaseHandleCaching|smb2.LeaseReadCaching), 0)
		}, 0},
		{"holder closes", func(t *testing.T, a *client, fid smb2.FileID) {
			want(t, a.closeFile(fid), 0)
		}, 0},
		{"timeout", func(*testing.T, *client, smb2.FileID) {}, time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.BreakTimeout = tt.timeout })
			a, b := pair(t, addr)
			st, cr := a.open(leaseReq("f", smb2.GUID{1}, leaseRWH, false))
			want(t, st, 0)
			id1 := b.startCreate(createReq("f"))
			a.breakMsg()
			id2 := b.startCreate(createReq("f"))
			tt.resolve(t, a, cr.FileID)
			for _, id := range []uint64{id1, id2} {
				h, _ := b.recv(id)
				want(t, h.Status, 0)
			}
		})
	}
}

func TestOplockBreak(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.EncryptData = true })
	encrypted := func(t *testing.T) (*client, *client) {
		a, b := dial(t, addr), dial(t, addr)
		b.guid[0] = 0x43
		for _, c := range []*client{a, b} {
			want(t, c.negotiate(c.negReq()), 0)
			want(t, c.login(ntlmUser(testUser, testPass)), 0)
			c.encrypt = true
			want(t, c.treeConnect("data"), 0)
		}
		return a, b
	}
	t.Run("batch to level II", func(t *testing.T) {
		a, b := encrypted(t)
		st, cr := a.open(oplockReq("f", smb2.OplockLevelBatch, smb2.GenericRead|smb2.GenericWrite))
		want(t, st, 0)
		if cr.OplockLevel != smb2.OplockLevelBatch {
			t.Fatalf("oplock %d", cr.OplockLevel)
		}
		want(t, a.oplockAck(cr.FileID, smb2.OplockLevelNone), smb2.StatusInvalidOplockProtocol)
		id := b.startCreate(oplockReq("f", smb2.OplockLevelBatch, smb2.GenericRead))
		ob, ok := a.breakMsg().(*smb2.OplockBreakMsg)
		if !ok || ob.OplockLevel != smb2.OplockLevelII {
			t.Fatalf("break %+v", ob)
		}
		want(t, a.oplockAck(cr.FileID, smb2.OplockLevelBatch), smb2.StatusInvalidParameter)
		want(t, a.oplockAck(cr.FileID, smb2.OplockLevelII, func(h *smb2.Header) { h.TreeID = 99 }), smb2.StatusNetworkNameDeleted)
		want(t, a.oplockAck(smb2.FileID{9}, smb2.OplockLevelII), smb2.StatusFileClosed)
		want(t, a.status(smb2.OplockBreak, []byte{1, 0}), smb2.StatusInvalidParameter)
		want(t, a.status(smb2.OplockBreak, (&smb2.LeaseBreakNotification{}).Encode()), smb2.StatusInvalidParameter)
		want(t, a.oplockAck(cr.FileID, smb2.OplockLevelII), 0)
		h, resp := b.recv(id)
		want(t, h.Status, 0)
		bcr, _ := smb2.DecodeCreateResponse(resp)
		if bcr.OplockLevel != smb2.OplockLevelII {
			t.Fatalf("second open oplock %d", bcr.OplockLevel)
		}
		b.mustOpen(modReq("f", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOverwriteIf }))
		if ob, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok || ob.OplockLevel != smb2.OplockLevelNone {
			t.Fatalf("break %+v", ob)
		}
	})
	t.Run("level II to none", func(t *testing.T) {
		a, b := encrypted(t)
		st, cr := a.open(oplockReq("g", smb2.OplockLevelII, smb2.GenericRead))
		want(t, st, 0)
		if cr.OplockLevel != smb2.OplockLevelII {
			t.Fatalf("oplock %d", cr.OplockLevel)
		}
		b.mustOpen(modReq("g", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOverwriteIf }))
		if ob, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok || ob.OplockLevel != smb2.OplockLevelNone {
			t.Fatalf("break %+v", ob)
		}
		st, cr = b.open(oplockReq("g", smb2.OplockLevelExclusive, smb2.GenericRead))
		want(t, st, 0)
		if cr.OplockLevel != smb2.OplockLevelII {
			t.Fatalf("exclusive with other opens got %d", cr.OplockLevel)
		}
		writer := b.mustOpen(createReq("w"))
		st, cr = a.open(oplockReq("w", smb2.OplockLevelII, smb2.GenericRead))
		want(t, st, 0)
		want(t, b.writeAt(writer, 0, []byte("x")), 0)
		if ob, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok || ob.OplockLevel != smb2.OplockLevelNone || ob.FileID != cr.FileID {
			t.Fatalf("break %+v", ob)
		}
	})
	t.Run("breaking already", func(t *testing.T) {
		a, b := encrypted(t)
		st, cr := a.open(oplockReq("h", smb2.OplockLevelExclusive, smb2.GenericRead))
		want(t, st, 0)
		id1 := b.startCreate(createReq("h"))
		a.breakMsg()
		id2 := b.startCreate(createReq("h"))
		want(t, a.oplockAck(cr.FileID, smb2.OplockLevelNone), 0)
		for _, id := range []uint64{id1, id2} {
			h, _ := b.recv(id)
			want(t, h.Status, 0)
		}
	})
	t.Run("cancel while waiting", func(t *testing.T) {
		a, b := encrypted(t)
		st, _ := a.open(oplockReq("i", smb2.OplockLevelBatch, smb2.GenericRead))
		want(t, st, 0)
		id := b.startCreate(createReq("i"))
		a.breakMsg()
		b.write(b.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) {
			h.Flags, h.AsyncID, h.MessageID, h.CreditCharge = smb2.FlagAsyncCommand, b.lastAsync, id, 0
		}))
		h, _ := b.recv(id)
		want(t, h.Status, smb2.StatusCancelled)
	})
	t.Run("directory gets no oplock", func(t *testing.T) {
		a, _ := encrypted(t)
		st, cr := a.open(modReq("dir", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.DesiredAccess, r.RequestedOplockLevel = smb2.FileDirectoryFile, smb2.GenericRead, smb2.OplockLevelBatch
		}))
		want(t, st, 0)
		if cr.OplockLevel != 0 {
			t.Fatalf("oplock %d on a directory", cr.OplockLevel)
		}
	})
}

func TestOplockBreakTimeout(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.BreakTimeout = time.Millisecond })
	a, b := pair(t, addr)
	st, _ := a.open(oplockReq("f", smb2.OplockLevelBatch, smb2.GenericRead))
	want(t, st, 0)
	id := b.startCreate(createReq("f"))
	h, _ := b.recv(id)
	want(t, h.Status, 0)
}

// TestOplockSamba follows the oplock breaks of smbtorture's smb2.oplock.
func TestOplockSamba(t *testing.T) {
	_, addr := newServer(t, nil)
	exclusiveOpen := func(name string, level uint8) *smb2.CreateRequest {
		return modReq(name, func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.DesiredAccess, r.ShareAccess = level, smb2.GenericAll, 0
		})
	}
	unlink := func(name string) *smb2.CreateRequest {
		return modReq(name, func(r *smb2.CreateRequest) {
			r.DesiredAccess, r.ShareAccess, r.CreateDisposition, r.CreateOptions = smb2.Delete, smb2.FileShareDelete, smb2.FileOpen, smb2.FileDeleteOnClose
		})
	}
	t.Run("batch breaks to level II on a sharing violation", func(t *testing.T) {
		a, b := pair(t, addr)
		st, cr := a.open(exclusiveOpen("b1", smb2.OplockLevelBatch))
		want(t, st, 0)
		id := b.startCreate(unlink("b1"))
		if ob, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok || ob.OplockLevel != smb2.OplockLevelII || ob.FileID != cr.FileID {
			t.Fatalf("break %+v", ob)
		}
		want(t, a.oplockAck(cr.FileID, smb2.OplockLevelII), 0)
		h, _ := b.recv(id)
		want(t, h.Status, smb2.StatusSharingViolation)
		st, _ = b.open(unlink("b1"))
		want(t, st, smb2.StatusSharingViolation)
		want(t, a.writeAt(cr.FileID, 0, []byte("x")), 0)
		if ob, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok || ob.OplockLevel != smb2.OplockLevelNone || ob.FileID != cr.FileID {
			t.Fatalf("self break %+v", ob)
		}
	})
	t.Run("closing on the break lets the open in", func(t *testing.T) {
		a, b := pair(t, addr)
		st, cr := a.open(exclusiveOpen("b3", smb2.OplockLevelBatch))
		want(t, st, 0)
		id := b.startCreate(unlink("b3"))
		a.breakMsg()
		want(t, a.closeFile(cr.FileID), 0)
		h, _ := b.recv(id)
		want(t, h.Status, 0)
	})
	t.Run("exclusive is not broken by a sharing violation", func(t *testing.T) {
		a, b := pair(t, addr)
		st, _ := a.open(exclusiveOpen("e3", smb2.OplockLevelExclusive))
		want(t, st, 0)
		st, _ = b.open(unlink("e3"))
		want(t, st, smb2.StatusSharingViolation)
	})
	t.Run("growing the allocation breaks level II", func(t *testing.T) {
		a, b := pair(t, addr)
		st, cr := a.open(oplockReq("b12", smb2.OplockLevelII, smb2.GenericRead))
		want(t, st, 0)
		fid := b.mustOpen(createReq("b12"))
		want(t, b.setInfo(fid, smb2.InfoFile, smb2.FileAllocationInformation, le.AppendUint64(nil, 65536)), 0)
		if ob, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok || ob.OplockLevel != smb2.OplockLevelNone || ob.FileID != cr.FileID {
			t.Fatalf("break %+v", ob)
		}
	})
	t.Run("stat open neither breaks nor gets an oplock", func(t *testing.T) {
		a, b := pair(t, addr)
		st, _ := a.open(exclusiveOpen("e4", smb2.OplockLevelBatch))
		want(t, st, 0)
		st, cr := b.open(modReq("e4", func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.ShareAccess = smb2.OplockLevelBatch, 0
			r.DesiredAccess = smb2.FileReadAttributes | smb2.FileWriteAttributes | smb2.Synchronize
		}))
		want(t, st, 0)
		want(t, smb2.Status(cr.OplockLevel), smb2.Status(smb2.OplockLevelNone))
	})
}

// TestLeaseV2Response checks the parent key is echoed only when flagged
// and that a new lease starts one epoch past the client's.
func TestLeaseV2Response(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	for i, flags := range []uint32{0, smb2.LeaseFlagParentKeySet} {
		ctx := leaseCtx(smb2.GUID{0x70, byte(i)}, leaseRWH, true)
		le.PutUint32(ctx.Data[20:], flags)
		le.PutUint16(ctx.Data[48:], 0x4711)
		st, cr := c.open(modReq(fmt.Sprintf("p%d", i), func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelLease, []smb2.CreateContext{ctx}
		}))
		want(t, st, 0)
		d, _ := smb2.FindContext(cr.Contexts, smb2.CreateRequestLease)
		parent := d[32] == 0xaa
		if got := le.Uint32(d[20:]) & smb2.LeaseFlagParentKeySet; got != flags || parent != (flags != 0) {
			t.Fatalf("flags %#x, parent echoed %v", got, parent)
		}
		if e := le.Uint16(d[48:]); e != 0x4712 {
			t.Fatalf("epoch %#x", e)
		}
	}
}

// TestLeaseStatOpen checks a stat open does not keep write caching away.
func TestLeaseStatOpen(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	c.mustOpen(modReq("s", func(r *smb2.CreateRequest) { r.DesiredAccess = smb2.FileReadAttributes }))
	st, cr := c.open(leaseReq("s", smb2.GUID{0x71}, leaseRWH, false))
	want(t, st, 0)
	if grantedLease(cr) != int(leaseRWH) {
		t.Fatalf("lease %#x", grantedLease(cr))
	}
}

// TestLeaseGrant checks the lease state granted next to other opens, as
// Samba grants it.
func TestLeaseGrant(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	r, rh := smb2.LeaseReadCaching, smb2.LeaseReadCaching|smb2.LeaseHandleCaching
	tests := []struct {
		name  string
		first *smb2.CreateRequest
		req   *smb2.CreateRequest
		state int
	}{
		{"zero key is no lease", nil, leaseReq("g1", smb2.GUID{}, leaseRWH, false), -1},
		{"same key upgrades", leaseReq("g2", smb2.GUID{0x72}, r, false), leaseReq("g2", smb2.GUID{0x72}, rh, false), int(rh)},
		{"level II holder keeps handle and write away", oplockReq("g3", smb2.OplockLevelII, smb2.FileReadData), leaseReq("g3", smb2.GUID{0x73}, leaseRWH, false), int(r)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.first != nil {
				c.mustOpen(tt.first)
			}
			st, cr := c.open(tt.req)
			want(t, st, 0)
			if got := grantedLease(cr); got != tt.state {
				t.Fatalf("lease %#x, want %#x", got, tt.state)
			}
		})
	}
}

// TestLeaseBreakUnderWay checks an open that needs no break of its own
// still waits for a lease break already under way: an overwrite breaks a
// handle lease without waiting, the next open waits for the ack.
func TestLeaseBreakUnderWay(t *testing.T) {
	_, addr := newServer(t, nil)
	a, b := pair(t, addr)
	rh := smb2.LeaseReadCaching | smb2.LeaseHandleCaching
	key := smb2.GUID{0x74}
	a.mustOpen(leaseReq("w", key, rh, false))
	b.mustOpen(modReq("w", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOverwriteIf }))
	a.breakMsg()
	id := b.startCreate(createReq("w"))
	want(t, a.leaseAck(key, 0), 0)
	h, _ := b.recv(id)
	want(t, h.Status, 0)
}

// TestLeaseGrantDisconnected follows smbtorture's
// keep-disconnected-rh-with-rwh-open: a disconnected durable open still
// keeps write caching from a new lease.
func TestLeaseGrantDisconnected(t *testing.T) {
	_, addr := newServer(t, nil)
	a := connect(t, addr)
	rh := smb2.LeaseReadCaching | smb2.LeaseHandleCaching
	a.mustOpen(modReq("kd", func(r *smb2.CreateRequest) {
		r.RequestedOplockLevel = smb2.OplockLevelLease
		r.Contexts = []smb2.CreateContext{leaseCtx(smb2.GUID{0x75}, rh, false), {Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 16)}}
	}))
	b := dial(t, addr)
	want(t, b.negotiate(b.negReq()), 0)
	b.prev = a.sess
	want(t, b.login(ntlmUser(testUser, testPass)), 0)
	want(t, b.treeConnect("data"), 0)
	st, cr := b.open(leaseReq("kd", smb2.GUID{0x76}, leaseRWH, false))
	want(t, st, 0)
	if got := grantedLease(cr); got != int(rh) {
		t.Fatalf("lease %#x, want %#x", got, rh)
	}
}

// TestCompoundWaitsForBreak checks that what follows a CREATE waiting on an
// oplock break in a compound runs on its open once the break is acked.
func TestCompoundWaitsForBreak(t *testing.T) {
	_, addr := newServer(t, nil)
	related := func(h *smb2.Header) {
		h.Flags |= smb2.FlagRelatedOperations
		h.SessionID, h.TreeID = 0xffffffffffffffff, 0xffffffff
	}
	asResponse := func(h *smb2.Header) { h.Flags |= smb2.FlagServerToRedir }
	tests := []struct {
		name   string
		share  uint32
		tail   func(*smb2.Header)
		status smb2.Status // of the CREATE and of what follows
		drops  bool
	}{
		{name: "runs on the open", share: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete, tail: related},
		{name: "failed create cascades", tail: related, status: smb2.StatusSharingViolation},
		{name: "malformed tail drops the connection", share: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete,
			tail: asResponse, drops: true},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := connect(t, addr), connect(t, addr)
			name := fmt.Sprintf("cb%d", i)
			req := oplockReq(name, smb2.OplockLevelBatch, smb2.GenericRead|smb2.GenericWrite)
			req.ShareAccess = tt.share
			st, cr := a.open(req)
			want(t, st, 0)
			create := b.build(smb2.Create, createReq(name).Encode())
			query := b.build(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileBasicInformation,
				OutputBufferLength: 64, FileID: smb2.AnyFileID}).Encode(), tt.tail)
			b.write(b.compound(create, query))
			if _, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok {
				t.Fatal("no oplock break")
			}
			want(t, a.oplockAck(cr.FileID, smb2.OplockLevelII), 0)
			if tt.drops {
				b.closed()
				return
			}
			for _, m := range [][]byte{create, query} {
				h, _ := b.recv(hdr(t, m).MessageID)
				want(t, h.Status, tt.status)
			}
		})
	}
}

// TestLockBreaksLevelII checks that a byte-range lock breaks every level II
// oplock on the file to none, the locker's own included, and only once.
func TestLockBreaksLevelII(t *testing.T) {
	_, addr := newServer(t, nil)
	a, b := connect(t, addr), connect(t, addr)
	st, cr := a.open(oplockReq("brl", smb2.OplockLevelBatch, smb2.GenericRead|smb2.GenericWrite))
	want(t, st, 0)
	id := b.startCreate(createReq("brl"))
	if ob, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok || ob.OplockLevel != smb2.OplockLevelII {
		t.Fatalf("break %+v", ob)
	}
	want(t, a.oplockAck(cr.FileID, smb2.OplockLevelII), 0)
	h, _ := b.recv(id)
	want(t, h.Status, 0)
	lock := func(off uint64) smb2.Status {
		return a.status(smb2.Lock, (&smb2.LockRequest{FileID: cr.FileID, Locks: []smb2.LockElement{
			{Offset: off, Length: 4, Flags: smb2.LockFlagExclusive | smb2.LockFlagFailImmediately}}}).Encode())
	}
	want(t, lock(0), 0)
	if ob, ok := a.breakMsg().(*smb2.OplockBreakMsg); !ok || ob.OplockLevel != smb2.OplockLevelNone || ob.FileID != cr.FileID {
		t.Fatalf("break %+v", ob)
	}
	want(t, lock(8), 0)
	if len(a.breaks) != 0 {
		t.Fatalf("%d more breaks", len(a.breaks))
	}
}
