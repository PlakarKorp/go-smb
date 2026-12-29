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
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func TestStatusMapping(t *testing.T) {
	m := memfs.New()
	seed(t, m, "f", "x")
	efs := &errFS{FS: m}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = efs })
	c := connect(t, addr)
	f := c.mustOpen(createReq("f"))
	tests := []struct {
		err    error
		status smb2.Status
	}{
		{fs.ErrNotExist, smb2.StatusObjectNameNotFound},
		{fs.ErrExist, smb2.StatusObjectNameCollision},
		{fs.ErrPermission, smb2.StatusAccessDenied},
		{vfs.ErrNotEmpty, smb2.StatusDirectoryNotEmpty},
		{vfs.ErrIsDir, smb2.StatusFileIsADirectory},
		{vfs.ErrNotDir, smb2.StatusNotADirectory},
		{vfs.ErrNotSupported, smb2.StatusNotSupported},
		{errors.ErrUnsupported, smb2.StatusNotSupported},
		{vfs.ErrNoSpace, smb2.StatusDiskFull},
		{fs.ErrInvalid, smb2.StatusInvalidParameter},
		{fmt.Errorf("wrapped: %w", smb2.StatusSharingViolation), smb2.StatusSharingViolation},
		{errors.New("anything else"), smb2.StatusUnsuccessful},
	}
	for _, tt := range tests {
		t.Run(tt.err.Error(), func(t *testing.T) {
			defer efs.set("rename", tt.err)()
			want(t, c.setInfo(f, smb2.InfoFile, smb2.FileRenameInformation, renameInfo("g", false)), tt.status)
		})
	}
}

func TestBackendErrors(t *testing.T) {
	m := memfs.New()
	seed(t, m, "f", "hello")
	seed(t, m, "s", "x")
	if err := m.SetXattr("f", "user.k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := m.Symlink("f", "lnk"); err != nil {
		t.Fatal(err)
	}
	efs := &errFS{FS: m}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = streamErrFS{efs} })
	c := connect(t, addr)
	f := c.mustOpen(createReq("f"))
	c.mustOpen(createReq("s:x"))
	noEA := c.mustOpen(oplockReq("f", 0, smb2.FileReadAttributes))
	lnk := c.mustOpen(modReq("lnk", func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileOpenReparsePoint }))
	eas := func(name, value string) []byte { return smb2.EncodeEAs([]smb2.EA{{Name: name, Value: []byte(value)}}) }
	query := func(fid smb2.FileID, class uint8) func() smb2.Status {
		return func() smb2.Status { h, _ := c.queryInfo(fid, smb2.InfoFile, class, 4096); return h.Status }
	}
	set := func(fid smb2.FileID, class uint8, buf []byte) func() smb2.Status {
		return func() smb2.Status { return c.setInfo(fid, smb2.InfoFile, class, buf) }
	}
	symlink := (&smb2.SymlinkReparse{SubstituteName: "f", PrintName: "f", Relative: true}).Encode()
	tests := []struct {
		name   string
		fail   string
		err    error
		run    func() smb2.Status
		status smb2.Status
	}{
		{"list xattrs", "listxattr", fs.ErrPermission, query(f, smb2.FileFullEaInformation), smb2.StatusAccessDenied},
		{"xattr vanishes while listed", "getxattr", fs.ErrNotExist, query(f, smb2.FileFullEaInformation), smb2.StatusNoEasOnFile},
		{"full ea without read ea", "", nil, query(noEA, smb2.FileFullEaInformation), smb2.StatusAccessDenied},
		{"list streams", "liststreams", fs.ErrPermission, query(f, smb2.FileStreamInformation), smb2.StatusAccessDenied},
		{"remove a missing xattr", "removexattr", fs.ErrNotExist, set(f, smb2.FileFullEaInformation, eas("user.gone", "")), 0},
		{"set xattr", "setxattr", fs.ErrPermission, set(f, smb2.FileFullEaInformation, eas("user.n", "v")), smb2.StatusAccessDenied},
		{"link", "link", fs.ErrPermission, set(f, smb2.FileLinkInformation, renameInfo("hard", false)), smb2.StatusAccessDenied},
		{"readlink", "readlink", fs.ErrPermission, func() smb2.Status {
			h, _ := c.ioctl(lnk, smb2.FSCTLGetReparsePoint, nil, 4096)
			return h.Status
		}, smb2.StatusAccessDenied},
		{"symlink", "symlink", fs.ErrPermission, func() smb2.Status {
			h, _ := c.ioctl(c.mustOpen(createReq("new1")), smb2.FSCTLSetReparsePoint, symlink, 64)
			return h.Status
		}, smb2.StatusAccessDenied},
		{"close before symlink", "close", fs.ErrPermission, func() smb2.Status {
			h, _ := c.ioctl(c.mustOpen(createReq("new2")), smb2.FSCTLSetReparsePoint, symlink, 64)
			return h.Status
		}, smb2.StatusAccessDenied},
		{"list streams on open", "liststreams", fs.ErrPermission, func() smb2.Status {
			st, _ := c.open(createReq("s:x"))
			return st
		}, smb2.StatusAccessDenied},
		{"open stream", "openstream", vfs.ErrNoSpace, func() smb2.Status {
			st, _ := c.open(createReq("s:y"))
			return st
		}, smb2.StatusDiskFull},
		{"overwrite a stream", "", nil, func() smb2.Status {
			st, _ := c.open(modReq("s:x", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOverwriteIf }))
			return st
		}, 0},
		{"no xattr support", "", nil, func() smb2.Status {
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = &errFS{FS: newSeeded(t)} })
			o := connect(t, addr)
			h, _ := o.queryInfo(o.mustOpen(createReq("f")), smb2.InfoFile, smb2.FileFullEaInformation, 4096)
			return h.Status
		}, smb2.StatusNoEasOnFile},
		{"no times", "notimes:fstat", fs.ErrInvalid, query(f, smb2.FileBasicInformation), 0},
		{"no access time on set", "notimes:f", fs.ErrInvalid, set(f, smb2.FileBasicInformation,
			(&smb2.FileBasicInfo{LastWriteTime: smb2.NewFiletime(time.Now())}).Encode()), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.fail != "" {
				defer efs.set(tt.fail, tt.err)()
			}
			want(t, tt.run(), tt.status)
		})
	}
}

func TestInfoEdges(t *testing.T) {
	m := memfs.New()
	seed(t, m, "f", "x")
	seed(t, m, "ro", "x")
	seed(t, m, "é.txt", "x")
	seed(t, m, "averylongname", "x")
	if err := m.Chmod("ro", 0o444); err != nil {
		t.Fatal(err)
	}
	if err := m.Mkdir("d", 0o777); err != nil {
		t.Fatal(err)
	}
	if err := m.Symlink("d", "dl"); err != nil {
		t.Fatal(err)
	}
	efs := &errFS{FS: m}
	_, addr := newServer(t, func(s *server.Server) {
		s.Shares[0].FS = streamErrFS{efs}
		s.Shares = append(s.Shares, &server.Share{Name: "data2", FS: memfs.New()})
	})
	c := connect(t, addr)
	other := connect(t, addr)
	want(t, other.treeConnect("data2"), 0)
	other.mustOpen(createReq("elsewhere"))
	root := c.mustOpen(modReq("", func(r *smb2.CreateRequest) {
		r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, smb2.GenericRead
	}))
	query := func(fid smb2.FileID, class uint8) smb2.Status {
		h, _ := c.queryInfo(fid, smb2.InfoFile, class, 4096)
		return h.Status
	}
	tests := []struct {
		name   string
		run    func() smb2.Status
		status smb2.Status
	}{
		{"short name of the root", func() smb2.Status { return query(root, smb2.FileAlternateNameInformation) }, 0},
		{"short name of a non-ASCII name", func() smb2.Status {
			return query(c.mustOpen(createReq("é.txt")), smb2.FileAlternateNameInformation)
		}, 0},
		{"short name without a dot", func() smb2.Status {
			return query(c.mustOpen(createReq("averylongname")), smb2.FileAlternateNameInformation)
		}, 0},
		{"normalized name of the root", func() smb2.Status { return query(root, smb2.FileNormalizedNameInformation) }, 0},
		{"directory symlink is followed", func() smb2.Status { return query(c.mustOpen(dirReq("dl")), smb2.FileBasicInformation) }, 0},
		{"clearing read-only fails", func() smb2.Status {
			fid := c.mustOpen(oplockReq("ro", 0, smb2.GenericRead|smb2.FileWriteAttributes))
			defer efs.set("chmod", fs.ErrPermission)()
			return c.setInfo(fid, smb2.InfoFile, smb2.FileBasicInformation, (&smb2.FileBasicInfo{FileAttributes: smb2.FileAttributeNormal}).Encode())
		}, smb2.StatusAccessDenied},
		{"rename with a stream open, beside another share", func() smb2.Status {
			fid := c.mustOpen(createReq("f"))
			c.mustOpen(createReq("f:s"))
			return c.setInfo(fid, smb2.InfoFile, smb2.FileRenameInformation, renameInfo("f2", false))
		}, 0},
		{"rename a directory beside another share", func() smb2.Status {
			fid := c.mustOpen(modReq("d", func(r *smb2.CreateRequest) {
				r.CreateOptions, r.CreateDisposition, r.DesiredAccess = smb2.FileDirectoryFile, smb2.FileOpen, smb2.GenericRead|smb2.Delete
			}))
			return c.setInfo(fid, smb2.InfoFile, smb2.FileRenameInformation, renameInfo("dd", false))
		}, 0},
		{"generic execute", func() smb2.Status {
			st, _ := c.open(oplockReq("f2", 0, smb2.GenericExecute))
			return st
		}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { want(t, tt.run(), tt.status) })
	}
	t.Run("handle of another tree", func(t *testing.T) {
		fid := c.mustOpen(createReq("f2"))
		want(t, c.treeConnect("data"), 0)
		h, _ := c.queryInfo(fid, smb2.InfoFile, smb2.FileBasicInformation, 100)
		want(t, h.Status, smb2.StatusFileClosed)
	})
}

func TestCreateEdges(t *testing.T) {
	tests := []struct {
		name   string
		fs     vfs.FS
		ro     bool
		req    *smb2.CreateRequest
		status smb2.Status
	}{
		{name: "maximum allowed on a read-only share", fs: newSeeded(t), ro: true,
			req: modReq("f", func(r *smb2.CreateRequest) {
				r.DesiredAccess, r.CreateDisposition = smb2.MaximumAllowed, smb2.FileOpen
			})},
		{name: "timewarp without snapshots", fs: &errFS{FS: newSeeded(t)}, req: modReq("f", func(r *smb2.CreateRequest) {
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateTimewarpToken, Data: le.AppendUint64(nil, uint64(smb2.NewFiletime(time.Now())))}}
		}), status: smb2.StatusObjectPathNotFound},
		{name: "descriptor not stored", fs: &failSetSD{newRichFS()}, req: modReq("new", func(r *smb2.CreateRequest) {
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateSdBuffer, Data: testSD()}}
		}), status: smb2.StatusDiskFull},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS, s.Shares[0].ReadOnly = tt.fs, tt.ro })
			c := connect(t, addr)
			st, _ := c.open(tt.req)
			want(t, st, tt.status)
		})
	}
	t.Run("delete the share root", func(t *testing.T) {
		_, addr := newServer(t, nil)
		c := connect(t, addr)
		fid := c.mustOpen(modReq("", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.CreateDisposition = smb2.FileDirectoryFile, smb2.FileOpen
		}))
		want(t, c.setInfo(fid, smb2.InfoFile, smb2.FileDispositionInformation, []byte{1}), smb2.StatusCannotDelete)
	})
}

func TestPatterns(t *testing.T) {
	m := memfs.New()
	for _, n := range []string{"abc", "f", "f.x", "fax"} {
		seed(t, m, n, "x")
	}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := connect(t, addr)
	tests := []struct {
		pattern string
		names   []string
	}{
		{"*c", []string{"abc"}},
		{"f?", nil},
		{`f"x`, []string{"f.x"}},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			st, names := c.queryDir(c.mustOpen(dirReq("")), smb2.FileNamesInformation, 0, tt.pattern, 4096)
			if tt.names == nil {
				want(t, st, smb2.StatusNoSuchFile)
				return
			}
			want(t, st, 0)
			if fmt.Sprint(names) != fmt.Sprint(tt.names) {
				t.Fatalf("names %q, want %q", names, tt.names)
			}
		})
	}
}

func TestNotifyScope(t *testing.T) {
	m := memfs.New()
	for _, d := range []string{"d", "d/e"} {
		if err := m.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	tests := []struct {
		name    string
		tree    bool
		changes []string
		events  []string
	}{
		{"change outside the directory", false, []string{"outside", `d\x`}, []string{"1:x"}},
		{"nested change in a subtree", true, []string{`d\e\y`}, []string{`1:e\y`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, addr)
			id := c.startNotify(c.mustOpen(dirReq("d")), allChanges, tt.tree, 4096)
			c.lastAsync = c.interim(id)
			for _, n := range tt.changes {
				want(t, c.closeFile(c.mustOpen(createReq(n))), 0)
			}
			st, events := c.notifyEvents(id)
			want(t, st, 0)
			if fmt.Sprint(events) != fmt.Sprint(tt.events) {
				t.Fatalf("events %q, want %q", events, tt.events)
			}
		})
	}
}

func TestLeaseEdges(t *testing.T) {
	_, addr := newServer(t, nil)
	k := smb2.GUID{0x51}
	t.Run("no lease context", func(t *testing.T) {
		c := connect(t, addr)
		for _, ctxs := range [][]smb2.CreateContext{nil, {{Name: smb2.CreateRequestLease, Data: make([]byte, 8)}}} {
			st, cr := c.open(modReq("nl", func(r *smb2.CreateRequest) {
				r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelLease, ctxs
			}))
			want(t, st, 0)
			if grantedLease(cr) != -1 {
				t.Fatalf("lease %#x", grantedLease(cr))
			}
		}
	})
	t.Run("handle caching alone is not granted", func(t *testing.T) {
		c := connect(t, addr)
		st, cr := c.open(leaseReq("h", smb2.GUID{0x52}, smb2.LeaseHandleCaching, false))
		want(t, st, 0)
		if grantedLease(cr) != 0 {
			t.Fatalf("lease %#x", grantedLease(cr))
		}
	})
	breaks := []struct {
		name   string
		file   string
		mod    func(r *smb2.CreateRequest)
		state  uint32
		status smb2.Status
	}{
		{"overwrite breaks to none", "ow", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOverwriteIf }, 0, 0},
		{"delete on close keeps handle caching", "doc", func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileDeleteOnClose }, smb2.LeaseReadCaching | smb2.LeaseHandleCaching, 0},
		{"sharing violation drops handle caching", "sv", func(r *smb2.CreateRequest) { r.ShareAccess = 0 }, smb2.LeaseReadCaching | smb2.LeaseWriteCaching, smb2.StatusSharingViolation},
	}
	for i, tt := range breaks {
		t.Run(tt.name, func(t *testing.T) {
			a, b := pair(t, addr)
			key := smb2.GUID{0x60, byte(i)}
			want(t, a.closeFile(a.mustOpen(createReq(tt.file))), 0)
			st, _ := a.open(leaseReq(tt.file, key, leaseRWH, false))
			want(t, st, 0)
			id := b.startCreate(modReq(tt.file, tt.mod))
			n, ok := a.breakMsg().(*smb2.LeaseBreakNotification)
			if !ok || n.NewLeaseState != tt.state {
				t.Fatalf("break %+v", n)
			}
			want(t, a.leaseAck(key, tt.state), 0)
			h, _ := b.recv(id)
			want(t, h.Status, tt.status)
		})
	}
	t.Run("level II survives a reader", func(t *testing.T) {
		a, b := pair(t, addr)
		st, cr := a.open(oplockReq("ii", smb2.OplockLevelII, smb2.GenericRead|smb2.GenericWrite))
		want(t, st, 0)
		want(t, smb2.Status(cr.OplockLevel), smb2.Status(smb2.OplockLevelII))
		st, _ = b.open(oplockReq("ii", 0, smb2.GenericRead))
		want(t, st, 0)
	})
	t.Run("own lease is not broken by a write", func(t *testing.T) {
		c := connect(t, addr)
		fid := c.mustOpen(leaseReq("own", k, leaseRWH, false))
		c.mustOpen(leaseReq("own", k, leaseRWH, false))
		want(t, c.writeAt(fid, 0, []byte("x")), 0)
	})
	t.Run("break in progress is reported", func(t *testing.T) {
		a, b := pair(t, addr)
		key := smb2.GUID{0x53}
		a.mustOpen(leaseReq("bp", key, leaseRWH, true))
		id := b.startCreate(oplockReq("bp", 0, smb2.GenericRead))
		a.breakMsg()
		st, cr := a.open(leaseReq("bp", key, leaseRWH, true))
		want(t, st, 0)
		d, _ := smb2.FindContext(cr.Contexts, smb2.CreateRequestLease)
		if le.Uint32(d[20:])&smb2.LeaseFlagBreakInProgress == 0 {
			t.Fatalf("lease flags %#x", le.Uint32(d[20:]))
		}
		want(t, a.leaseAck(key, smb2.LeaseReadCaching|smb2.LeaseHandleCaching), 0)
		h, _ := b.recv(id)
		want(t, h.Status, 0)
	})
}

// TestDurableExpiry ends the holder's session with PreviousSessionId,
// which disconnects its durable opens before the SESSION_SETUP response,
// then waits, one round trip at a time, for the open to expire.
func TestDurableExpiry(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) {
		s.DurableTimeout, s.BreakTimeout, s.Accounts = 100*time.Millisecond, time.Millisecond, twoAccounts
	})
	dhnq := smb2.CreateContext{Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 16)}
	takeOver := func(t *testing.T, a *client) *client {
		b := dial(t, addr)
		want(t, b.negotiate(b.negReq()), 0)
		b.prev = a.sess
		want(t, b.login(ntlmUser(testUser, testPass)), 0)
		want(t, b.treeConnect("data"), 0)
		return b
	}
	// expired polls with another user's reconnect, refused while the open
	// lives: any other open would close it by breaking its caching.
	expired := func(t *testing.T, a *client, name string, fid smb2.FileID, wait bool) {
		t.Helper()
		o := dial(t, addr)
		o.guid = a.guid
		want(t, o.negotiate(o.negReq()), 0)
		want(t, o.login(ntlmUser("other", "otherpass")), 0)
		want(t, o.treeConnect("data"), 0)
		req := modReq(name, func(r *smb2.CreateRequest) {
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateDurableHandleReconnect, Data: fid[:]}}
		})
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			st, _ := o.open(req)
			if st == smb2.StatusObjectNameNotFound {
				return
			}
			if !wait {
				t.Fatalf("status %v, want it gone at once", st)
			}
			want(t, st, smb2.StatusAccessDenied)
		}
		t.Fatal("durable open never expired")
	}
	tests := []struct {
		name     string
		req      *smb2.CreateRequest
		mismatch bool
	}{
		{"lease", modReq("e1", func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelLease, []smb2.CreateContext{leaseCtx(smb2.GUID{0x71}, leaseRWH, false), dhnq}
		}), false},
		{"batch oplock", modReq("e2", func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelBatch, []smb2.CreateContext{dhnq}
		}), false},
		{"after a refused reconnect", modReq("e3", func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelLease, []smb2.CreateContext{leaseCtx(smb2.GUID{0x73}, leaseRWH, false), dhnq}
		}), true},
	}
	for _, tt := range tests {
		for _, conflict := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/conflict=%v", tt.name, conflict), func(t *testing.T) {
				a := connect(t, addr)
				fid := a.mustOpen(tt.req)
				b := takeOver(t, a)
				if tt.mismatch {
					st, _ := b.open(modReq("wrong-name", func(r *smb2.CreateRequest) {
						r.Contexts = []smb2.CreateContext{{Name: smb2.CreateDurableHandleReconnect, Data: fid[:]}}
					}))
					want(t, st, smb2.StatusObjectNameNotFound)
				}
				exclusive := modReq(tt.req.Name, func(r *smb2.CreateRequest) { r.ShareAccess = 0 })
				if conflict {
					// MS-SMB2 3.3.4.6: a disconnected open that would
					// need a break is closed instead.
					want(t, b.closeFile(b.mustOpen(exclusive)), 0)
					expired(t, a, tt.req.Name, fid, false)
					return
				}
				expired(t, a, tt.req.Name, fid, true)
				want(t, b.closeFile(b.mustOpen(exclusive)), 0) // the next subtest opens the same name
			})
		}
	}
}

func TestDurableReconnectStatFails(t *testing.T) {
	efs := &errFS{FS: memfs.New()}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = streamErrFS{efs} })
	a := connect(t, addr)
	fid := a.mustOpen(modReq("r", func(r *smb2.CreateRequest) {
		r.RequestedOplockLevel = smb2.OplockLevelBatch
		r.Contexts = []smb2.CreateContext{{Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 16)}}
	}))
	b := dial(t, addr)
	want(t, b.negotiate(b.negReq()), 0)
	b.prev = a.sess
	want(t, b.login(ntlmUser(testUser, testPass)), 0)
	want(t, b.treeConnect("data"), 0)
	defer efs.set("fstat", fs.ErrPermission)()
	st, _ := b.open(modReq("r", func(r *smb2.CreateRequest) {
		r.CreateDisposition = smb2.FileOpen
		r.Contexts = []smb2.CreateContext{{Name: smb2.CreateDurableHandleReconnect, Data: fid[:]}}
	}))
	want(t, st, smb2.StatusAccessDenied)
}

func TestIoctlEdges(t *testing.T) {
	m := memfs.New()
	seed(t, m, "src", "0123456789")
	srv, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS, s.Accounts = m, twoAccounts })
	t.Run("resume key of another user", func(t *testing.T) {
		o := dial(t, addr)
		want(t, o.negotiate(o.negReq()), 0)
		want(t, o.login(ntlmUser("other", "otherpass")), 0)
		want(t, o.treeConnect("data"), 0)
		key := resumeKey(t, o, o.mustOpen(createReq("src")))
		c := connect(t, addr)
		h, _ := c.ioctl(c.mustOpen(createReq("dst")), smb2.FSCTLSrvCopychunkWrite,
			(&smb2.CopychunkRequest{SourceKey: key, Chunks: []smb2.Chunk{{Length: 1}}}).Encode(), 64)
		want(t, h.Status, smb2.StatusObjectNameNotFound)
	})
	t.Run("allocated ranges past the end of offsets", func(t *testing.T) {
		c := connect(t, addr)
		h, _ := c.ioctl(c.mustOpen(createReq("src")), smb2.FSCTLQueryAllocatedRanges, ranges(1, math.MaxInt64), 64)
		want(t, h.Status, smb2.StatusInvalidParameter)
	})
	t.Run("read beside a lock", func(t *testing.T) {
		c := connect(t, addr)
		a, b := c.mustOpen(createReq("src")), c.mustOpen(createReq("src"))
		want(t, c.status(smb2.Lock, lockReq(a, smb2.LockElement{Length: 2, Flags: smb2.LockFlagExclusive | smb2.LockFlagFailImmediately})), 0)
		h, _ := c.call(smb2.Read, (&smb2.ReadRequest{FileID: b, Offset: 5, Length: 2}).Encode())
		want(t, h.Status, 0)
	})
	t.Run("IPv6 interface", func(t *testing.T) {
		l, err := net.Listen("tcp", "[::1]:0")
		if err != nil {
			t.Skip("no IPv6 loopback")
		}
		done := make(chan error, 1)
		go func() { done <- srv.Serve(l) }()
		t.Cleanup(func() {
			_ = srv.Close()
			if err := <-done; !errors.Is(err, server.ErrServerClosed) {
				t.Errorf("serve: %v", err)
			}
		})
		c := connect(t, l.Addr().String())
		h, resp := c.ioctl(smb2.AnyFileID, smb2.FSCTLQueryNetworkInterfaceInfo, nil, 4096)
		want(t, h.Status, 0)
		ir, _ := smb2.DecodeIoctlResponse(resp)
		ifs, err := smb2.DecodeInterfaces(ir.Output)
		if err != nil || len(ifs) != 1 || ifs[0].Family != 23 {
			t.Fatalf("interfaces %v %+v", err, ifs)
		}
	})
}

func TestSDRejected(t *testing.T) {
	rich := newRichFS()
	seed(t, rich, "f", "x")
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = rich })
	c := connect(t, addr)
	fid := c.mustOpen(oplockReq("f", 0, smb2.GenericAll))
	bad := func(mod func(b []byte)) []byte {
		b := testSD()
		mod(b)
		return b
	}
	tests := []struct {
		name string
		buf  []byte
	}{
		{"owner inside the header", bad(func(b []byte) { le.PutUint32(b[4:], 10) })},
		{"owner past the end", bad(func(b []byte) { le.PutUint32(b[4:], uint32(len(b))) })},
		{"owner past int32", bad(func(b []byte) { le.PutUint32(b[4:], 1<<31) })},
		{"SID overruns", bad(func(b []byte) { b[52+1] = 0xff; le.PutUint32(b[4:], 52) })},
		{"ACL too short", bad(func(b []byte) { le.PutUint16(b[60+2:], 4) })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want(t, c.status(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoSecurity, Buffer: tt.buf, FileID: fid,
				AdditionalInformation: 0xf}).Encode()), smb2.StatusInvalidSecurityDescr)
		})
	}
}

func TestPipeEdges(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) {
		for i := range 60 {
			s.Shares = append(s.Shares, &server.Share{Name: fmt.Sprintf("share-with-a-long-name-%02d", i),
				Comment: "a comment long enough to make the share list span several fragments"})
		}
	})
	bind := (&dcerpc.Bind{CallID: 1, Abstract: dcerpc.SRVSVC, Transfer: []dcerpc.SyntaxID{dcerpc.NDR20}}).Encode(dcerpc.PTypeBind)
	t.Run("unknown share enum level", func(t *testing.T) {
		c := connectIPC(t, addr)
		fid := c.mustOpen(pipeReq(`srvsvc`))
		_, _ = c.ioctl(fid, smb2.FSCTLPipeTransceive, bind, 1<<16)
		stub := bytes.Replace(dcerpc.EncodeShareEnumRequest(`\\x`), []byte{1, 0, 0, 0, 1, 0, 0, 0}, []byte{2, 0, 0, 0, 1, 0, 0, 0}, 1)
		h, resp := c.ioctl(fid, smb2.FSCTLPipeTransceive, dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareEnum, stub), 1<<16)
		if h.Status != 0 && h.Status != smb2.StatusBufferOverflow {
			t.Fatalf("transceive: %v", h.Status)
		}
		ir, _ := smb2.DecodeIoctlResponse(resp)
		want(t, smb2.Status(rpcType(t, ir.Output)), smb2.Status(dcerpc.PTypeResponse))
	})
	t.Run("unread output is bounded", func(t *testing.T) {
		c := connectIPC(t, addr)
		fid := c.mustOpen(pipeReq(`srvsvc`))
		want(t, c.writeAt(fid, 0, bind), 0)
		req := dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareEnum, dcerpc.EncodeShareEnumRequest(`\\x`))
		st := smb2.Status(0)
		for range 1000 {
			if st = c.writeAt(fid, 0, req); st != 0 {
				break
			}
		}
		want(t, st, smb2.StatusInvalidParameter)
	})
}

// keylessMech authenticates a principal without a session key.
type keylessMech struct{ fakeMech }

func (keylessMech) SessionKey() []byte { return nil }

func TestSigningWithoutKey(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) {
		s.RequireSigning = true
		s.Mechs = []func() spnego.Mech{func() spnego.Mech { return keylessMech{} }}
	})
	c := dial(t, addr)
	want(t, c.negotiate(c.negReq()), 0)
	want(t, c.loginMechs(keylessMech{}), smb2.StatusAccessDenied)
}

func TestBadFrameIsLogged(t *testing.T) {
	logged := make(chan string, 4)
	_, addr := newServer(t, func(s *server.Server) {
		s.Logf = func(format string, args ...any) {
			select {
			case logged <- fmt.Sprintf(format, args...):
			default:
			}
		}
	})
	c := dial(t, addr)
	if _, err := c.nc.Write([]byte{0x85, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	c.closed()
	if msg := <-logged; msg == "" {
		t.Fatal("nothing logged")
	}
}

// timeoutErr is a net.Error that asks Serve to retry.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// scriptListener returns its errors in turn, then calls last.
type scriptListener struct {
	nopListener
	errs []error
	last func() (net.Conn, error)
}

func (l *scriptListener) Accept() (net.Conn, error) {
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		return nil, err
	}
	return l.last()
}

func TestServeListeners(t *testing.T) {
	newSrv := func() *server.Server {
		return &server.Server{Shares: []*server.Share{{Name: "data", FS: memfs.New()}}, Logf: func(string, ...any) {}}
	}
	t.Run("temporary then permanent accept error", func(t *testing.T) {
		srv := newSrv()
		boom := errors.New("boom")
		err := srv.Serve(&scriptListener{errs: []error{timeoutErr{}, boom}})
		if !errors.Is(err, boom) {
			t.Fatalf("serve: %v", err)
		}
	})
	t.Run("closed while accepting", func(t *testing.T) {
		srv := newSrv()
		var peer net.Conn
		err := srv.Serve(&scriptListener{last: func() (net.Conn, error) {
			_ = srv.Close()
			a, b := net.Pipe()
			peer = b
			return a, nil
		}})
		if !errors.Is(err, server.ErrServerClosed) {
			t.Fatalf("serve: %v", err)
		}
		_ = peer.Close()
	})
	for _, addr := range []string{"127.0.0.1:0", ""} {
		t.Run("listen and serve "+addr, func(t *testing.T) {
			srv := newSrv()
			done := make(chan error, 1)
			go func() { done <- srv.ListenAndServe(addr) }()
			_ = srv.Close()
			err := <-done
			if addr != "" && !errors.Is(err, server.ErrServerClosed) {
				t.Fatalf("serve: %v", err)
			}
		})
	}
}

// Without READ_CONTROL a security query asking for no part still succeeds
// and returns an empty descriptor, as Windows does.
func TestSDWithoutReadControl(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	c.mustOpen(createReq("sd"))
	r := createReq("sd")
	r.DesiredAccess = smb2.FileReadAttributes
	fid := c.mustOpen(r)
	want(t, c.status(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoSecurity, OutputBufferLength: 4096,
		AdditionalInformation: smb2.OwnerSecurityInformation, FileID: fid}).Encode()), smb2.StatusAccessDenied)
	h, resp := c.call(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoSecurity, OutputBufferLength: 4096, FileID: fid}).Encode())
	want(t, h.Status, 0)
	if br, _ := smb2.DecodeBufferResponse(resp); len(br.Buffer) != 20 {
		t.Fatalf("descriptor of %d bytes, want an empty one", len(br.Buffer))
	}
}
