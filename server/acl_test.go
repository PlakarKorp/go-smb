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
	"strings"
	"testing"

	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

var (
	everyone     = []byte{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	creatorOwner = []byte{1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0}
	creatorGroup = []byte{1, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0}
	users        = []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0}
	stranger     = []byte{1, 1, 0, 0, 0, 0, 0, 5, 99, 0, 0, 0}
)

const (
	fullAccess = 0x001f01ff
	oi, ci     = 0x01, 0x02
	np, io     = 0x04, 0x08
	inherited  = 0x10
	allowed    = 0
	denied     = 1
)

func ace(typ, flags byte, mask uint32, sid []byte) []byte {
	b := []byte{typ, flags, 0, 0}
	b = le.AppendUint32(b, mask)
	b = append(b, sid...)
	le.PutUint16(b[2:], uint16(len(b)))
	return b
}

func aclOf(count int, list ...[]byte) []byte {
	b := []byte{2, 0, 0, 0}
	b = le.AppendUint16(b, uint16(count))
	b = le.AppendUint16(b, 0)
	for _, a := range list {
		b = append(b, a...)
	}
	le.PutUint16(b[2:], uint16(len(b)))
	return b
}

// secDesc is a self-relative descriptor with owner and, unless dacl is
// nil, a DACL.
func secDesc(owner, dacl []byte) []byte {
	ctl := uint16(0x8000)
	if dacl != nil {
		ctl |= 0x0004
	}
	b := []byte{1, 0}
	b = le.AppendUint16(b, ctl)
	b = le.AppendUint32(b, 20)
	b = le.AppendUint32(b, 0)
	b = le.AppendUint32(b, 0)
	if dacl == nil {
		b = le.AppendUint32(b, 0)
	} else {
		b = le.AppendUint32(b, uint32(20+len(owner)))
	}
	b = append(b, owner...)
	return append(b, dacl...)
}

func (c *client) descriptor(fid smb2.FileID) []byte {
	c.t.Helper()
	h, resp := c.call(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoSecurity, OutputBufferLength: 4096,
		AdditionalInformation: smb2.OwnerSecurityInformation | smb2.DACLSecurityInformation, FileID: fid}).Encode())
	want(c.t, h.Status, 0)
	br, _ := smb2.DecodeBufferResponse(resp)
	return br.Buffer
}

// owner is the SID the server gives the session, read as torture does
// from the owner of a new object.
func (c *client) owner(fid smb2.FileID) []byte {
	b := c.descriptor(fid)
	off := le.Uint32(b[4:])
	return b[off : off+8+4*uint32(b[off+1])]
}

// dacl lists the ACEs of the DACL of what fid names.
func (c *client) dacl(fid smb2.FileID) [][]byte {
	b := c.descriptor(fid)
	acl := b[le.Uint32(b[16:]):]
	var out [][]byte
	for i, off := 0, 8; i < int(le.Uint16(acl[4:])); i++ {
		n := int(le.Uint16(acl[off+2:]))
		out = append(out, acl[off:off+n])
		off += n
	}
	return out
}

func (c *client) setSD(fid smb2.FileID, sd []byte) {
	c.t.Helper()
	want(c.t, c.status(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoSecurity, Buffer: sd, FileID: fid,
		AdditionalInformation: smb2.OwnerSecurityInformation | smb2.DACLSecurityInformation}).Encode()), 0)
}

func (c *client) accessOf(fid smb2.FileID) uint32 {
	c.t.Helper()
	h, resp := c.call(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileAccessInformation,
		OutputBufferLength: 64, FileID: fid}).Encode())
	want(c.t, h.Status, 0)
	br, _ := smb2.DecodeBufferResponse(resp)
	return le.Uint32(br.Buffer)
}

func aclDirReq(name string) *smb2.CreateRequest {
	return modReq(name, func(r *smb2.CreateRequest) {
		r.DesiredAccess, r.CreateOptions = smb2.ReadControl|smb2.WriteDAC|smb2.WriteOwner, smb2.FileDirectoryFile
	})
}

func openReq(name string, access uint32) *smb2.CreateRequest {
	return modReq(name, func(r *smb2.CreateRequest) { r.DesiredAccess, r.CreateDisposition = access, smb2.FileOpen })
}

func newReq(name string, access uint32, opts uint32) *smb2.CreateRequest {
	return modReq(name, func(r *smb2.CreateRequest) {
		r.DesiredAccess, r.CreateDisposition, r.CreateOptions = access, smb2.FileCreate, opts
	})
}

// The DACL of a directory, as smbtorture's delete-on-close-perms sets it,
// decides what may be opened under it and how.
func TestACLEnforcement(t *testing.T) {
	const noDelete = 0x1e01bf // everything torture grants but DELETE and DELETE_CHILD
	rw := uint32(smb2.FileReadData | smb2.FileWriteData)
	tests := []struct {
		name  string
		dacl  func(me []byte) []byte
		steps []struct {
			req    *smb2.CreateRequest
			status smb2.Status
		}
	}{
		{"the creator gets what it asks, a reopen what the DACL grants", func(me []byte) []byte {
			return aclOf(1, ace(allowed, oi, noDelete, me))
		}, steps(
			newReq(`d\f`, smb2.Delete|smb2.FileWriteData, smb2.FileDeleteOnClose|smb2.FileNonDirectoryFile), 0,
			newReq(`d\g`, smb2.Delete|smb2.FileWriteData, 0), 0,
			openReq(`d\g`, smb2.Delete|smb2.FileWriteData), smb2.StatusAccessDenied,
			modReq(`d\g`, func(r *smb2.CreateRequest) {
				r.DesiredAccess, r.CreateDisposition = smb2.Delete|smb2.FileWriteData, smb2.FileOverwriteIf
			}), smb2.StatusAccessDenied,
			openReq(`d\g`, smb2.FileWriteData), 0,
		)},
		{"delete child on the parent grants delete", func(me []byte) []byte {
			return aclOf(2, ace(allowed, oi, noDelete, me), ace(allowed, 0, smb2.FileDeleteChild|noDelete, me))
		}, steps(
			newReq(`d\g`, smb2.FileWriteData, 0), 0,
			openReq(`d\g`, smb2.Delete), 0,
		)},
		{"a deny before an allow wins", func(me []byte) []byte {
			return aclOf(3, ace(allowed, 0, fullAccess, me), ace(denied, oi, smb2.FileWriteData, me), ace(allowed, oi, smb2.GenericAll, me))
		}, steps(
			newReq(`d\g`, rw, 0), 0,
			openReq(`d\g`, smb2.FileWriteData), smb2.StatusAccessDenied,
			openReq(`d\g`, smb2.FileReadData), 0,
		)},
		{"an allow before a deny wins", func(me []byte) []byte {
			return aclOf(3, ace(allowed, 0, fullAccess, me), ace(allowed, oi, smb2.GenericAll, everyone), ace(denied, oi, smb2.FileWriteData, me))
		}, steps(
			newReq(`d\g`, rw, 0), 0,
			openReq(`d\g`, smb2.FileWriteData), 0,
		)},
		{"an empty DACL leaves the owner read control and write dac", func([]byte) []byte {
			return aclOf(0)
		}, steps(
			openReq(`d`, smb2.ReadControl|smb2.WriteDAC), 0,
			openReq(`d`, smb2.FileListDirectory), smb2.StatusAccessDenied,
			newReq(`d\g`, rw, 0), smb2.StatusAccessDenied,
		)},
		{"an inherit-only ACE does not apply", func(me []byte) []byte {
			return aclOf(2, ace(allowed, oi|io, fullAccess, me), ace(allowed, 0, smb2.ReadControl, me))
		}, steps(
			openReq(`d`, smb2.FileListDirectory), smb2.StatusAccessDenied,
		)},
		{"no right to add a file", func(me []byte) []byte {
			return aclOf(1, ace(allowed, 0, fullAccess&^smb2.FileAddFile, me))
		}, steps(
			newReq(`d\g`, rw, 0), smb2.StatusAccessDenied,
			newReq(`d\s`, smb2.FileListDirectory, smb2.FileDirectoryFile), 0,
		)},
		{"no right to add a subdirectory", func(me []byte) []byte {
			return aclOf(1, ace(allowed, 0, fullAccess&^smb2.FileAddSubdirectory, me))
		}, steps(
			newReq(`d\s`, smb2.FileListDirectory, smb2.FileDirectoryFile), smb2.StatusAccessDenied,
			newReq(`d\g`, rw, 0), 0,
		)},
		{"ACEs for others do not apply", func([]byte) []byte {
			return aclOf(1, ace(allowed, 0, fullAccess, stranger))
		}, steps(
			openReq(`d`, smb2.FileListDirectory), smb2.StatusAccessDenied,
		)},
		{"everyone applies", func([]byte) []byte {
			return aclOf(1, ace(allowed, 0, smb2.FileListDirectory, everyone))
		}, steps(
			openReq(`d`, smb2.FileListDirectory), 0,
		)},
		{"a NULL DACL grants everything", func([]byte) []byte {
			return nil
		}, steps(
			openReq(`d`, smb2.GenericAll), 0,
			newReq(`d\g`, rw, 0), 0,
		)},
		{"malformed ACEs are skipped", func(me []byte) []byte {
			short := []byte{allowed, oi, 4, 0}
			noSID := []byte{allowed, oi, 8, 0, 0xff, 0xff, 0xff, 0xff}
			return aclOf(4, short, noSID, ace(allowed, oi, fullAccess, me))
		}, steps(
			newReq(`d\g`, rw, 0), 0,
			openReq(`d\g`, rw), 0,
		)},
		{"an ACE overrunning the DACL ends it", func(me []byte) []byte {
			b := aclOf(2, ace(allowed, 0, smb2.FileListDirectory, me), ace(allowed, 0, fullAccess, me))
			le.PutUint16(b[len(b)-len(me)-6:], 200)
			return b
		}, steps(
			openReq(`d`, smb2.FileListDirectory), 0,
			openReq(`d`, smb2.FileAddFile), smb2.StatusAccessDenied,
		)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, nil)
			c := connect(t, addr)
			d := c.mustOpen(aclDirReq("d"))
			me := c.owner(d)
			c.setSD(d, secDesc(me, tt.dacl(me)))
			for i, s := range tt.steps {
				st, _ := c.open(s.req)
				if st != s.status {
					t.Fatalf("step %d (%s): %v, want %v", i, s.req.Name, st, s.status)
				}
			}
		})
	}
}

func steps(args ...any) []struct {
	req    *smb2.CreateRequest
	status smb2.Status
} {
	var out []struct {
		req    *smb2.CreateRequest
		status smb2.Status
	}
	for i := 0; i < len(args); i += 2 {
		st, _ := args[i+1].(smb2.Status)
		out = append(out, struct {
			req    *smb2.CreateRequest
			status smb2.Status
		}{args[i].(*smb2.CreateRequest), st})
	}
	return out
}

func TestMaximumAllowed(t *testing.T) {
	read := uint32(smb2.FileReadData | smb2.ReadControl | smb2.Synchronize)
	tests := []struct {
		name   string
		ro     bool
		req    uint32
		status smb2.Status
		access uint32
	}{
		// DELETE comes from the root, which has no DACL.
		{name: "what the DACL grants", req: smb2.MaximumAllowed, access: read | smb2.WriteDAC | smb2.Delete},
		{name: "with rights it grants", req: smb2.MaximumAllowed | smb2.FileReadData, access: read | smb2.WriteDAC | smb2.Delete},
		{name: "with rights it does not grant", req: smb2.MaximumAllowed | smb2.FileWriteData, status: smb2.StatusAccessDenied},
		{name: "read-only share", ro: true, req: smb2.MaximumAllowed, access: read},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := memfs.New()
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = fsys })
			c := connect(t, addr)
			f := c.mustOpen(oplockReq("f", 0, smb2.GenericAll))
			me := c.owner(f)
			c.setSD(f, secDesc(me, aclOf(1, ace(allowed, 0, read, me))))
			_, addr = newServer(t, func(s *server.Server) { s.Shares[0].FS, s.Shares[0].ReadOnly = fsys, tt.ro })
			c = connect(t, addr)
			st, cr := c.open(openReq("f", tt.req))
			want(t, st, tt.status)
			if st == 0 {
				if got := c.accessOf(cr.FileID); got != tt.access {
					t.Fatalf("access %#x, want %#x", got, tt.access)
				}
			}
		})
	}
	t.Run("the creator of a new file gets everything", func(t *testing.T) {
		_, addr := newServer(t, nil)
		c := connect(t, addr)
		d := c.mustOpen(aclDirReq("d"))
		c.setSD(d, secDesc(c.owner(d), aclOf(1, ace(allowed, oi, smb2.FileReadData|smb2.FileAddFile, everyone))))
		for _, name := range []string{"n", `d\n`} {
			st, cr := c.open(newReq(name, smb2.MaximumAllowed, 0))
			want(t, st, 0)
			if got := c.accessOf(cr.FileID); got != fullAccess {
				t.Fatalf("%s: access %#x, want %#x", name, got, fullAccess)
			}
		}
	})
	t.Run("nothing granted", func(t *testing.T) {
		_, addr := newServer(t, nil)
		c := connect(t, addr)
		d := c.mustOpen(aclDirReq("d"))
		c.setSD(d, secDesc(c.owner(d), aclOf(1, ace(allowed, 0, fullAccess&^smb2.FileDeleteChild, everyone))))
		f := c.mustOpen(oplockReq(`d\f`, 0, smb2.GenericAll))
		c.setSD(f, secDesc(stranger, aclOf(0)))
		st, _ := c.open(openReq(`d\f`, smb2.MaximumAllowed))
		want(t, st, smb2.StatusAccessDenied)
	})
}

// New objects take the inheritable ACEs of their parent, MS-DTYP 2.5.3.4.
func TestACLInheritance(t *testing.T) {
	read := uint32(smb2.FileReadData | smb2.Synchronize)
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	d := c.mustOpen(aclDirReq("d"))
	me := c.owner(d)
	audit := ace(2, oi, smb2.FileReadData, everyone)
	// The group stays the default one, BUILTIN\Users.
	c.setSD(d, secDesc(me, aclOf(7,
		ace(allowed, 0, fullAccess, me),
		ace(allowed, oi, smb2.FileReadEA, creatorGroup),
		ace(allowed, oi|ci, fullAccess, creatorOwner),
		ace(allowed, ci|np, read, everyone),
		ace(allowed, oi, smb2.FileReadData, everyone),
		ace(denied, ci, smb2.Delete, stranger),
		audit,
	)))
	tests := []struct {
		name string
		req  *smb2.CreateRequest
		want [][]byte
	}{
		{"file", newReq(`d\f`, smb2.ReadControl, 0), [][]byte{
			ace(allowed, inherited, smb2.FileReadEA, users),
			ace(allowed, inherited, fullAccess, me),
			ace(allowed, inherited, smb2.FileReadData, everyone),
			ace(2, inherited, smb2.FileReadData, everyone),
		}},
		{"directory", newReq(`d\s`, smb2.ReadControl, smb2.FileDirectoryFile), [][]byte{
			ace(allowed, oi|io|inherited, smb2.FileReadEA, creatorGroup),
			ace(allowed, inherited, fullAccess, me),
			ace(allowed, oi|ci|io|inherited, fullAccess, creatorOwner),
			ace(allowed, inherited, read, everyone),
			ace(allowed, oi|io|inherited, smb2.FileReadData, everyone),
			ace(denied, ci|inherited, smb2.Delete, stranger),
			ace(2, oi|io|inherited, smb2.FileReadData, everyone),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := c.dacl(c.mustOpen(tt.req))
			if len(got) != len(tt.want) {
				t.Fatalf("%d ACEs, want %d: %x", len(got), len(tt.want), got)
			}
			for i := range got {
				if !bytes.Equal(got[i], tt.want[i]) {
					t.Fatalf("ACE %d %x, want %x", i, got[i], tt.want[i])
				}
			}
		})
	}
	t.Run("nothing to inherit", func(t *testing.T) {
		e := c.mustOpen(aclDirReq("e"))
		c.setSD(e, secDesc(me, aclOf(1, ace(allowed, 0, fullAccess, me))))
		got := c.dacl(c.mustOpen(newReq(`e\f`, smb2.ReadControl, 0)))
		if len(got) != 1 || !bytes.Equal(got[0][8:], everyone) {
			t.Fatalf("default DACL %x", got)
		}
	})
	t.Run("a descriptor given at create wins", func(t *testing.T) {
		req := newReq(`d\given`, smb2.ReadControl, 0)
		req.Contexts = []smb2.CreateContext{{Name: smb2.CreateSdBuffer, Data: secDesc(me, aclOf(1, ace(allowed, 0, fullAccess, everyone)))}}
		got := c.dacl(c.mustOpen(req))
		if len(got) != 1 || got[0][1] != 0 {
			t.Fatalf("DACL %x", got)
		}
	})
}

// Each kind of session acts as its own SID with its own groups.
func TestACLTokens(t *testing.T) {
	tests := []struct {
		name  string
		login func(c *client) smb2.Status
	}{
		{"user", func(c *client) smb2.Status { return c.login(ntlmUser(testUser, testPass)) }},
		{"guest", func(c *client) smb2.Status { return c.login(ntlmUser("nobody", "x")) }},
		{"anonymous", func(c *client) smb2.Status { return c.login(&ntlm.Client{Anonymous: true}) }},
	}
	owners := map[string]bool{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Guest, s.Anonymous, s.Shares[0].Guest = true, true, true })
			c := dial(t, addr)
			want(t, c.negotiate(c.negReq()), 0)
			want(t, tt.login(c), 0)
			want(t, c.treeConnect("data"), 0)
			f := c.mustOpen(oplockReq("f", 0, smb2.GenericAll))
			me := c.owner(f)
			owners[string(me)] = true
			c.setSD(f, secDesc(stranger, aclOf(1, ace(allowed, 0, smb2.FileReadData, me))))
			st, _ := c.open(openReq("f", smb2.FileReadData))
			want(t, st, 0)
		})
	}
	if len(owners) != len(tests) {
		t.Fatalf("%d distinct owners for %d kinds of sessions", len(owners), len(tests))
	}
}

// sdErrFS cannot read the descriptors of the names it is given.
type sdErrFS struct {
	*richFS
	bad string
}

func (s *sdErrFS) GetSecurity(name string) ([]byte, error) {
	if strings.HasPrefix(name, s.bad) && !strings.Contains(name[len(s.bad):], "/") {
		return nil, errors.New("boom")
	}
	return s.richFS.GetSecurity(name)
}

func TestACLBackendErrors(t *testing.T) {
	tests := []struct {
		name string
		bad  string
		req  *smb2.CreateRequest
	}{
		{"descriptor of the object", "f", openReq("f", smb2.FileReadData)},
		{"descriptor of the parent of a new object", "d", newReq(`d/new`, smb2.FileReadData, 0)},
		{"descriptor of the parent when delete comes from it", "d", openReq(`d/g`, smb2.Delete)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rich := newRichFS()
			seed(t, rich, "f", "x")
			if err := rich.Mkdir("d", 0o777); err != nil {
				t.Fatal(err)
			}
			seed(t, rich, "d/g", "x")
			// d/g grants no DELETE, so its parent is asked for DELETE_CHILD.
			rich.sd["d/g"] = secDesc(stranger, aclOf(1, ace(allowed, 0, fullAccess&^smb2.Delete, everyone)))
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = &sdErrFS{richFS: rich, bad: tt.bad} })
			c := connect(t, addr)
			tt.req.Name = strings.ReplaceAll(tt.req.Name, "/", `\`)
			st, _ := c.open(tt.req)
			want(t, st, smb2.StatusUnsuccessful)
		})
	}
	t.Run("query and set when the descriptor cannot be read", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = &sdErrFS{richFS: newRichFS(), bad: "new"} })
		c := connect(t, addr)
		f := c.mustOpen(oplockReq("new", 0, smb2.GenericAll))
		h, _ := c.queryInfo(f, smb2.InfoSecurity, 0, 4096)
		want(t, h.Status, smb2.StatusUnsuccessful)
		want(t, c.status(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoSecurity, Buffer: secDesc(stranger, nil), FileID: f,
			AdditionalInformation: smb2.OwnerSecurityInformation}).Encode()), smb2.StatusUnsuccessful)
	})
	t.Run("unparsable descriptor", func(t *testing.T) {
		rich := newRichFS()
		seed(t, rich, "f", "x")
		rich.sd["f"] = []byte{9}
		_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = rich })
		st, _ := connect(t, addr).open(openReq("f", smb2.GenericAll))
		want(t, st, 0)
	})
}

func TestNoACL(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].NoACL = true })
	c := connect(t, addr)
	f := c.mustOpen(oplockReq("f", 0, smb2.GenericAll))
	c.setSD(f, secDesc(stranger, aclOf(0)))
	st, g := c.open(openReq("f", smb2.FileReadData|smb2.FileWriteData|smb2.ReadControl))
	want(t, st, 0)
	if d := c.dacl(g.FileID); len(d) != 0 {
		t.Fatalf("stored DACL has %d ACEs, want the empty one set", len(d))
	}
}

func TestTokenMapping(t *testing.T) {
	user := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x50, 4, 0, 0}
	group := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 1, 2, 0, 0}
	tests := []struct {
		name    string
		token   []string
		login   smb2.Status
		grantee []byte
		owner   bool
	}{
		{"user SID", []string{"S-1-5-21-1-2-3-1104"}, 0, user, true},
		{"lowercase", []string{"s-1-5-21-1-2-3-1104"}, 0, user, true},
		{"group SID", []string{"S-1-5-21-1-2-3-1104", "S-1-5-21-1-2-3-513"}, 0, group, true},
		{"built-in groups kept", []string{"S-1-5-21-1-2-3-1104"}, 0, users, true},
		{"none keeps the built-in SID", nil, 0, users, false},
		{"not a SID", []string{"X-1-5-21"}, smb2.StatusAccessDenied, nil, false},
		{"revision 2", []string{"S-2-5-21"}, smb2.StatusAccessDenied, nil, false},
		{"no authority", []string{"S-1"}, smb2.StatusAccessDenied, nil, false},
		{"bad authority", []string{"S-1-281474976710656"}, smb2.StatusAccessDenied, nil, false},
		{"bad subauthority", []string{"S-1-5-4294967296"}, smb2.StatusAccessDenied, nil, false},
		{"too many subauthorities", []string{"S-1-5" + strings.Repeat("-1", 16)}, smb2.StatusAccessDenied, nil, false},
		{"bad group", []string{"S-1-5-21-1-2-3-1104", "S-1-5-x"}, smb2.StatusAccessDenied, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) {
				s.Token = func(u, _ string) []string {
					if !strings.EqualFold(u, testUser) {
						t.Errorf("token asked for %q", u)
					}
					return tt.token
				}
			})
			c := dial(t, addr)
			want(t, c.negotiate(c.negReq()), 0)
			want(t, c.login(ntlmUser(testUser, testPass)), tt.login)
			if tt.login != 0 {
				return
			}
			want(t, c.treeConnect("data"), 0)
			f := c.mustOpen(oplockReq("f", 0, smb2.GenericAll))
			if got := bytes.Equal(c.owner(f), user); got != tt.owner {
				t.Fatalf("owner is the mapped SID: %v, want %v", got, tt.owner)
			}
			c.setSD(f, secDesc(stranger, aclOf(1, ace(allowed, 0, smb2.FileReadData, tt.grantee))))
			st, _ := c.open(openReq("f", smb2.FileReadData))
			want(t, st, 0)
		})
	}
}
