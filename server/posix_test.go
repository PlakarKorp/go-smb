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
	"io/fs"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

// ownerFS reports owners and turns names starting with "fifo" or "dev"
// into special files.
type ownerFS struct{ *memfs.FS }

func (o ownerFS) fix(fi *vfs.Info) *vfs.Info {
	fi.Owner = &vfs.Owner{UID: 1000, GID: 100}
	switch {
	case strings.HasPrefix(fi.Name, "fifo"):
		fi.Mode = fi.Mode&fs.ModePerm | fs.ModeNamedPipe
	case strings.HasPrefix(fi.Name, "dev"):
		fi.Mode = fi.Mode&fs.ModePerm | fs.ModeDevice | fs.ModeCharDevice
	}
	return fi
}

func (o ownerFS) Stat(name string) (*vfs.Info, error) {
	fi, err := o.FS.Stat(name)
	if err != nil {
		return nil, err
	}
	return o.fix(fi), nil
}

func (o ownerFS) OpenFile(name string, flag int, perm fs.FileMode) (vfs.File, error) {
	f, err := o.FS.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	return ownerFile{f, o}, nil
}

type ownerFile struct {
	vfs.File
	fs ownerFS
}

func (f ownerFile) Stat() (*vfs.Info, error) {
	fi, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return f.fs.fix(fi), nil
}

func (o ownerFS) ReadDir(name string) ([]*vfs.Info, error) {
	l, err := o.FS.ReadDir(name)
	for _, fi := range l {
		o.fix(fi)
	}
	return l, err
}

func posixNeg(c *client, data []byte) smb2.Status {
	r := c.negReq()
	r.Contexts = append(r.Contexts, smb2.NegotiateContext{Type: smb2.PosixExtensionsAvailable, Data: data})
	return c.negotiate(r)
}

// posixConn connects to a POSIX server sharing fsys and negotiates the
// extensions.
func posixConn(t *testing.T, fsys vfs.FS) *client {
	t.Helper()
	_, addr := newServer(t, func(s *server.Server) {
		s.POSIX = true
		s.Shares = []*server.Share{{Name: "data", FS: fsys}}
	})
	c := dial(t, addr)
	want(t, posixNeg(c, []byte(smb2.PosixTag)), 0)
	want(t, c.login(ntlmUser(testUser, testPass)), 0)
	want(t, c.treeConnect("data"), 0)
	return c
}

func posixCtx(mode uint32) smb2.CreateContext {
	return smb2.CreateContext{Name: smb2.CreatePosixContext, Data: le.AppendUint32(nil, mode)}
}

func withPosix(r *smb2.CreateRequest, mode uint32) *smb2.CreateRequest {
	r.Contexts = append(r.Contexts, posixCtx(mode))
	return r
}

func pcreate(name string) *smb2.CreateRequest { return withPosix(createReq(name), 0o644) }

func pdir(name string) *smb2.CreateRequest { return withPosix(dirReq(name), 0o755) }

func popen(name string) *smb2.CreateRequest {
	r := pcreate(name)
	r.CreateDisposition = smb2.FileOpen
	return r
}

func respPosix(t *testing.T, cr *smb2.CreateResponse) *smb2.PosixInfo {
	t.Helper()
	d, ok := smb2.FindContext(cr.Contexts, smb2.CreatePosixContext)
	if !ok {
		return nil
	}
	p, err := smb2.DecodePosixInfo(d)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (c *client) posixStat(fid smb2.FileID) *smb2.FilePosixInfo {
	c.t.Helper()
	h, b := c.queryInfo(fid, smb2.InfoFile, smb2.FilePosixInformation, 4096)
	want(c.t, h.Status, 0)
	br, err := smb2.DecodeBufferResponse(b)
	if err != nil {
		c.t.Fatal(err)
	}
	p, err := smb2.DecodeFilePosixInfo(br.Buffer)
	if err != nil {
		c.t.Fatal(err)
	}
	return p
}

func TestPosixNegotiate(t *testing.T) {
	other := bytes.Repeat([]byte{1}, 16)
	for _, tc := range []struct {
		name   string
		srv    bool
		data   []byte
		status smb2.Status
		posix  bool
	}{
		{"agreed", true, []byte(smb2.PosixTag), 0, true},
		{"second tag", true, append(other, smb2.PosixTag...), 0, true},
		{"unknown tag", true, other, 0, false},
		{"bad length", true, []byte(smb2.PosixTag)[:15], smb2.StatusInvalidParameter, false},
		{"server off", false, []byte(smb2.PosixTag)[:15], 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.POSIX = tc.srv })
			c := dial(t, addr)
			want(t, posixNeg(c, tc.data), tc.status)
			if tc.status != 0 {
				return
			}
			got := false
			for _, nc := range c.neg.Contexts {
				got = got || nc.Type == smb2.PosixExtensionsAvailable && string(nc.Data) == smb2.PosixTag
			}
			if got != tc.posix {
				t.Fatalf("posix %v, want %v", got, tc.posix)
			}
		})
	}
}

func TestPosixCreate(t *testing.T) {
	t.Run("not negotiated", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.POSIX = true })
		c := connect(t, addr)
		st, cr := c.open(withPosix(createReq("f"), 3))
		want(t, st, 0)
		if respPosix(t, cr) != nil {
			t.Fatal("POSIX context answered without the extensions")
		}
	})
	c := posixConn(t, ownerFS{memfs.New()})
	t.Run("bad context", func(t *testing.T) {
		r := createReq("f")
		r.Contexts = []smb2.CreateContext{{Name: smb2.CreatePosixContext, Data: []byte{1}}}
		st, _ := c.open(r)
		want(t, st, smb2.StatusInvalidParameter)
	})
	t.Run("mode and owner", func(t *testing.T) {
		st, cr := c.open(withPosix(createReq("m"), 0o4640|0o170000))
		want(t, st, 0)
		p := respPosix(t, cr)
		if p == nil || p.Mode != 0o4640 || p.NumberOfLinks != 1 || p.ReparseTag != 0 {
			t.Fatalf("%+v", p)
		}
		if uid, _ := p.UID(); uid != 1000 {
			t.Fatalf("owner %s", smb2.SIDString(p.Owner))
		}
		if gid, _ := p.GID(); gid != 100 {
			t.Fatalf("group %s", smb2.SIDString(p.Group))
		}
		want(t, c.closeFile(cr.FileID), 0)
	})
	t.Run("directory", func(t *testing.T) {
		st, cr := c.open(withPosix(dirReq("d"), 0o710))
		want(t, st, 0)
		if p := respPosix(t, cr); p.Mode != 0o710|smb2.PosixTypeDir<<12 {
			t.Fatalf("mode %o", p.Mode)
		}
		want(t, c.closeFile(cr.FileID), 0)
	})
	t.Run("overwrite keeps the mode", func(t *testing.T) {
		r := withPosix(createReq("m"), 0o600)
		r.CreateDisposition = smb2.FileOverwriteIf
		st, cr := c.open(r)
		want(t, st, 0)
		if p := respPosix(t, cr); p.Mode != 0o4640 {
			t.Fatalf("mode %o", p.Mode)
		}
		want(t, c.closeFile(cr.FileID), 0)
	})
	t.Run("special files", func(t *testing.T) {
		for _, n := range []string{"fifo", "dev"} {
			want(t, c.closeFile(c.mustOpen(createReq(n))), 0)
			st, cr := c.open(popen(n))
			want(t, st, 0)
			if p := respPosix(t, cr); p.ReparseTag != smb2.ReparseTagNFS || cr.FileAttributes&smb2.FileAttributeReparsePoint == 0 {
				t.Fatalf("%s: %+v %#x", n, p, cr.FileAttributes)
			}
			if fi := c.posixStat(cr.FileID); fi.FileAttributes&smb2.FileAttributeReparsePoint == 0 {
				t.Fatalf("%s: attributes %#x", n, fi.FileAttributes)
			}
			want(t, c.closeFile(cr.FileID), 0)
		}
	})
}

func TestPosixNames(t *testing.T) {
	efs := &errFS{FS: memfs.New()}
	c := posixConn(t, efs)
	for _, n := range []string{"Case", "case", "co:lon", "aux", "trail.", `q?*<>|"`} {
		want(t, c.closeFile(c.mustOpen(pcreate(n))), 0)
	}
	want(t, c.closeFile(c.mustOpen(pdir("d"))), 0)
	want(t, c.closeFile(c.mustOpen(pcreate("d/f"))), 0)
	names, err := efs.FS.ReadDir(".")
	if err != nil || len(names) != 7 {
		t.Fatalf("%d names, %v", len(names), err)
	}
	for _, tc := range []struct {
		name   string
		status smb2.Status
	}{
		{"", 0},
		{"d//f", 0},
		{`d\f`, smb2.StatusObjectNameInvalid},
		{"d/../d/f", 0},
		{"/d", smb2.StatusInvalidParameter},
		{"..", smb2.StatusObjectPathSyntaxBad},
		{"d/./f", smb2.StatusObjectNameInvalid},
		{strings.Repeat("x", 256), smb2.StatusNameTooLong},
		{"CASE", smb2.StatusObjectNameNotFound},
		{"D/f", smb2.StatusObjectPathNotFound},
		{"case/x", smb2.StatusObjectPathNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, cr := c.open(popen(tc.name))
			want(t, st, tc.status)
			if st == 0 {
				want(t, c.closeFile(cr.FileID), 0)
			}
		})
	}
	t.Run("stat error", func(t *testing.T) {
		for _, tc := range []struct{ stat, open string }{{".", ""}, {"d", "d/f"}} {
			undo := efs.set("stat:"+tc.stat, fs.ErrPermission)
			st, _ := c.open(popen(tc.open))
			undo()
			want(t, st, smb2.StatusAccessDenied)
		}
	})
}

func TestPosixQueryInfo(t *testing.T) {
	m := memfs.New()
	c := posixConn(t, m)
	fid := c.mustOpen(pcreate("f"))
	want(t, c.writeAt(fid, 0, []byte("hello")), 0)
	p := c.posixStat(fid)
	if p.EndOfFile != 5 || p.Mode != 0o644 || p.Inode == 0 || p.Device == 0 || !bytes.Equal(p.Owner, smb2.NullSID) {
		t.Fatalf("%+v", p)
	}
	if err := m.Symlink("f", "l"); err != nil {
		t.Fatal(err)
	}
	r := popen("l")
	r.CreateOptions = smb2.FileOpenReparsePoint
	r.DesiredAccess = smb2.FileReadAttributes
	l := c.mustOpen(r)
	if p := c.posixStat(l); p.ReparseTag != smb2.ReparseTagSymlink || p.FileAttributes&smb2.FileAttributeReparsePoint == 0 {
		t.Fatalf("%+v", p)
	}

	r = popen("f")
	r.DesiredAccess = smb2.FileWriteData
	wo := c.mustOpen(r)
	nonPosix := c.mustOpen(createReq("f"))
	for _, tc := range []struct {
		name   string
		fid    smb2.FileID
		typ    uint8
		status smb2.Status
	}{
		{"no read attributes", wo, smb2.InfoFile, smb2.StatusAccessDenied},
		{"non-POSIX open", nonPosix, smb2.InfoFile, smb2.StatusInvalidLevel},
		{"fs non-POSIX open", nonPosix, smb2.InfoFilesystem, smb2.StatusInvalidInfoClass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := c.queryInfo(tc.fid, tc.typ, smb2.FilePosixInformation, 4096)
			want(t, h.Status, tc.status)
		})
	}
	t.Run("fs", func(t *testing.T) {
		h, b := c.queryInfo(fid, smb2.InfoFilesystem, smb2.FileFsPosixInformation, 4096)
		want(t, h.Status, 0)
		br, _ := smb2.DecodeBufferResponse(b)
		fi, err := smb2.DecodeFsPosixInfo(br.Buffer)
		if err != nil || fi.BlockSize < 512 || fi.FsIdentifier == 0 {
			t.Fatalf("%+v %v", fi, err)
		}
	})
	t.Run("without the extensions", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.POSIX = true })
		c := connect(t, addr)
		fid := c.mustOpen(createReq("f"))
		h, _ := c.queryInfo(fid, smb2.InfoFile, smb2.FilePosixInformation, 4096)
		want(t, h.Status, smb2.StatusInvalidInfoClass)
		st, _ := c.posixDir(c.mustOpen(dirReq("")), "*")
		want(t, st, smb2.StatusInvalidInfoClass)
	})
}

func (c *client) posixDir(fid smb2.FileID, pattern string) (smb2.Status, []smb2.DirEntry) {
	c.t.Helper()
	h, b := c.call(smb2.QueryDirectory, (&smb2.QueryDirectoryRequest{FileInformationClass: smb2.FilePosixInformation,
		Flags: smb2.RestartScans, FileID: fid, FileName: pattern, OutputBufferLength: 65536}).Encode())
	if h.Status != 0 {
		return h.Status, nil
	}
	br, err := smb2.DecodeBufferResponse(b)
	if err != nil {
		c.t.Fatal(err)
	}
	entries, err := smb2.DecodeDirEntries(smb2.FilePosixInformation, br.Buffer)
	if err != nil {
		c.t.Fatal(err)
	}
	return 0, entries
}

func TestPosixQueryDirectory(t *testing.T) {
	c := posixConn(t, ownerFS{memfs.New()})
	want(t, c.closeFile(c.mustOpen(pdir("d"))), 0)
	for _, n := range []string{"abc", "Abd", "fifo"} {
		want(t, c.closeFile(c.mustOpen(pcreate("d/"+n))), 0)
	}
	dir := c.mustOpen(popen("d"))
	for _, tc := range []struct {
		pattern string
		names   []string
	}{
		{"*", []string{".", "..", "Abd", "abc", "fifo"}},
		{"a*", []string{"abc"}},
		{"ABC~1", nil},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			st, entries := c.posixDir(dir, tc.pattern)
			if tc.names == nil {
				want(t, st, smb2.StatusNoSuchFile)
				return
			}
			want(t, st, 0)
			var got []string
			for _, e := range entries {
				got = append(got, e.Name)
				if e.Posix == nil || e.Device == 0 {
					t.Fatalf("%s: %+v", e.Name, e)
				}
				if uid, _ := e.Posix.UID(); uid != 1000 {
					t.Fatalf("%s: owner %s", e.Name, smb2.SIDString(e.Posix.Owner))
				}
				if e.Name == "fifo" && (e.Posix.ReparseTag != smb2.ReparseTagNFS || e.FileAttributes&smb2.FileAttributeReparsePoint == 0) {
					t.Fatalf("fifo: %+v", e)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.names, ",") {
				t.Fatalf("names %q, want %q", got, tc.names)
			}
		})
	}
	t.Run("non-POSIX open", func(t *testing.T) {
		fid := c.mustOpen(dirReq("d"))
		st, _ := c.posixDir(fid, "*")
		want(t, st, smb2.StatusInvalidLevel)
	})
}

// nfsSD is the security descriptor Linux sends for a chmod with the POSIX
// extensions: a DACL holding one S-1-5-88-3-mode ACE.
func nfsSD(mode uint32, extra ...uint32) []byte {
	sid := []byte{1, byte(3 + len(extra)), 0, 0, 0, 0, 0, 5}
	for _, v := range append([]uint32{88, 3, mode}, extra...) {
		sid = le.AppendUint32(sid, v)
	}
	ace := append([]byte{0, 0, byte(8 + len(sid)), 0, 0, 0, 0, 0}, sid...)
	acl := append([]byte{2, 0, byte(8 + len(ace)), 0, 1, 0, 0, 0}, ace...)
	return append([]byte{1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0}, acl...)
}

func (c *client) setSecurity(fid smb2.FileID, info uint32, sd []byte) smb2.Status {
	c.t.Helper()
	return c.status(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoSecurity, AdditionalInformation: info,
		Buffer: sd, FileID: fid}).Encode())
}

func TestPosixChmod(t *testing.T) {
	c := posixConn(t, newRichFS())
	r := pcreate("f")
	r.DesiredAccess |= smb2.WriteDAC
	fid := c.mustOpen(r)
	r = createReq("f")
	r.DesiredAccess |= smb2.WriteDAC
	nonPosix := c.mustOpen(r)
	for _, tc := range []struct {
		name   string
		fid    smb2.FileID
		info   uint32
		sd     []byte
		status smb2.Status
		mode   uint32
	}{
		{"chmod", fid, smb2.DACLSecurityInformation, nfsSD(0o2751), 0, 0o2751},
		{"type bits ignored", fid, smb2.DACLSecurityInformation, nfsSD(0o170600), 0, 0o600},
		{"other SID stored", fid, smb2.DACLSecurityInformation, nfsSD(0o700, 1), 0, 0o600},
		{"plain descriptor", fid, smb2.DACLSecurityInformation, testSD(), 0, 0o600},
		{"malformed", fid, smb2.DACLSecurityInformation, []byte{1}, smb2.StatusInvalidSecurityDescr, 0o600},
		{"no DACL", fid, smb2.OwnerSecurityInformation, nfsSD(0o700), 0, 0o600},
		{"non-POSIX open", nonPosix, smb2.DACLSecurityInformation, nfsSD(0o700), 0, 0o600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want(t, c.setSecurity(tc.fid, tc.info, tc.sd), tc.status)
			if p := c.posixStat(fid); p.Mode != tc.mode {
				t.Fatalf("mode %o, want %o", p.Mode, tc.mode)
			}
		})
	}
	t.Run("chmod error", func(t *testing.T) {
		efs := &errFS{FS: memfs.New()}
		c := posixConn(t, efs)
		r := pcreate("f")
		r.DesiredAccess |= smb2.WriteDAC
		fid := c.mustOpen(r)
		defer efs.set("chmod", fs.ErrPermission)()
		want(t, c.setSecurity(fid, smb2.DACLSecurityInformation, nfsSD(0o700)), smb2.StatusAccessDenied)
	})
}

func (c *client) setDelete(fid smb2.FileID) smb2.Status {
	c.t.Helper()
	return c.setInfo(fid, smb2.InfoFile, smb2.FileDispositionInformation, []byte{1})
}

func (c *client) renameTo(fid smb2.FileID, name string, replace bool) smb2.Status {
	c.t.Helper()
	return c.setInfo(fid, smb2.InfoFile, smb2.FileRenameInformation,
		(&smb2.FileRenameInfo{ReplaceIfExists: replace, FileName: name}).Encode())
}

func (c *client) read(fid smb2.FileID) []byte {
	c.t.Helper()
	h, b := c.call(smb2.Read, (&smb2.ReadRequest{FileID: fid, Length: 4096}).Encode())
	want(c.t, h.Status, 0)
	rr, err := smb2.DecodeReadResponse(b)
	if err != nil {
		c.t.Fatal(err)
	}
	return rr.Data
}

func TestPosixUnlink(t *testing.T) {
	m := memfs.New()
	c := posixConn(t, m)
	exists := func(name string) bool { _, err := m.Stat(name); return err == nil }

	t.Run("while open", func(t *testing.T) {
		a := c.mustOpen(pcreate("f"))
		want(t, c.writeAt(a, 0, []byte("old")), 0)
		b := c.mustOpen(createReq("f"))
		want(t, c.setDelete(a), 0)
		want(t, c.closeFile(a), 0)
		if exists("f") {
			t.Fatal("name kept after a POSIX unlink")
		}
		if got := c.read(b); string(got) != "old" {
			t.Fatalf("read %q", got)
		}
		want(t, c.setInfo(b, smb2.InfoFile, smb2.FileEndOfFileInformation, le.AppendUint64(nil, 1)), 0)
		want(t, c.renameTo(b, "g", false), smb2.StatusFileDeleted)
		want(t, c.setSecurity(b, smb2.DACLSecurityInformation, testSD()), smb2.StatusFileDeleted)
		n := c.mustOpen(pcreate("f"))
		want(t, c.closeFile(n), 0)
		want(t, c.closeFile(b), 0)
		if !exists("f") {
			t.Fatal("the new file went with the unlinked one")
		}
	})

	t.Run("non-POSIX close keeps the name", func(t *testing.T) {
		a := c.mustOpen(createReq("k"))
		b := c.mustOpen(createReq("k"))
		want(t, c.setDelete(a), 0)
		want(t, c.closeFile(a), 0)
		if !exists("k") {
			t.Fatal("deleted while open")
		}
		want(t, c.closeFile(b), 0)
		if exists("k") {
			t.Fatal("not deleted on the last close")
		}
	})

	t.Run("read-only file", func(t *testing.T) {
		r := pcreate("ro")
		r.FileAttributes = smb2.FileAttributeReadonly
		want(t, c.closeFile(c.mustOpen(r)), 0)
		a := c.mustOpen(popen("ro"))
		want(t, c.setDelete(a), 0)
		want(t, c.closeFile(a), 0)
		if exists("ro") {
			t.Fatal("read-only file kept")
		}
	})
}

func TestPosixUnlinkStreams(t *testing.T) {
	m := memfs.New()
	c := posixConn(t, m)
	a := c.mustOpen(pcreate("s"))
	b := c.mustOpen(createReq("s"))
	st := c.mustOpen(createReq("s:x"))
	want(t, c.setDelete(a), 0)
	want(t, c.closeFile(a), 0)
	if _, err := m.Stat("s"); err != nil {
		t.Fatal("unlinked with a stream open")
	}
	want(t, c.closeFile(b), 0)
	want(t, c.closeFile(st), 0)
	if _, err := m.Stat("s"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stat %v", err)
	}
}

func TestPosixRename(t *testing.T) {
	m := memfs.New()
	c := posixConn(t, m)

	t.Run("over an open file", func(t *testing.T) {
		want(t, c.closeFile(c.mustOpen(pcreate("a"))), 0)
		b := c.mustOpen(pcreate("b"))
		want(t, c.writeAt(b, 0, []byte("b")), 0)
		a := c.mustOpen(popen("a"))
		want(t, c.renameTo(a, "b", true), 0)
		want(t, c.closeFile(a), 0)
		if got := c.read(b); string(got) != "b" {
			t.Fatalf("read %q", got)
		}
		want(t, c.renameTo(b, "c", false), smb2.StatusFileDeleted)
		want(t, c.closeFile(b), 0)
		if _, err := m.Stat("b"); err != nil {
			t.Fatal("rename target removed by its replaced open")
		}
	})

	t.Run("case only", func(t *testing.T) {
		want(t, c.closeFile(c.mustOpen(pcreate("x"))), 0)
		want(t, c.closeFile(c.mustOpen(pcreate("X"))), 0)
		x := c.mustOpen(popen("x"))
		want(t, c.renameTo(x, "X", false), smb2.StatusObjectNameCollision)
		want(t, c.renameTo(x, "X", true), 0)
		want(t, c.closeFile(x), 0)
		if _, err := m.Stat("x"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("stat x: %v", err)
		}
	})

	t.Run("directory with open children", func(t *testing.T) {
		want(t, c.closeFile(c.mustOpen(pdir("d"))), 0)
		f := c.mustOpen(pcreate("d/co:lon"))
		d := c.mustOpen(withPosix(dirReq("d"), 0))
		want(t, c.renameTo(d, "e:1", false), 0)
		want(t, c.closeFile(d), 0)
		want(t, c.renameTo(f, "e:1/n", false), 0)
		want(t, c.closeFile(f), 0)
		if _, err := m.Stat("e:1/n"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("bad target", func(t *testing.T) {
		f := c.mustOpen(pcreate("t"))
		want(t, c.renameTo(f, "/t2", false), smb2.StatusInvalidParameter)
		want(t, c.closeFile(f), 0)
	})
}

// foldedFS hides that memfs tells names differing in case apart.
type foldedFS struct{ *memfs.FS }

func (foldedFS) CaseSensitive() bool { return false }

func (c *client) nameOf(fid smb2.FileID) string {
	c.t.Helper()
	h, resp := c.call(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileNormalizedNameInformation,
		OutputBufferLength: 512, FileID: fid}).Encode())
	want(c.t, h.Status, 0)
	br, _ := smb2.DecodeBufferResponse(resp)
	b := br.Buffer[4 : 4+le.Uint32(br.Buffer)]
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func TestPosixCaseOnlyNames(t *testing.T) {
	exclusive := func(name string) *smb2.CreateRequest {
		return modReq(name, func(r *smb2.CreateRequest) { withPosix(r, 0o644); r.ShareAccess = 0 })
	}
	tests := []struct {
		name   string
		fsys   func(*memfs.FS) vfs.FS
		second smb2.Status
	}{
		{"case-sensitive backend", func(m *memfs.FS) vfs.FS { return m }, 0},
		{"case-folding backend", func(m *memfs.FS) vfs.FS { return foldedFS{m} }, smb2.StatusSharingViolation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := posixConn(t, tt.fsys(memfs.New()))
			upper := c.mustOpen(exclusive("A"))
			st, lower := c.open(exclusive("a"))
			want(t, st, tt.second)
			if st != 0 {
				return
			}
			want(t, c.renameTo(upper, "B", false), 0)
			if got := c.nameOf(lower.FileID); got != `a` {
				t.Fatalf("renaming A renamed the open of a to %q", got)
			}
			st, _ = c.open(exclusive("a"))
			want(t, st, smb2.StatusSharingViolation)
		})
	}
}

// POSIX clients resolve symlinks: a POSIX open of one answers
// STOPPED_ON_SYMLINK with its target, unless it asks for the link.
func TestPosixSymlinks(t *testing.T) {
	m := memfs.New()
	seed(t, m, "a", "hi")
	for name, target := range map[string]string{"sl": "a", "dangle": "nowhere", "abs": "/etc/passwd"} {
		if err := m.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	c := posixConn(t, m)
	for _, tt := range []struct {
		name, target string
		relative     bool
	}{
		{"sl", "a", true},
		{"dangle", "nowhere", true},
		{"abs", `\etc\passwd`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, resp := c.call(smb2.Create, popen(tt.name).Encode())
			want(t, h.Status, smb2.StatusStoppedOnSymlink)
			er, err := smb2.DecodeErrorResponse(resp)
			if err != nil {
				t.Fatal(err)
			}
			se, err := smb2.DecodeSymlinkError(er.ErrorData, er.ErrorContextCount)
			if err != nil || se.SubstituteName != tt.target || (se.Flags&smb2.SymlinkFlagRelative != 0) != tt.relative {
				t.Fatalf("%+v %v", se, err)
			}
			r := popen(tt.name)
			r.CreateOptions = smb2.FileOpenReparsePoint
			st, cr := c.open(r)
			want(t, st, 0)
			if p := respPosix(t, cr); p.ReparseTag != smb2.ReparseTagSymlink {
				t.Fatalf("%+v", p)
			}
			want(t, c.closeFile(cr.FileID), 0)
		})
	}
	t.Run("create over a symlink", func(t *testing.T) {
		r := pcreate("sl")
		r.CreateDisposition = smb2.FileCreate
		st, _ := c.open(r)
		want(t, st, smb2.StatusObjectNameCollision)
	})
	t.Run("no symlink support", func(t *testing.T) {
		c := posixConn(t, &errFS{FS: m})
		h, resp := c.call(smb2.Create, popen("sl").Encode())
		want(t, h.Status, smb2.StatusStoppedOnSymlink)
		if er, err := smb2.DecodeErrorResponse(resp); err != nil || er.ErrorContextCount != 0 {
			t.Fatalf("%+v %v", er, err)
		}
	})
	t.Run("readlink fails", func(t *testing.T) {
		c := posixConn(t, badLinkFS{m})
		st, _ := c.open(popen("sl"))
		want(t, st, smb2.StatusAccessDenied)
	})
}

type badLinkFS struct{ *memfs.FS }

func (badLinkFS) Readlink(string) (string, error) { return "", fs.ErrPermission }
