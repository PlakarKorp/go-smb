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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func seed(t *testing.T, fsys vfs.FS, name, data string) {
	t.Helper()
	f, err := fsys.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte(data), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// fixture lays out: file "f" ("hello"), read-only "ro", directory "d"
// holding "d/x", a symlink "link" to "f" and a dangling one "dead".
func fixture(t *testing.T, m *memfs.FS) {
	t.Helper()
	seed(t, m, "f", "hello")
	seed(t, m, "ro", "ro")
	if err := m.Chmod("ro", 0o444); err != nil {
		t.Fatal(err)
	}
	if err := m.Mkdir("d", 0o777); err != nil {
		t.Fatal(err)
	}
	seed(t, m, "d/x", "x")
	if err := m.Symlink("f", "link"); err != nil {
		t.Fatal(err)
	}
	if err := m.Symlink("nowhere", "dead"); err != nil {
		t.Fatal(err)
	}
}

func modReq(name string, mod func(r *smb2.CreateRequest)) *smb2.CreateRequest {
	r := createReq(name)
	if mod != nil {
		mod(r)
	}
	return r
}

func TestCreateRejected(t *testing.T) {
	m := memfs.New()
	fixture(t, m)
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := connect(t, addr)
	disp := func(d uint32) func(*smb2.CreateRequest) {
		return func(r *smb2.CreateRequest) { r.CreateDisposition = d }
	}
	opts := func(o uint32) func(*smb2.CreateRequest) { return func(r *smb2.CreateRequest) { r.CreateOptions = o } }
	tests := []struct {
		name   string
		req    *smb2.CreateRequest
		status smb2.Status
	}{
		{"impersonation level", modReq("a", func(r *smb2.CreateRequest) { r.ImpersonationLevel = 9 }), smb2.StatusBadImpersonationLevel},
		{"disposition", modReq("a", disp(9)), smb2.StatusInvalidParameter},
		{"directory and non-directory", modReq("a", opts(smb2.FileDirectoryFile|smb2.FileNonDirectoryFile)), smb2.StatusInvalidParameter},
		{"delete on close without delete", modReq("a", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.DesiredAccess = smb2.FileDeleteOnClose, smb2.FileReadData
		}), smb2.StatusInvalidParameter},
		{"dot dot above the root", createReq(`d\..\..\f`), smb2.StatusObjectPathSyntaxBad},
		{"leading backslash", createReq(`\f`), smb2.StatusInvalidParameter},
		{"temporary directory", modReq("tmpdir", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.FileAttributes = smb2.FileDirectoryFile, smb2.FileAttributeTemporary
		}), smb2.StatusInvalidParameter},
		{"new read-only delete on close", modReq("newro", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.FileAttributes = smb2.FileDeleteOnClose, smb2.FileAttributeReadonly
		}), smb2.StatusCannotDelete},
		{"empty component", createReq(`d\\x`), smb2.StatusObjectNameInvalid},
		{"wildcard", createReq(`a*b`), smb2.StatusObjectNameInvalid},
		{"too long", createReq(strings.Repeat("n", 256)), smb2.StatusNameTooLong},
		{"stream not last", createReq(`d:s\x`), smb2.StatusObjectNameInvalid},
		{"bad stream type", createReq(`f:s:$INDEX`), smb2.StatusObjectNameInvalid},
		{"stream without file", createReq(`:s`), smb2.StatusObjectNameInvalid},
		{"missing parent", createReq(`nodir\x`), smb2.StatusObjectPathNotFound},
		{"parent is a file", createReq(`f\x`), smb2.StatusObjectPathNotFound},
		{"snapshot unsupported", createReq(`@GMT-2024.01.02-03.04.05\f`), smb2.StatusObjectPathNotFound},
		{"timewarp unsupported", modReq("f", func(r *smb2.CreateRequest) {
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateTimewarpToken, Data: make([]byte, 8)}}
			r.Contexts[0].Data[0] = 1
		}), smb2.StatusObjectPathNotFound},
		{"create existing", modReq("f", disp(smb2.FileCreate)), smb2.StatusObjectNameCollision},
		{"open missing", modReq("nope", disp(smb2.FileOpen)), smb2.StatusObjectNameNotFound},
		{"overwrite missing", modReq("nope", disp(smb2.FileOverwrite)), smb2.StatusObjectNameNotFound},
		{"directory as file", modReq("d", opts(smb2.FileNonDirectoryFile)), smb2.StatusFileIsADirectory},
		{"file as directory", modReq("f", opts(smb2.FileDirectoryFile)), smb2.StatusNotADirectory},
		{"overwrite directory", modReq("d", disp(smb2.FileOverwriteIf)), smb2.StatusInvalidParameter},
		{"open stream of missing file", modReq(`nope:s`, disp(smb2.FileOpen)), smb2.StatusObjectNameNotFound},
		{"directory default stream", createReq(`d::$DATA`), smb2.StatusFileIsADirectory},
		{"directory default stream as directory", modReq(`d::$DATA`, opts(smb2.FileDirectoryFile)), smb2.StatusNotADirectory},
		{"wildcard before a stream", createReq(`f*:s`), smb2.StatusObjectNameInvalid},
		{"directory stream as directory", modReq(`d:s`, opts(smb2.FileDirectoryFile)), smb2.StatusNotADirectory},
		{"open missing stream", modReq(`f:s`, disp(smb2.FileOpen)), smb2.StatusObjectNameNotFound},
		{"new stream as directory", modReq(`f:s`, opts(smb2.FileDirectoryFile)), smb2.StatusNotADirectory},
		{"stream of missing file as directory", modReq(`nope:s`, opts(smb2.FileDirectoryFile)), smb2.StatusNotADirectory},
		{"write read-only file", createReq("ro"), smb2.StatusAccessDenied},
		{"delete read-only file", modReq("ro", func(r *smb2.CreateRequest) {
			r.DesiredAccess, r.CreateOptions = smb2.FileReadData|smb2.Delete, smb2.FileDeleteOnClose
		}), smb2.StatusCannotDelete},
		{"dangling symlink", createReq("dead"), smb2.StatusObjectNameNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, _ := c.open(tt.req)
			want(t, st, tt.status)
		})
	}
	t.Run("malformed", func(t *testing.T) {
		want(t, c.status(smb2.Create, []byte{57, 0, 1}), smb2.StatusInvalidParameter)
	})
}

func TestCreateOutcomes(t *testing.T) {
	m := memfs.New()
	fixture(t, m)
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := connect(t, addr)
	ctx := func(name string, data []byte) smb2.CreateContext { return smb2.CreateContext{Name: name, Data: data} }
	aapl := make([]byte, 24)
	aapl[0], aapl[8] = 1, 3
	tests := []struct {
		name   string
		req    *smb2.CreateRequest
		action uint32
		check  func(t *testing.T, r *smb2.CreateResponse)
	}{
		{name: "open root", req: createReq(""), action: smb2.FileOpened},
		{name: "slash separator", req: createReq("d/x"), action: smb2.FileOpened},
		{name: "dot dot", req: createReq(`d\..\d\x`), action: smb2.FileOpened},
		{name: "dot dot to the root", req: createReq(`d\..`), action: smb2.FileOpened},
		{name: "new file", req: modReq("new", func(r *smb2.CreateRequest) {
			r.FileAttributes = smb2.FileAttributeHidden
		}), action: smb2.FileCreated, check: func(t *testing.T, r *smb2.CreateResponse) {
			if r.FileAttributes != smb2.FileAttributeHidden|smb2.FileAttributeArchive {
				t.Fatalf("attributes %#x", r.FileAttributes)
			}
		}},
		{name: "new read-only file", req: modReq("newro", func(r *smb2.CreateRequest) {
			r.FileAttributes = smb2.FileAttributeReadonly
		}), action: smb2.FileCreated, check: func(t *testing.T, r *smb2.CreateResponse) {
			if r.FileAttributes&smb2.FileAttributeReadonly == 0 {
				t.Fatalf("attributes %#x", r.FileAttributes)
			}
		}},
		{name: "new directory", req: dirReq("newdir"), action: smb2.FileCreated, check: func(t *testing.T, r *smb2.CreateResponse) {
			if r.FileAttributes != smb2.FileAttributeDirectory {
				t.Fatalf("attributes %#x", r.FileAttributes)
			}
		}},
		{name: "case-insensitive open", req: modReq("D", func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileDirectoryFile }),
			action: smb2.FileOpened},
		{name: "overwrite", req: modReq("f", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOverwriteIf }),
			action: smb2.FileOverwritten},
		{name: "supersede", req: modReq(`d\x`, func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileSupersede }),
			action: smb2.FileSuperseded},
		{name: "follow symlink", req: createReq("link"), action: smb2.FileOpened},
		{name: "symlink itself", req: modReq("link", func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileOpenReparsePoint }),
			action: smb2.FileOpened, check: func(t *testing.T, r *smb2.CreateResponse) {
				if r.FileAttributes&smb2.FileAttributeReparsePoint == 0 {
					t.Fatalf("attributes %#x", r.FileAttributes)
				}
			}},
		{name: "new stream", req: createReq(`f:s1:$DATA`), action: smb2.FileCreated},
		{name: "stream of a new file", req: createReq(`nf:s`), action: smb2.FileCreated},
		{name: "stream name with wildcards", req: createReq(`f:a*b?<>|"`), action: smb2.FileCreated},
		{name: "contexts", req: modReq("ctx", func(r *smb2.CreateRequest) {
			r.Contexts = []smb2.CreateContext{ctx(smb2.CreateQueryMaximalAccessRequest, nil), ctx(smb2.CreateQueryOnDiskID, nil),
				ctx("AAPL", aapl), ctx(smb2.CreateEaBuffer, smb2.EncodeEAs([]smb2.EA{{Name: "user.a", Value: []byte("v")}})),
				ctx(smb2.CreateSdBuffer, []byte{1})}
		}), action: smb2.FileCreated, check: func(t *testing.T, r *smb2.CreateResponse) {
			if len(r.Contexts) != 3 {
				t.Fatalf("%d contexts", len(r.Contexts))
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, r := c.open(tt.req)
			want(t, st, 0)
			if r.CreateAction != tt.action {
				t.Fatalf("action %d, want %d", r.CreateAction, tt.action)
			}
			if tt.check != nil {
				tt.check(t, r)
			}
			want(t, c.closeFile(r.FileID), 0)
		})
	}
	t.Run("bad ea buffer", func(t *testing.T) {
		st, _ := c.open(modReq("badea", func(r *smb2.CreateRequest) { r.Contexts = []smb2.CreateContext{ctx(smb2.CreateEaBuffer, []byte{1, 2})} }))
		want(t, st, smb2.StatusInvalidParameter)
	})
}

// CREATE reports the allocation its AlSi context reserves for the file it
// creates, and only then.
func TestCreateAllocationSize(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	alsi := func(name string, n uint64) *smb2.CreateRequest {
		return modReq(name, func(r *smb2.CreateRequest) {
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateAllocationSize, Data: le.AppendUint64(nil, n)}}
		})
	}
	tests := []struct {
		name string
		req  *smb2.CreateRequest
		want uint64
	}{
		{"new file", alsi("f", 1), 4096},
		{"existing file", alsi("f", 1<<20), 0},
		{"directory", modReq("d", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, smb2.GenericRead
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateAllocationSize, Data: le.AppendUint64(nil, 4096)}}
		}), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, cr := c.open(tt.req)
			want(t, st, 0)
			if cr.AllocationSize != tt.want {
				t.Fatalf("allocation %d, want %d", cr.AllocationSize, tt.want)
			}
		})
	}
}

func TestCreateOnBackends(t *testing.T) {
	boom := errors.New("boom")
	rich := newRichFS()
	seed(t, rich, "f", "x")
	snap := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	rich.snaps = []time.Time{snap}
	tests := []struct {
		name   string
		fs     func() vfs.FS
		ro     bool
		req    *smb2.CreateRequest
		status smb2.Status
	}{
		{name: "read-only share, new file", ro: true, req: createReq("new"), status: smb2.StatusMediaWriteProtected},
		{name: "read-only share, write", ro: true, req: createReq("f"), status: smb2.StatusAccessDenied},
		{name: "read-only share, read", ro: true, req: modReq("f", func(r *smb2.CreateRequest) { r.DesiredAccess = smb2.GenericRead })},
		{name: "read-only share, overwrite", ro: true, req: modReq("f", func(r *smb2.CreateRequest) {
			r.DesiredAccess, r.CreateDisposition = smb2.GenericRead, smb2.FileOverwrite
		}), status: smb2.StatusAccessDenied},
		{name: "no stream support", fs: func() vfs.FS { return &errFS{FS: newSeeded(t)} }, req: createReq("f:s"),
			status: smb2.StatusObjectNameNotFound},
		{name: "no xattr support", fs: func() vfs.FS { return &errFS{FS: memfs.New()} }, req: modReq("n", func(r *smb2.CreateRequest) {
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateEaBuffer, Data: smb2.EncodeEAs([]smb2.EA{{Name: "a", Value: []byte("v")}})}}
		}), status: smb2.StatusEaTooLarge},
		{name: "open fails", fs: func() vfs.FS { return &errFS{FS: newSeeded(t), fail: map[string]error{"open": fs.ErrPermission}} },
			req: createReq("f"), status: smb2.StatusAccessDenied},
		{name: "stat after open fails", fs: func() vfs.FS { return &errFS{FS: newSeeded(t), fail: map[string]error{"fstat": boom}} },
			req: createReq("f"), status: smb2.StatusUnsuccessful},
		{name: "stat fails", fs: func() vfs.FS { return &errFS{FS: newSeeded(t), fail: map[string]error{"stat:f": vfs.ErrNoSpace}} },
			req: createReq("f"), status: smb2.StatusDiskFull},
		{name: "root stat fails", fs: func() vfs.FS { return &errFS{FS: newSeeded(t), fail: map[string]error{"stat:.": vfs.ErrNotDir}} },
			req: createReq(""), status: smb2.StatusNotADirectory},
		{name: "mkdir fails", fs: func() vfs.FS { return &errFS{FS: newSeeded(t), fail: map[string]error{"mkdir": vfs.ErrNotSupported}} },
			req: dirReq("nd"), status: smb2.StatusNotSupported},
		{name: "chmod fails", fs: func() vfs.FS { return &errFS{FS: newSeeded(t), fail: map[string]error{"chmod": vfs.ErrIsDir}} },
			req: modReq("n", func(r *smb2.CreateRequest) { r.FileAttributes = smb2.FileAttributeReadonly }), status: smb2.StatusFileIsADirectory},
		{name: "attributes fail", fs: func() vfs.FS { r := newRichFS(); r.fail = vfs.ErrNotEmpty; return r },
			req: modReq("n", func(r *smb2.CreateRequest) { r.FileAttributes = smb2.FileAttributeArchive }), status: smb2.StatusDirectoryNotEmpty},
		{name: "stream of a new file, create fails", fs: func() vfs.FS {
			return streamErrFS{&errFS{FS: memfs.New(), fail: map[string]error{"open": fs.ErrPermission}}}
		}, req: createReq("n:s"), status: smb2.StatusAccessDenied},
		{name: "stream of a new file, close fails", fs: func() vfs.FS {
			return streamErrFS{&errFS{FS: memfs.New(), fail: map[string]error{"close": vfs.ErrNoSpace}}}
		}, req: createReq("n:s"), status: smb2.StatusDiskFull},
		{name: "stream of a new file, attributes fail", fs: func() vfs.FS { r := newRichFS(); r.fail = vfs.ErrNotEmpty; return r },
			req: createReq("n:s"), status: smb2.StatusDirectoryNotEmpty},
		{name: "security descriptor", fs: func() vfs.FS { return newRichFS() },
			req: modReq("n", func(r *smb2.CreateRequest) {
				r.Contexts = []smb2.CreateContext{{Name: smb2.CreateSdBuffer, Data: []byte{1}}}
			})},
		{name: "snapshot", fs: func() vfs.FS { return rich }, req: modReq(`@GMT-2024.01.02-03.04.05\f`, func(r *smb2.CreateRequest) {
			r.DesiredAccess = smb2.GenericRead
		})},
		{name: "snapshot write", fs: func() vfs.FS { return rich }, req: createReq(`@GMT-2024.01.02-03.04.05\f`), status: smb2.StatusAccessDenied},
		{name: "unknown snapshot", fs: func() vfs.FS { return rich }, req: createReq(`@GMT-2020.01.02-03.04.05\f`),
			status: smb2.StatusObjectPathNotFound},
		{name: "timewarp", fs: func() vfs.FS { return rich }, req: modReq("f", func(r *smb2.CreateRequest) {
			r.DesiredAccess = smb2.GenericRead
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateTimewarpToken, Data: le.AppendUint64(nil, uint64(smb2.NewFiletime(snap)))}}
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fsys vfs.FS = newSeeded(t)
			if tt.fs != nil {
				fsys = tt.fs()
			}
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS, s.Shares[0].ReadOnly = fsys, tt.ro })
			c := connect(t, addr)
			st, _ := c.open(tt.req)
			want(t, st, tt.status)
		})
	}
}

func newSeeded(t *testing.T) *memfs.FS {
	m := memfs.New()
	seed(t, m, "f", "hello")
	return m
}

func TestShareModes(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	excl := c.mustOpen(modReq("excl", func(r *smb2.CreateRequest) { r.ShareAccess = 0 }))
	st, _ := c.open(createReq("excl"))
	want(t, st, smb2.StatusSharingViolation)
	want(t, c.closeFile(excl), 0)

	doc := c.mustOpen(modReq("doc", func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileDeleteOnClose }))
	want(t, c.setInfo(doc, smb2.InfoFile, smb2.FileDispositionInformation, []byte{1}), 0)
	st, _ = c.open(createReq("doc"))
	want(t, st, smb2.StatusDeletePending)
	want(t, c.closeFile(doc), 0)
	st, _ = c.open(modReq("doc", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOpen }))
	want(t, st, smb2.StatusObjectNameNotFound)
}

func TestCloseAndFlush(t *testing.T) {
	m := memfs.New()
	seed(t, m, "f", "hello")
	efs := &errFS{FS: m, fail: map[string]error{}}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = efs })
	c := connect(t, addr)
	ro := c.mustOpen(modReq("f", func(r *smb2.CreateRequest) { r.DesiredAccess = smb2.GenericRead }))
	rw := c.mustOpen(createReq("f"))
	dir := c.mustOpen(dirReq(""))
	flush := func(fid smb2.FileID) smb2.Status {
		return c.status(smb2.Flush, (&smb2.FlushRequest{FileID: fid}).Encode())
	}
	tests := []struct {
		name   string
		run    func() smb2.Status
		status smb2.Status
	}{
		{"flush malformed", func() smb2.Status { return c.status(smb2.Flush, []byte{24, 0}) }, smb2.StatusInvalidParameter},
		{"flush unknown", func() smb2.Status { return flush(smb2.FileID{1}) }, smb2.StatusFileClosed},
		{"flush read-only open", func() smb2.Status { return flush(ro) }, smb2.StatusAccessDenied},
		{"flush", func() smb2.Status { return flush(rw) }, 0},
		{"flush fails", func() smb2.Status {
			defer efs.set("sync", vfs.ErrNoSpace)()
			return flush(rw)
		}, smb2.StatusDiskFull},
		{"close malformed", func() smb2.Status { return c.status(smb2.Close, []byte{24, 0}) }, smb2.StatusInvalidParameter},
		{"close unknown", func() smb2.Status { return c.closeFile(smb2.FileID{1}) }, smb2.StatusFileClosed},
		{"close with attributes", func() smb2.Status {
			return c.status(smb2.Close, (&smb2.CloseRequest{Flags: smb2.CloseFlagPostQueryAttrib, FileID: dir}).Encode())
		}, 0},
		{"close with attributes, stat fails", func() smb2.Status {
			defer efs.set("fstat", fs.ErrInvalid)()
			h, resp := c.call(smb2.Close, (&smb2.CloseRequest{Flags: smb2.CloseFlagPostQueryAttrib, FileID: ro}).Encode())
			cr, err := smb2.DecodeCloseResponse(resp)
			if err != nil || cr.Flags != 0 {
				t.Fatalf("close response %v %+v", err, cr)
			}
			return h.Status
		}, 0},
		{"close fails", func() smb2.Status {
			defer efs.set("close", fs.ErrPermission)()
			return c.closeFile(rw)
		}, smb2.StatusAccessDenied},
		{"closed twice", func() smb2.Status { return c.closeFile(rw) }, smb2.StatusFileClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { want(t, tt.run(), tt.status) })
	}
}

func TestDeleteOnClose(t *testing.T) {
	m := memfs.New()
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := connect(t, addr)
	doc := func(name string) *smb2.CreateRequest {
		return modReq(name, func(r *smb2.CreateRequest) { r.CreateOptions |= smb2.FileDeleteOnClose })
	}
	fid := c.mustOpen(doc("a"))
	want(t, c.closeFile(fid), 0)
	if _, err := m.Stat("a"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a still exists: %v", err)
	}
	s := c.mustOpen(createReq("b"))
	stream := c.mustOpen(doc("b:s"))
	want(t, c.closeFile(stream), 0)
	want(t, c.closeFile(s), 0)

	efs := &errFS{FS: memfs.New(), fail: map[string]error{"remove": fs.ErrPermission}}
	_, addr = newServer(t, func(s *server.Server) { s.Shares[0].FS = efs })
	c = connect(t, addr)
	fid = c.mustOpen(doc("c"))
	want(t, c.closeFile(fid), smb2.StatusAccessDenied)
}

func TestDurableReconnect(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Accounts = twoAccounts })
	dhnq := smb2.CreateContext{Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 16)}
	guid := smb2.GUID{7}
	dh2q := smb2.CreateContext{Name: smb2.CreateDurableHandleRequestV2, Data: append(make([]byte, 16), guid[:]...)}
	// reconnect sends the lease context with the v2 reconnect, as the v2
	// case below is also the lease one.
	reconnect := func(c *client, name string, v2 bool, fid smb2.FileID, g smb2.GUID) smb2.Status {
		r := modReq(name, func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOpen })
		if v2 {
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateDurableHandleReconnectV2, Data: append(append(fid[:], g[:]...), 0, 0, 0, 0)},
				leaseCtx(smb2.GUID{9}, 0, false)}
		} else {
			r.Contexts = []smb2.CreateContext{{Name: smb2.CreateDurableHandleReconnect, Data: fid[:]}}
		}
		st, _ := c.open(r)
		return st
	}
	// waitStatus retries until the server has noticed the first
	// connection is gone; each try is a full round trip.
	waitStatus := func(t *testing.T, try func() smb2.Status, st smb2.Status) {
		t.Helper()
		for range 10000 {
			if got := try(); got != smb2.StatusObjectNameNotFound {
				want(t, got, st)
				return
			}
		}
		t.Fatal("durable open never became reconnectable")
	}
	tests := []struct {
		name string
		req  *smb2.CreateRequest
		v2   bool
		// renamed is what reconnecting under another name gets: Samba
		// ignores the name unless a lease ties the open to it.
		renamed smb2.Status
	}{
		{"batch oplock", modReq("dur1", func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelBatch, []smb2.CreateContext{dhnq}
		}), false, 0},
		{"handle lease v2", modReq("dur2", func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel = smb2.OplockLevelLease
			r.Contexts = []smb2.CreateContext{leaseCtx(smb2.GUID{9}, leaseRWH, false), dh2q}
		}), true, smb2.StatusInvalidParameter},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := connect(t, addr)
			st, cr := a.open(tt.req)
			want(t, st, 0)
			if _, ok := smb2.FindContext(cr.Contexts, smb2.CreateDurableHandleRequest); !ok {
				if _, ok := smb2.FindContext(cr.Contexts, smb2.CreateDurableHandleRequestV2); !ok {
					t.Fatalf("not durable: %+v", cr.Contexts)
				}
			}
			_ = a.nc.Close()
			o := dial(t, addr)
			o.guid = a.guid
			want(t, o.negotiate(o.negReq()), 0)
			want(t, o.login(ntlmUser("other", "otherpass")), 0)
			want(t, o.treeConnect("data"), 0)
			waitStatus(t, func() smb2.Status { return reconnect(o, tt.req.Name, tt.v2, cr.FileID, guid) }, smb2.StatusAccessDenied)
			b := connect(t, addr)
			b.guid = a.guid
			want(t, reconnect(b, tt.req.Name, tt.v2, smb2.FileID{0xee}, guid), smb2.StatusObjectNameNotFound)
			want(t, reconnect(b, "other-name", tt.v2, cr.FileID, guid), tt.renamed)
			if tt.renamed != 0 {
				want(t, reconnect(b, tt.req.Name, tt.v2, cr.FileID, guid), 0)
			}
			want(t, b.writeAt(cr.FileID, 0, []byte("back")), 0)
		})
	}
	t.Run("short contexts", func(t *testing.T) {
		c := connect(t, addr)
		for name, n := range map[string]int{smb2.CreateDurableHandleReconnect: 8, smb2.CreateDurableHandleReconnectV2: 20} {
			st, _ := c.open(modReq("x", func(r *smb2.CreateRequest) {
				r.Contexts = []smb2.CreateContext{{Name: name, Data: make([]byte, n)}}
			}))
			want(t, st, smb2.StatusInvalidParameter)
		}
	})
}

// plainFS hides every optional interface of the backend it wraps.
type plainFS struct{ vfs.FS }

func TestArchiveAttribute(t *testing.T) {
	tests := []struct {
		name  string
		fs    vfs.FS
		clear uint32
	}{
		{name: "stored", fs: memfs.New(), clear: smb2.FileAttributeNormal},
		{name: "not stored", fs: plainFS{memfs.New()}, clear: smb2.FileAttributeArchive},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = tt.fs })
			c := connect(t, addr)
			st, r := c.open(createReq("a"))
			want(t, st, smb2.StatusSuccess)
			if r.FileAttributes != smb2.FileAttributeArchive {
				t.Fatalf("new file attributes %#x", r.FileAttributes)
			}
			want(t, c.setInfo(r.FileID, smb2.InfoFile, smb2.FileBasicInformation,
				(&smb2.FileBasicInfo{FileAttributes: smb2.FileAttributeNormal}).Encode()), smb2.StatusSuccess)
			h, b := c.queryInfo(r.FileID, smb2.InfoFile, smb2.FileBasicInformation, 64)
			want(t, h.Status, smb2.StatusSuccess)
			bi, err := smb2.DecodeFileBasicInfo(b[smb2.HeaderSize+8:])
			if err != nil {
				t.Fatal(err)
			}
			if bi.FileAttributes != tt.clear {
				t.Fatalf("cleared attributes %#x, want %#x", bi.FileAttributes, tt.clear)
			}
		})
	}
}

// TestDurableSamba follows smbtorture's smb2.durable-open and
// smb2.durable-v2-open: context checks, what a disconnect keeps and the
// granted timeouts.
func TestDurableSamba(t *testing.T) {
	_, addr := newServer(t, nil)
	dhnq := smb2.CreateContext{Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 16)}
	guids := uint64(0)
	dh2q := func(ms uint32) smb2.CreateContext {
		d := make([]byte, 32)
		le.PutUint32(d, ms)
		guids++
		le.PutUint64(d[16:], guids)
		return smb2.CreateContext{Name: smb2.CreateDurableHandleRequestV2, Data: d}
	}
	dhnc := func(fid smb2.FileID) smb2.CreateContext {
		return smb2.CreateContext{Name: smb2.CreateDurableHandleReconnect, Data: fid[:]}
	}
	dh2c := smb2.CreateContext{Name: smb2.CreateDurableHandleReconnectV2, Data: make([]byte, 36)}
	t.Run("contexts", func(t *testing.T) {
		c := connect(t, addr)
		mxac := smb2.CreateContext{Name: smb2.CreateQueryMaximalAccessRequest}
		tests := []struct {
			name   string
			ctxs   []smb2.CreateContext
			status smb2.Status
		}{
			{"v1 and v2 reconnect", []smb2.CreateContext{dhnc(smb2.FileID{}), dh2c}, smb2.StatusInvalidParameter},
			{"v1 reconnect, v2 request", []smb2.CreateContext{dhnc(smb2.FileID{}), dh2q(0)}, smb2.StatusInvalidParameter},
			{"v2 reconnect, v1 request", []smb2.CreateContext{dh2c, dhnq}, smb2.StatusInvalidParameter},
			{"v2 reconnect, v2 request", []smb2.CreateContext{dh2c, dh2q(0)}, smb2.StatusInvalidParameter},
			{"v1 and v2 request", []smb2.CreateContext{dhnq, dh2q(0)}, smb2.StatusInvalidParameter},
			{"short v1 request", []smb2.CreateContext{{Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 8)}}, smb2.StatusInvalidParameter},
			{"short v2 request", []smb2.CreateContext{{Name: smb2.CreateDurableHandleRequestV2, Data: make([]byte, 16)}}, smb2.StatusInvalidParameter},
			{"v1 reconnect with another context", []smb2.CreateContext{dhnc(smb2.FileID{}), mxac}, smb2.StatusObjectNameNotFound},
			{"v2 reconnect with another context", []smb2.CreateContext{dh2c, mxac}, smb2.StatusObjectNameNotFound},
			{"v1 reconnect with its request", []smb2.CreateContext{dhnc(smb2.FileID{}), dhnq}, smb2.StatusObjectNameNotFound},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				st, _ := c.open(modReq("ctx", func(r *smb2.CreateRequest) { r.Contexts = tt.ctxs }))
				want(t, st, tt.status)
			})
		}
		st, _ := c.open(modReq("ctx", func(r *smb2.CreateRequest) {
			r.ImpersonationLevel, r.Contexts = 0x12345678, []smb2.CreateContext{dhnc(smb2.FileID{})}
		}))
		want(t, st, smb2.StatusObjectNameNotFound)
		st, _ = c.open(modReq("ctx", func(r *smb2.CreateRequest) { r.Contexts = []smb2.CreateContext{dhnc(smb2.FileID{})} }))
		want(t, st, smb2.StatusObjectNameNotFound)
		st, _ = connectIPC(t, addr).open(modReq("srvsvc", func(r *smb2.CreateRequest) { r.Contexts = []smb2.CreateContext{dhnc(smb2.FileID{})} }))
		want(t, st, smb2.StatusObjectNameNotFound)
	})
	t.Run("v2 timeout capped by the server", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.DurableTimeout = 2 * time.Second })
		c := connect(t, addr)
		st, cr := c.open(modReq("cap", func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelBatch, []smb2.CreateContext{dh2q(0xffffffff)}
		}))
		want(t, st, 0)
		if d, _ := smb2.FindContext(cr.Contexts, smb2.CreateDurableHandleRequestV2); le.Uint32(d) != 2000 {
			t.Fatalf("response %x", d)
		}
	})
	t.Run("v2 timeout", func(t *testing.T) {
		c := connect(t, addr)
		for i, tt := range []struct{ ask, got uint32 }{{0xffffffff, 300000}, {0, 60000}, {1000, 1000}} {
			st, cr := c.open(modReq(fmt.Sprintf("to%d", i), func(r *smb2.CreateRequest) {
				r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelBatch, []smb2.CreateContext{dh2q(tt.ask)}
			}))
			want(t, st, 0)
			d, ok := smb2.FindContext(cr.Contexts, smb2.CreateDurableHandleRequestV2)
			if !ok || le.Uint32(d) != tt.got {
				t.Fatalf("asked %d, response %x", tt.ask, d)
			}
		}
	})
	lease := func(state uint32) func(r *smb2.CreateRequest) {
		return func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel = smb2.OplockLevelLease
			r.Contexts = []smb2.CreateContext{leaseCtx(smb2.GUID{0x80, byte(state), byte(len(r.Name)), r.Name[len(r.Name)-1]}, state, false), dhnq}
		}
	}
	batch := func(r *smb2.CreateRequest) {
		r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelBatch, []smb2.CreateContext{dhnq}
	}
	locked := func(c *client, fid smb2.FileID) {
		want(t, c.status(smb2.Lock, lockReq(fid, smb2.LockElement{Length: 1, Flags: smb2.LockFlagExclusive})), 0)
	}
	deleted := func(c *client, fid smb2.FileID) {
		want(t, c.setInfo(fid, smb2.InfoFile, smb2.FileDispositionInformation, []byte{1}), 0)
	}
	rh := smb2.LeaseReadCaching | smb2.LeaseHandleCaching
	tests := []struct {
		name   string
		mod    func(r *smb2.CreateRequest)
		prep   func(*client, smb2.FileID)
		status smb2.Status
	}{
		{"batch survives a logoff", batch, nil, 0},
		{"batch with a lock survives", batch, locked, 0},
		{"delete on close does not", func(r *smb2.CreateRequest) { batch(r); r.CreateOptions = smb2.FileDeleteOnClose }, nil, smb2.StatusObjectNameNotFound},
		{"pending delete does not", batch, deleted, smb2.StatusObjectNameNotFound},
		{"handle lease without a lock survives", lease(rh), nil, 0},
		{"handle lease with a lock but no write caching does not", lease(rh), locked, smb2.StatusObjectNameNotFound},
		{"handle lease with a lock and write caching does", lease(leaseRWH), locked, 0},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := dial(t, addr)
			c.guid[0] = 0x43
			want(t, c.negotiate(c.negReq()), 0)
			want(t, c.login(ntlmUser(testUser, testPass)), 0)
			want(t, c.treeConnect("data"), 0)
			req := modReq(fmt.Sprintf("dis%d", i), tt.mod)
			st, cr := c.open(req)
			want(t, st, 0)
			if tt.prep != nil {
				tt.prep(c, cr.FileID)
			}
			want(t, c.status(smb2.Logoff, smb2.EncodeEmpty()), 0)
			c = dial(t, addr)
			c.guid[0] = 0x43
			want(t, c.negotiate(c.negReq()), 0)
			want(t, c.login(ntlmUser(testUser, testPass)), 0)
			want(t, c.treeConnect("data"), 0)
			ctxs := []smb2.CreateContext{dhnc(cr.FileID)}
			if lc, ok := smb2.FindContext(req.Contexts, smb2.CreateRequestLease); ok {
				ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreateRequestLease, Data: lc})
			}
			st, rr := c.open(modReq(req.Name, func(r *smb2.CreateRequest) { r.Contexts = ctxs }))
			want(t, st, tt.status)
			if st == 0 {
				if _, ok := smb2.FindContext(rr.Contexts, smb2.CreateDurableHandleRequest); ok {
					t.Fatal("durable response to a reconnect")
				}
			}
		})
	}
}

// TestReplay follows smbtorture's smb2.replay create replays: a durable v2
// create GUID names one open until it is closed.
func TestReplay(t *testing.T) {
	_, addr := newServer(t, nil)
	dh2q := func(g byte) smb2.CreateContext {
		d := make([]byte, 32)
		d[16] = g
		return smb2.CreateContext{Name: smb2.CreateDurableHandleRequestV2, Data: d}
	}
	batch := func(name string, g byte) *smb2.CreateRequest {
		return modReq(name, func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel, r.ShareAccess, r.Contexts = smb2.OplockLevelBatch, 0, []smb2.CreateContext{dh2q(g)}
		})
	}
	replayed := func(h *smb2.Header) { h.Flags |= smb2.FlagReplayOperation }
	open := func(c *client, req *smb2.CreateRequest, mods ...func(*smb2.Header)) (smb2.Status, *smb2.CreateResponse) {
		h, resp := c.call(smb2.Create, req.Encode(), mods...)
		if h.Status != 0 {
			return h.Status, nil
		}
		cr, err := smb2.DecodeCreateResponse(resp)
		if err != nil {
			t.Fatal(err)
		}
		return 0, cr
	}
	t.Run("replay returns the open", func(t *testing.T) {
		c := connect(t, addr)
		st, cr := open(c, batch("r1", 1))
		want(t, st, 0)
		st, again := open(c, batch("r1", 1), replayed)
		want(t, st, 0)
		if again.FileID != cr.FileID || again.CreateAction != smb2.FileCreated {
			t.Fatalf("replay %+v, first %+v", again, cr)
		}
		st, _ = open(c, batch("r1", 1))
		want(t, st, smb2.StatusDuplicateObjectID)
		st, _ = open(c, modReq("r1", func(r *smb2.CreateRequest) {
			r.RequestedOplockLevel = smb2.OplockLevelLease
			r.Contexts = []smb2.CreateContext{leaseCtx(smb2.GUID{0x90}, leaseRWH, false), dh2q(1)}
		}), replayed)
		want(t, st, smb2.StatusAccessDenied)
		other := connect(t, addr)
		st, _ = open(other, batch("r1", 1), replayed)
		want(t, st, smb2.StatusDuplicateObjectID)
		want(t, c.closeFile(cr.FileID), 0)
		st, _ = open(c, batch("r1", 1), replayed)
		want(t, st, 0)
	})
	t.Run("replay of an open that cannot be stat'ed", func(t *testing.T) {
		efs := &errFS{FS: memfs.New()}
		_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = efs })
		c := connect(t, addr)
		st, _ := open(c, batch("r3", 4))
		want(t, st, 0)
		defer efs.set("fstat", fs.ErrPermission)()
		st, _ = open(c, batch("r3", 4), replayed)
		want(t, st, smb2.StatusAccessDenied)
	})
	t.Run("replay of a pending create", func(t *testing.T) {
		a, b := pair(t, addr)
		st, cr := open(a, batch("r2", 2))
		want(t, st, 0)
		id := b.startCreate(batch("r2", 3))
		a.breakMsg()
		st, _ = open(b, batch("r2", 3), replayed)
		want(t, st, smb2.StatusFileNotAvailable)
		want(t, a.oplockAck(cr.FileID, smb2.OplockLevelII), 0)
		h, _ := b.recv(id)
		want(t, h.Status, smb2.StatusSharingViolation)
		st, _ = open(b, batch("r2", 3))
		want(t, st, smb2.StatusSharingViolation)
	})
}

// TestChannelSequence replays smbtorture's smb2.replay.channel-sequence
// table: a write from an older channel sequence is refused, wraps are not.
func TestChannelSequence(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	fid := c.mustOpen(createReq("csn"))
	tests := []struct {
		csn    uint16
		status smb2.Status
	}{
		{0, 0}, {0x8000, smb2.StatusFileNotAvailable}, {0xffff, smb2.StatusFileNotAvailable},
		{0x7fff, 0}, {0x7ffe, smb2.StatusFileNotAvailable}, {0, smb2.StatusFileNotAvailable},
		{0x8000, 0}, {0xffff, 0}, {0, 0}, {1, 0}, {0, smb2.StatusFileNotAvailable}, {1, 0},
		{0xffff, smb2.StatusFileNotAvailable},
	}
	for i, tt := range tests {
		csn := func(h *smb2.Header) { h.Status = smb2.Status(tt.csn) }
		st := c.status(smb2.Write, (&smb2.WriteRequest{FileID: fid, Data: []byte("x")}).Encode(), csn)
		if st != tt.status {
			t.Fatalf("step %d: csn %#x: %v, want %v", i, tt.csn, st, tt.status)
		}
		h, _ := c.call(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FilePositionInformation, OutputBufferLength: 8, FileID: fid}).Encode(), csn)
		want(t, h.Status, 0)
	}
}

// TestLockSequence follows smbtorture's
// smb2.lock.replay_smb3_specification_durable: a durable open ignores a
// lock request replayed in the same bucket with the same sequence number.
func TestLockSequence(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	dhnq := smb2.CreateContext{Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 16)}
	excl := smb2.LockElement{Offset: 100, Length: 100, Flags: smb2.LockFlagExclusive | smb2.LockFlagFailImmediately}
	lock := func(fid smb2.FileID, seq uint32) smb2.Status {
		return c.status(smb2.Lock, (&smb2.LockRequest{LockSequence: seq, FileID: fid, Locks: []smb2.LockElement{excl}}).Encode())
	}
	durable := c.mustOpen(modReq("ls1", func(r *smb2.CreateRequest) {
		r.RequestedOplockLevel, r.Contexts = smb2.OplockLevelBatch, []smb2.CreateContext{dhnq}
	}))
	plain := c.mustOpen(createReq("ls2"))
	tests := []struct {
		name   string
		fid    smb2.FileID
		seq    uint32
		status smb2.Status
	}{
		{"bucket 0 is not checked", durable, 0x01, 0},
		{"bucket 0 again", durable, 0x01, smb2.StatusLockNotGranted},
		{"other range in bucket 1", durable, 0x11, smb2.StatusLockNotGranted},
		{"plain open is not checked", plain, 0x11, 0},
		{"plain open again", plain, 0x11, smb2.StatusLockNotGranted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { want(t, lock(tt.fid, tt.seq), tt.status) })
	}
	unlock := smb2.LockElement{Offset: 100, Length: 100, Flags: smb2.LockFlagUnlock}
	want(t, c.status(smb2.Lock, (&smb2.LockRequest{LockSequence: 0x21, FileID: durable, Locks: []smb2.LockElement{unlock}}).Encode()), 0)
	want(t, lock(durable, 0x31), 0)
	want(t, lock(durable, 0x31), 0)
	want(t, lock(durable, 0x32), smb2.StatusLockNotGranted)
}

// TestStreamDelete checks that an open stream that does not share delete
// keeps its file from being deleted, and that a file deleted under an open
// stream goes when that stream closes.
func TestStreamDelete(t *testing.T) {
	tests := []struct {
		name  string
		fail  error // of the deferred remove
		close smb2.Status
		after smb2.Status // opening the file once the stream is closed
	}{
		{name: "deferred delete", after: smb2.StatusObjectNameNotFound},
		{name: "deferred delete fails", fail: fs.ErrPermission, close: smb2.StatusAccessDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			efs := &errFS{FS: memfs.New()}
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = streamErrFS{efs} })
			c := connect(t, addr)
			stream := func(share uint32) *smb2.CreateRequest {
				return modReq("sd:s1", func(r *smb2.CreateRequest) { r.ShareAccess = share })
			}
			base := func(disp uint32, opts uint32) *smb2.CreateRequest {
				return modReq("sd", func(r *smb2.CreateRequest) {
					r.DesiredAccess, r.CreateDisposition, r.CreateOptions = smb2.Delete, disp, opts
				})
			}
			all := uint32(smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete)

			s1 := c.mustOpen(stream(0))
			want(t, c.writeAt(s1, 0, []byte("test data")), 0)
			st, _ := c.open(base(smb2.FileOpen, 0))
			want(t, st, smb2.StatusSharingViolation)
			want(t, c.closeFile(s1), 0)

			s1 = c.mustOpen(stream(all))
			want(t, c.closeFile(c.mustOpen(base(smb2.FileOpen, smb2.FileDeleteOnClose))), 0)
			h, _ := c.call(smb2.Read, (&smb2.ReadRequest{FileID: s1, Length: 9}).Encode())
			want(t, h.Status, 0)
			st, _ = c.open(base(smb2.FileOpenIf, 0))
			want(t, st, smb2.StatusDeletePending)
			st, _ = c.open(stream(all))
			want(t, st, smb2.StatusDeletePending)
			if tt.fail != nil {
				defer efs.set("remove", tt.fail)()
			}
			want(t, c.closeFile(s1), tt.close)
			st, _ = c.open(base(smb2.FileOpen, 0))
			want(t, st, tt.after)
		})
	}
}
