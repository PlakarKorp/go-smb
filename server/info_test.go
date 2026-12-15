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
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func TestQueryInfo(t *testing.T) {
	m := memfs.New()
	seed(t, m, "f", "hello")
	seed(t, m, "a very long file name.extension", "x")
	if err := m.SetXattr("f", "user.k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := m.Symlink("f", "lnk"); err != nil {
		t.Fatal(err)
	}
	efs := &errFS{FS: m, fail: map[string]error{}}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = streamErrFS{efs} })
	c := connect(t, addr)
	f := c.mustOpen(createReq("f"))
	long := c.mustOpen(createReq("a very long file name.extension"))
	dir := c.mustOpen(dirReq(""))
	lnk := c.mustOpen(modReq("lnk", func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileOpenReparsePoint }))
	stream := c.mustOpen(createReq("f:s"))
	bare := c.mustOpen(oplockReq("f", 0, smb2.Synchronize))
	const fileInfo, fsInfo = smb2.InfoFile, smb2.InfoFilesystem
	tests := []struct {
		name   string
		fid    smb2.FileID
		typ    uint8
		class  uint8
		max    uint32
		fail   string
		status smb2.Status
	}{
		{name: "basic", fid: f, typ: fileInfo, class: smb2.FileBasicInformation, max: 100},
		{name: "standard", fid: dir, typ: fileInfo, class: smb2.FileStandardInformation, max: 100},
		{name: "internal", fid: f, typ: fileInfo, class: smb2.FileInternalInformation, max: 100},
		{name: "ea", fid: f, typ: fileInfo, class: smb2.FileEaInformation, max: 100},
		{name: "access", fid: bare, typ: fileInfo, class: smb2.FileAccessInformation, max: 100},
		{name: "position", fid: f, typ: fileInfo, class: smb2.FilePositionInformation, max: 100},
		{name: "mode", fid: f, typ: fileInfo, class: smb2.FileModeInformation, max: 100},
		{name: "alignment", fid: f, typ: fileInfo, class: smb2.FileAlignmentInformation, max: 100},
		{name: "all", fid: f, typ: fileInfo, class: smb2.FileAllInformation, max: 4096},
		{name: "all truncated", fid: long, typ: fileInfo, class: smb2.FileAllInformation, max: 104, status: smb2.StatusBufferOverflow},
		{name: "all below fixed part", fid: f, typ: fileInfo, class: smb2.FileAllInformation, max: 103, status: smb2.StatusInfoLengthMismatch},
		{name: "streams below fixed part", fid: f, typ: fileInfo, class: smb2.FileStreamInformation, max: 31, status: smb2.StatusInfoLengthMismatch},
		{name: "short name below fixed part", fid: f, typ: fileInfo, class: smb2.FileAlternateNameInformation, max: 7, status: smb2.StatusInfoLengthMismatch},
		{name: "name below fixed part", fid: f, typ: fileInfo, class: smb2.FileNormalizedNameInformation, max: 3, status: smb2.StatusInfoLengthMismatch},
		{name: "standard without read attributes", fid: bare, typ: fileInfo, class: smb2.FileStandardInformation, max: 100},
		{name: "streams without read attributes", fid: bare, typ: fileInfo, class: smb2.FileStreamInformation, max: 4096},
		{name: "normalized name", fid: f, typ: fileInfo, class: smb2.FileNormalizedNameInformation, max: 100},
		{name: "short name", fid: f, typ: fileInfo, class: smb2.FileAlternateNameInformation, max: 100},
		{name: "mangled short name", fid: long, typ: fileInfo, class: smb2.FileAlternateNameInformation, max: 100},
		{name: "streams", fid: f, typ: fileInfo, class: smb2.FileStreamInformation, max: 4096},
		{name: "streams of a directory", fid: dir, typ: fileInfo, class: smb2.FileStreamInformation, max: 4096},
		{name: "full ea", fid: f, typ: fileInfo, class: smb2.FileFullEaInformation, max: 4096},
		{name: "full ea too small", fid: f, typ: fileInfo, class: smb2.FileFullEaInformation, max: 4, status: smb2.StatusBufferTooSmall},
		{name: "full ea none", fid: dir, typ: fileInfo, class: smb2.FileFullEaInformation, max: 4096, status: smb2.StatusNoEasOnFile},
		{name: "full ea without access", fid: bare, typ: fileInfo, class: smb2.FileFullEaInformation, max: 4096, status: smb2.StatusAccessDenied},
		{name: "compression", fid: f, typ: fileInfo, class: smb2.FileCompressionInformation, max: 100},
		{name: "network open", fid: stream, typ: fileInfo, class: smb2.FileNetworkOpenInformation, max: 100},
		{name: "attribute tag", fid: lnk, typ: fileInfo, class: smb2.FileAttributeTagInformation, max: 100},
		{name: "id", fid: f, typ: fileInfo, class: smb2.FileIdInformation, max: 100},
		{name: "unknown file class", fid: f, typ: fileInfo, class: 200, max: 100, status: smb2.StatusInvalidInfoClass},
		{name: "fixed size too small", fid: f, typ: fileInfo, class: smb2.FileBasicInformation, max: 8, status: smb2.StatusInfoLengthMismatch},
		{name: "no read attributes", fid: bare, typ: fileInfo, class: smb2.FileBasicInformation, max: 100, status: smb2.StatusAccessDenied},
		{name: "stat fails", fid: dir, typ: fileInfo, class: smb2.FileBasicInformation, max: 100, fail: "stat:.", status: smb2.StatusAccessDenied},
		{name: "volume", fid: f, typ: fsInfo, class: smb2.FileFsVolumeInformation, max: 100},
		{name: "size", fid: f, typ: fsInfo, class: smb2.FileFsSizeInformation, max: 100},
		{name: "full size", fid: f, typ: fsInfo, class: smb2.FileFsFullSizeInformation, max: 100},
		{name: "device", fid: f, typ: fsInfo, class: smb2.FileFsDeviceInformation, max: 100},
		{name: "fs attributes", fid: f, typ: fsInfo, class: smb2.FileFsAttributeInformation, max: 100},
		{name: "sector size", fid: f, typ: fsInfo, class: smb2.FileFsSectorSizeInformation, max: 100},
		{name: "object id", fid: f, typ: fsInfo, class: smb2.FileFsObjectIdInformation, max: 100},
		{name: "unknown fs class", fid: f, typ: fsInfo, class: 99, max: 100, status: smb2.StatusInvalidInfoClass},
		{name: "security", fid: f, typ: smb2.InfoSecurity, max: 4096},
		{name: "security too small", fid: f, typ: smb2.InfoSecurity, max: 8, status: smb2.StatusBufferTooSmall},
		{name: "no security part without read control", fid: bare, typ: smb2.InfoSecurity, max: 4096},
		{name: "quota", fid: f, typ: smb2.InfoQuota, max: 100, status: smb2.StatusNotSupported},
		{name: "unknown type", fid: f, typ: 9, max: 100, status: smb2.StatusInvalidParameter},
		{name: "too large", fid: f, typ: fileInfo, class: smb2.FileBasicInformation, max: 16 << 20, status: smb2.StatusInvalidParameter},
		{name: "unknown file", fid: smb2.FileID{8}, typ: fileInfo, class: smb2.FileBasicInformation, max: 100, status: smb2.StatusFileClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.fail != "" {
				defer efs.set(tt.fail, fs.ErrPermission)()
			}
			h, resp := c.queryInfo(tt.fid, tt.typ, tt.class, tt.max)
			want(t, h.Status, tt.status)
			if tt.name == "security too small" {
				er, err := smb2.DecodeErrorResponse(resp)
				if err != nil || len(er.ErrorData) != 4 {
					t.Fatalf("error data %v %+v", err, er)
				}
			}
		})
	}
	t.Run("malformed", func(t *testing.T) {
		want(t, c.status(smb2.QueryInfo, []byte{41, 0}), smb2.StatusInvalidParameter)
	})
}

func TestQueryInfoOnBackends(t *testing.T) {
	tests := []struct {
		name   string
		fs     *richFS
		ro     bool
		typ    uint8
		class  uint8
		status smb2.Status
	}{
		{name: "statfs", fs: newRichFS(), typ: smb2.InfoFilesystem, class: smb2.FileFsFullSizeInformation},
		{name: "statfs fails", fs: &richFS{FS: memfs.New(), fail: vfs.ErrNotSupported}, typ: smb2.InfoFilesystem,
			class: smb2.FileFsSizeInformation, status: smb2.StatusNotSupported},
		{name: "rich attributes on a read-only share", fs: newRichFS(), ro: true, typ: smb2.InfoFilesystem, class: smb2.FileFsAttributeInformation},
		{name: "stored descriptor", fs: func() *richFS { r := newRichFS(); r.sd["."] = []byte{1, 0, 4, 0x80}; return r }(),
			typ: smb2.InfoSecurity},
		{name: "no descriptor", fs: &richFS{FS: memfs.New(), sd: map[string][]byte{}, sdFail: fs.ErrNotExist}, typ: smb2.InfoSecurity},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS, s.Shares[0].ReadOnly = tt.fs, tt.ro })
			c := connect(t, addr)
			fid := c.mustOpen(modReq("", func(r *smb2.CreateRequest) {
				r.DesiredAccess, r.CreateOptions, r.CreateDisposition = smb2.GenericRead, smb2.FileDirectoryFile, smb2.FileOpen
			}))
			h, _ := c.queryInfo(fid, tt.typ, tt.class, 4096)
			want(t, h.Status, tt.status)
		})
	}
}

func basicInfo(write time.Time, attrs uint32) []byte {
	return (&smb2.FileBasicInfo{LastWriteTime: smb2.NewFiletime(write), LastAccessTime: smb2.NewFiletime(write), FileAttributes: attrs}).Encode()
}

func renameInfo(name string, replace bool) []byte {
	return (&smb2.FileRenameInfo{FileName: name, ReplaceIfExists: replace}).Encode()
}

func TestSetInfo(t *testing.T) {
	m := memfs.New()
	for _, n := range []string{"f", "g", "busy", "ro", "victim"} {
		seed(t, m, n, "hello")
	}
	if err := m.Chmod("ro", 0o444); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"d", "full", "full/sub"} {
		if err := m.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	seed(t, m, "full/sub/x", "x")
	efs := &errFS{FS: m, fail: map[string]error{}}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = streamErrFS{efs} })
	c := connect(t, addr)
	f := c.mustOpen(createReq("f"))
	g := c.mustOpen(createReq("g"))
	c.mustOpen(createReq("busy"))
	ro := c.mustOpen(oplockReq("ro", 0, smb2.GenericRead|smb2.Delete|smb2.FileWriteAttributes))
	readOnly := c.mustOpen(oplockReq("g", 0, smb2.GenericRead))
	dir := c.mustOpen(modReq("d", func(r *smb2.CreateRequest) {
		r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, smb2.GenericRead|smb2.Delete|smb2.FileWriteAttributes
	}))
	full := c.mustOpen(dirReq("full"))
	c.mustOpen(createReq(`full\sub\x`))
	root := c.mustOpen(dirReq(""))
	stream := c.mustOpen(createReq("g:s"))
	want(t, c.closeFile(c.mustOpen(modReq("lnk", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileCreate }))), 0)
	all := c.mustOpen(oplockReq("g", 0, smb2.GenericAll))
	const file = smb2.InfoFile
	now := time.Now()
	tests := []struct {
		name   string
		fid    smb2.FileID
		typ    uint8
		class  uint8
		buf    []byte
		fail   string
		status smb2.Status
	}{
		{name: "basic", fid: f, typ: file, class: smb2.FileBasicInformation, buf: basicInfo(now, smb2.FileAttributeReadonly|smb2.FileAttributeHidden)},
		{name: "basic clears read-only", fid: f, typ: file, class: smb2.FileBasicInformation, buf: basicInfo(now, smb2.FileAttributeNormal)},
		{name: "basic on a directory", fid: dir, typ: file, class: smb2.FileBasicInformation, buf: basicInfo(now, smb2.FileAttributeDirectory)},
		{name: "basic short", fid: f, typ: file, class: smb2.FileBasicInformation, buf: []byte{1}, status: smb2.StatusInfoLengthMismatch},
		{name: "basic without access", fid: readOnly, typ: file, class: smb2.FileBasicInformation, buf: basicInfo(now, 0),
			status: smb2.StatusAccessDenied},
		{name: "basic stat fails", fid: f, typ: file, class: smb2.FileBasicInformation, buf: basicInfo(now, 0), fail: "stat:f",
			status: smb2.StatusAccessDenied},
		{name: "basic attributes stat fails", fid: f, typ: file, class: smb2.FileBasicInformation,
			buf: (&smb2.FileBasicInfo{FileAttributes: smb2.FileAttributeArchive}).Encode(), fail: "stat:f", status: smb2.StatusAccessDenied},
		{name: "basic chtimes fails", fid: f, typ: file, class: smb2.FileBasicInformation, buf: basicInfo(now, 0), fail: "chtimes",
			status: smb2.StatusAccessDenied},
		{name: "basic chmod fails", fid: f, typ: file, class: smb2.FileBasicInformation,
			buf: (&smb2.FileBasicInfo{FileAttributes: smb2.FileAttributeReadonly}).Encode(), fail: "chmod", status: smb2.StatusAccessDenied},
		{name: "rename short", fid: f, typ: file, class: smb2.FileRenameInformation, buf: []byte{1}, status: smb2.StatusInfoLengthMismatch},
		{name: "rename without delete", fid: readOnly, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("x", false),
			status: smb2.StatusAccessDenied},
		{name: "rename to a stream", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo(":s", false),
			status: smb2.StatusNotSupported},
		{name: "rename the root", fid: root, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("x", false),
			status: smb2.StatusInvalidParameter},
		{name: "disposition root", fid: root, typ: file, class: smb2.FileDispositionInformationEx, buf: []byte{1, 0, 0, 0},
			status: smb2.StatusDirectoryNotEmpty},
		{name: "rename a stream", fid: stream, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("x", false),
			status: smb2.StatusInvalidParameter},
		{name: "rename bad target", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo(`..\b`, false),
			status: smb2.StatusObjectPathSyntaxBad},
		{name: "rename to a snapshot", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo(`@GMT-2024.01.02-03.04.05\x`, false),
			status: smb2.StatusNotSupported},
		{name: "rename to nothing", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo(`\`, false),
			status: smb2.StatusObjectNameInvalid},
		{name: "rename onto existing", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("g", false),
			status: smb2.StatusObjectNameCollision},
		{name: "rename onto a directory", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("d", true),
			status: smb2.StatusAccessDenied},
		{name: "rename onto an open file", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("busy", true),
			status: smb2.StatusAccessDenied},
		{name: "rename a directory with opens below", fid: full, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("full2", false),
			status: smb2.StatusAccessDenied},
		{name: "rename to itself", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo(`\f`, false)},
		{name: "rename fails", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("f2", false), fail: "rename",
			status: smb2.StatusAccessDenied},
		{name: "rename case only", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("F", false)},
		{name: "rename replacing", fid: f, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("victim", true)},
		{name: "rename a directory", fid: dir, typ: file, class: smb2.FileRenameInformation, buf: renameInfo("d2", false)},
		{name: "link", fid: g, typ: file, class: smb2.FileLinkInformation, buf: renameInfo("g-link", false)},
		{name: "link onto existing", fid: g, typ: file, class: smb2.FileLinkInformation, buf: renameInfo("g-link", false),
			status: smb2.StatusObjectNameCollision},
		{name: "link onto an open file", fid: g, typ: file, class: smb2.FileLinkInformation, buf: renameInfo("busy", true),
			status: smb2.StatusAccessDenied},
		{name: "link replacing", fid: g, typ: file, class: smb2.FileLinkInformation, buf: renameInfo("g-link", true)},
		{name: "link replacing, remove fails", fid: g, typ: file, class: smb2.FileLinkInformation, buf: renameInfo("g-link", true),
			fail: "remove", status: smb2.StatusAccessDenied},
		{name: "link a directory", fid: dir, typ: file, class: smb2.FileLinkInformation, buf: renameInfo("dl", false),
			status: smb2.StatusFileIsADirectory},
		{name: "link bad target", fid: g, typ: file, class: smb2.FileLinkInformation, buf: renameInfo("a*", false),
			status: smb2.StatusObjectNameInvalid},
		{name: "link to an existing name", fid: g, typ: file, class: smb2.FileLinkInformation, buf: renameInfo("lnk", true)},
		{name: "disposition short", fid: f, typ: file, class: smb2.FileDispositionInformation, status: smb2.StatusInfoLengthMismatch},
		{name: "disposition without delete", fid: readOnly, typ: file, class: smb2.FileDispositionInformation, buf: []byte{1},
			status: smb2.StatusAccessDenied},
		{name: "disposition non-empty directory", fid: full, typ: file, class: smb2.FileDispositionInformation, buf: []byte{1},
			status: smb2.StatusDirectoryNotEmpty},
		{name: "disposition readdir fails", fid: full, typ: file, class: smb2.FileDispositionInformation, buf: []byte{1}, fail: "readdir",
			status: smb2.StatusAccessDenied},
		{name: "disposition read-only file", fid: ro, typ: file, class: smb2.FileDispositionInformation, buf: []byte{1},
			status: smb2.StatusCannotDelete},
		{name: "disposition set and cleared", fid: g, typ: file, class: smb2.FileDispositionInformation, buf: []byte{0}},
		{name: "position", fid: f, typ: file, class: smb2.FilePositionInformation, buf: make([]byte, 8)},
		{name: "position short", fid: f, typ: file, class: smb2.FilePositionInformation, buf: []byte{1}, status: smb2.StatusInfoLengthMismatch},
		{name: "mode", fid: f, typ: file, class: smb2.FileModeInformation, buf: make([]byte, 4)},
		{name: "mode short", fid: f, typ: file, class: smb2.FileModeInformation, buf: []byte{1}, status: smb2.StatusInfoLengthMismatch},
		{name: "end of file", fid: f, typ: file, class: smb2.FileEndOfFileInformation, buf: le.AppendUint64(nil, 2)},
		{name: "end of file short", fid: f, typ: file, class: smb2.FileEndOfFileInformation, buf: []byte{1}, status: smb2.StatusInfoLengthMismatch},
		{name: "end of file on a directory", fid: dir, typ: file, class: smb2.FileEndOfFileInformation, buf: make([]byte, 8),
			status: smb2.StatusInvalidParameter},
		{name: "end of file without write", fid: readOnly, typ: file, class: smb2.FileEndOfFileInformation, buf: make([]byte, 8),
			status: smb2.StatusAccessDenied},
		{name: "end of file negative", fid: f, typ: file, class: smb2.FileEndOfFileInformation, buf: le.AppendUint64(nil, 1<<63),
			status: smb2.StatusInvalidParameter},
		{name: "end of file fails", fid: f, typ: file, class: smb2.FileEndOfFileInformation, buf: make([]byte, 8), fail: "truncate",
			status: smb2.StatusAccessDenied},
		{name: "allocation above size", fid: f, typ: file, class: smb2.FileAllocationInformation, buf: le.AppendUint64(nil, 100)},
		{name: "allocation below size", fid: g, typ: file, class: smb2.FileAllocationInformation, buf: le.AppendUint64(nil, 1)},
		{name: "allocation stat fails", fid: g, typ: file, class: smb2.FileAllocationInformation, buf: le.AppendUint64(nil, 1), fail: "fstat",
			status: smb2.StatusAccessDenied},
		{name: "full ea", fid: g, typ: file, class: smb2.FileFullEaInformation,
			buf: smb2.EncodeEAs([]smb2.EA{{Name: "user.a", Value: []byte("v")}, {Name: "user.gone"}})},
		{name: "full ea bad", fid: g, typ: file, class: smb2.FileFullEaInformation, buf: []byte{1, 2}, status: smb2.StatusInvalidParameter},
		{name: "full ea without access", fid: readOnly, typ: file, class: smb2.FileFullEaInformation, buf: smb2.EncodeEAs([]smb2.EA{{Name: "a"}}),
			status: smb2.StatusAccessDenied},
		{name: "valid data length", fid: f, typ: file, class: smb2.FileValidDataLengthInformation, buf: make([]byte, 8)},
		{name: "unknown class", fid: f, typ: file, class: 200, buf: make([]byte, 8), status: smb2.StatusInvalidInfoClass},
		{name: "security unsupported", fid: all, typ: smb2.InfoSecurity, buf: []byte{1}, status: smb2.StatusNotSupported},
		{name: "security without write dac", fid: readOnly, typ: smb2.InfoSecurity, buf: []byte{1}, status: smb2.StatusAccessDenied},
		{name: "quota", fid: f, typ: smb2.InfoQuota, buf: []byte{1}, status: smb2.StatusNotSupported},
		{name: "unknown file", fid: smb2.FileID{6}, typ: file, class: smb2.FilePositionInformation, buf: make([]byte, 8),
			status: smb2.StatusFileClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.fail != "" {
				defer efs.set(tt.fail, fs.ErrPermission)()
			}
			if tt.name == "rename fails" {
				// An open of the root for delete refuses renames into it.
				want(t, c.closeFile(root), 0)
			}
			if tt.name == "disposition set and cleared" {
				want(t, c.setInfo(g, file, smb2.FileDispositionInformation, []byte{1}), 0)
			}
			want(t, c.setInfo(tt.fid, tt.typ, tt.class, tt.buf), tt.status)
		})
	}
	t.Run("malformed", func(t *testing.T) {
		want(t, c.status(smb2.SetInfo, []byte{33, 0}), smb2.StatusInvalidParameter)
	})
}

func TestSetInfoOnBackends(t *testing.T) {
	rich := newRichFS()
	seed(t, rich, "f", "x")
	tests := []struct {
		name   string
		fs     vfs.FS
		ro     bool
		typ    uint8
		class  uint8
		buf    []byte
		status smb2.Status
	}{
		{name: "security", fs: rich, typ: smb2.InfoSecurity, buf: testSD()},
		{name: "invalid descriptor", fs: func() vfs.FS { r := newRichFS(); seed(t, r, "f", "x"); return r }(), typ: smb2.InfoSecurity, buf: []byte{1, 0, 4, 0x80}, status: smb2.StatusInvalidSecurityDescr},
		{name: "security fails", fs: &richFS{FS: newSeeded(t), sd: map[string][]byte{}, fail: fs.ErrPermission}, typ: smb2.InfoSecurity,
			buf: testSD(), status: smb2.StatusAccessDenied},
		{name: "security store fails", fs: &failSetSD{newRichFS()}, typ: smb2.InfoSecurity, buf: testSD(), status: smb2.StatusDiskFull},
		{name: "attributes fail", fs: &richFS{FS: newSeeded(t), sd: map[string][]byte{}, fail: vfs.ErrNotSupported}, typ: smb2.InfoFile,
			class: smb2.FileBasicInformation, buf: (&smb2.FileBasicInfo{FileAttributes: smb2.FileAttributeHidden}).Encode(),
			status: smb2.StatusNotSupported},
		{name: "read-only share", fs: newSeeded(t), ro: true, typ: smb2.InfoFile, class: smb2.FilePositionInformation, buf: make([]byte, 8),
			status: smb2.StatusAccessDenied},
		{name: "no link support", fs: &errFS{FS: newSeeded(t)}, typ: smb2.InfoFile, class: smb2.FileLinkInformation,
			buf: renameInfo("l", false), status: smb2.StatusNotSupported},
		{name: "no xattr support", fs: &errFS{FS: newSeeded(t)}, typ: smb2.InfoFile, class: smb2.FileFullEaInformation,
			buf: smb2.EncodeEAs([]smb2.EA{{Name: "a", Value: []byte("v")}}), status: smb2.StatusEaTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS, s.Shares[0].ReadOnly = tt.fs, tt.ro })
			c := connect(t, addr)
			access := uint32(smb2.GenericAll)
			if tt.ro {
				access = smb2.GenericRead
			}
			fid := c.mustOpen(oplockReq("f", 0, access))
			want(t, c.status(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: tt.typ, FileInfoClass: tt.class, Buffer: tt.buf, FileID: fid,
				AdditionalInformation: 0xf}).Encode()), tt.status)
		})
	}
}

// failSetSD stores no descriptor.
type failSetSD struct{ *richFS }

func (f *failSetSD) SetSecurity(string, []byte) error { return vfs.ErrNoSpace }

func TestSecurityFilter(t *testing.T) {
	rich := newRichFS()
	seed(t, rich, "f", "x")
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = rich })
	c := connect(t, addr)
	fid := c.mustOpen(createReq("f"))
	rich.mu.Lock()
	rich.sd["f"] = testSD() // its empty DACL would refuse the open
	rich.mu.Unlock()
	tests := []struct {
		name string
		info uint32
		size int
	}{
		{"everything", smb2.OwnerSecurityInformation | smb2.GroupSecurityInformation | smb2.DACLSecurityInformation | smb2.SACLSecurityInformation, 68},
		{"owner only", smb2.OwnerSecurityInformation, 36},
		{"nothing", 0, 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, resp := c.call(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoSecurity, OutputBufferLength: 4096,
				AdditionalInformation: tt.info, FileID: fid}).Encode())
			want(t, h.Status, 0)
			br, _ := smb2.DecodeBufferResponse(resp)
			if len(br.Buffer) != tt.size {
				t.Fatalf("descriptor of %d bytes, want %d", len(br.Buffer), tt.size)
			}
		})
	}
	t.Run("stored descriptor unparsable", func(t *testing.T) {
		rich.sd["f"] = []byte{9}
		h, _ := c.queryInfo(fid, smb2.InfoSecurity, 0, 4096)
		want(t, h.Status, 0)
	})
}

// A rename waits for the other leases to give up handle caching, as
// smb2.lease.rename_wait expects.
func TestRenameWaitsForLeases(t *testing.T) {
	_, addr := newServer(t, nil)
	a, b := pair(t, addr)
	rh := uint32(smb2.LeaseReadCaching | smb2.LeaseHandleCaching)
	st, cr := a.open(leaseReq("src", smb2.GUID{1}, rh, true))
	want(t, st, 0)
	st, _ = b.open(leaseReq("src", smb2.GUID{2}, rh, true))
	want(t, st, 0)
	msg := a.build(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileRenameInformation,
		Buffer: renameInfo("dst", true), FileID: cr.FileID}).Encode())
	a.write(msg)
	id := hdr(t, msg).MessageID
	a.lastAsync = a.interim(id)
	n, ok := b.breakMsg().(*smb2.LeaseBreakNotification)
	if !ok || n.LeaseKey != (smb2.GUID{2}) || n.NewLeaseState != smb2.LeaseReadCaching {
		t.Fatalf("break %+v", n)
	}
	st, _ = b.open(modReq("dst", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOpen }))
	want(t, st, smb2.StatusObjectNameNotFound)
	want(t, b.leaseAck(smb2.GUID{2}, smb2.LeaseReadCaching), 0)
	h, _ := a.recv(id)
	want(t, h.Status, 0)
	st, _ = b.open(modReq("dst", func(r *smb2.CreateRequest) { r.CreateDisposition = smb2.FileOpen }))
	want(t, st, 0)

	// The rename still fails after the wait if it has to.
	b.mustOpen(createReq("taken"))
	st, _ = b.open(leaseReq("dst", smb2.GUID{3}, rh, true))
	want(t, st, 0)
	msg = a.build(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileRenameInformation,
		Buffer: renameInfo("taken", false), FileID: cr.FileID}).Encode())
	a.write(msg)
	id = hdr(t, msg).MessageID
	a.lastAsync = a.interim(id)
	b.breakMsg()
	want(t, b.leaseAck(smb2.GUID{3}, smb2.LeaseReadCaching), 0)
	h, _ = a.recv(id)
	want(t, h.Status, smb2.StatusObjectNameCollision)
}

func TestRenameParentOpen(t *testing.T) {
	tests := []struct {
		name   string
		access uint32
		status smb2.Status
	}{
		{name: "parent open without delete", access: smb2.GenericRead},
		{name: "parent open for delete", access: smb2.GenericRead | smb2.Delete, status: smb2.StatusSharingViolation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := memfs.New()
			if err := m.Mkdir("d", 0o777); err != nil {
				t.Fatal(err)
			}
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
			c := connect(t, addr)
			c.mustOpen(modReq("d", func(r *smb2.CreateRequest) { r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, tt.access }))
			f := c.mustOpen(createReq(`d\f`))
			want(t, c.setInfo(f, smb2.InfoFile, smb2.FileRenameInformation, renameInfo(`d\g`, false)), tt.status)
		})
	}
}

// roMetaFS refuses metadata on read-only files, like Linux user xattrs.
type roMetaFS struct{ *memfs.FS }

func (r roMetaFS) SetAttributes(name string, attrs uint32) error {
	if fi, err := r.Stat(name); err == nil && fi.Mode.Perm()&0o200 == 0 {
		return fs.ErrPermission
	}
	return r.FS.SetAttributes(name, attrs)
}

func TestDosAttributes(t *testing.T) {
	m := memfs.New()
	seed(t, m, "hidden", "x")
	if err := m.SetAttributes("hidden", smb2.FileAttributeHidden|smb2.FileAttributeArchive); err != nil {
		t.Fatal(err)
	}
	if err := m.Mkdir("d", 0o777); err != nil {
		t.Fatal(err)
	}
	if err := m.SetAttributes("d", smb2.FileAttributeSparseFile); err != nil {
		t.Fatal(err)
	}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = roMetaFS{m} })
	c := connect(t, addr)
	basic := func(a uint32) []byte { return (&smb2.FileBasicInfo{FileAttributes: a}).Encode() }
	attrs := func(fid smb2.FileID) uint32 {
		h, resp := c.queryInfo(fid, smb2.InfoFile, smb2.FileBasicInformation, 100)
		want(t, h.Status, 0)
		br, _ := smb2.DecodeBufferResponse(resp)
		bi, err := smb2.DecodeFileBasicInfo(br.Buffer)
		if err != nil {
			t.Fatal(err)
		}
		return bi.FileAttributes
	}
	dir := c.mustOpen(modReq("d", func(r *smb2.CreateRequest) {
		r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, smb2.GenericAll
	}))
	overwrite := func(a uint32) func(*smb2.CreateRequest) {
		return func(r *smb2.CreateRequest) { r.CreateDisposition, r.FileAttributes = smb2.FileOverwrite, a }
	}
	tests := []struct {
		name   string
		run    func() smb2.Status
		status smb2.Status
		attrs  func() uint32
		expect uint32
	}{
		{name: "temporary directory", run: func() smb2.Status {
			return c.setInfo(dir, smb2.InfoFile, smb2.FileBasicInformation, basic(smb2.FileAttributeTemporary))
		}, status: smb2.StatusInvalidParameter},
		{name: "read-only directory keeps its other bits", run: func() smb2.Status {
			return c.setInfo(dir, smb2.InfoFile, smb2.FileBasicInformation, basic(smb2.FileAttributeReadonly|smb2.FileAttributeHidden))
		}, attrs: func() uint32 { return attrs(dir) },
			expect: smb2.FileAttributeDirectory | smb2.FileAttributeReadonly | smb2.FileAttributeHidden | smb2.FileAttributeSparseFile},
		{name: "overwrite dropping hidden", run: func() smb2.Status {
			st, _ := c.open(modReq("hidden", overwrite(0)))
			return st
		}, status: smb2.StatusAccessDenied},
		{name: "overwrite keeping hidden", run: func() smb2.Status {
			st, cr := c.open(modReq("hidden", overwrite(smb2.FileAttributeHidden)))
			if st == 0 {
				want(t, c.closeFile(cr.FileID), 0)
			}
			return st
		}},
		{name: "new read-only hidden file", run: func() smb2.Status {
			st, cr := c.open(modReq("newro", func(r *smb2.CreateRequest) {
				r.FileAttributes = smb2.FileAttributeReadonly | smb2.FileAttributeHidden
			}))
			if st == 0 {
				want(t, c.closeFile(cr.FileID), 0)
			}
			return st
		}, attrs: func() uint32 {
			fid := c.mustOpen(oplockReq("newro", 0, smb2.FileReadAttributes))
			defer func() { want(t, c.closeFile(fid), 0) }()
			return attrs(fid)
		}, expect: smb2.FileAttributeReadonly | smb2.FileAttributeHidden | smb2.FileAttributeArchive},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want(t, tt.run(), tt.status)
			if tt.attrs != nil {
				if got := tt.attrs(); got != tt.expect {
					t.Fatalf("attributes %#x, want %#x", got, tt.expect)
				}
			}
		})
	}
}
