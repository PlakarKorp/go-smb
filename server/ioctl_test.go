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
	"net"
	"slices"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func resumeKey(t *testing.T, c *client, fid smb2.FileID) [24]byte {
	t.Helper()
	h, resp := c.ioctl(fid, smb2.FSCTLSrvRequestResumeKey, nil, 64)
	want(t, h.Status, 0)
	ir, err := smb2.DecodeIoctlResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	var k [24]byte
	copy(k[:], ir.Output)
	return k
}

func ranges(off, n uint64) []byte { return le.AppendUint64(le.AppendUint64(nil, off), n) }

func TestIoctl(t *testing.T) {
	m := memfs.New()
	seed(t, m, "src", "0123456789abcdef")
	seed(t, m, "dst", "")
	seed(t, m, "full", "data")
	if err := m.Symlink(`/abs/target`, "abs"); err != nil {
		t.Fatal(err)
	}
	efs := &errFS{FS: m, fail: map[string]error{}}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = streamErrFS{efs} })
	c := connect(t, addr)
	src := c.mustOpen(createReq("src"))
	dst := c.mustOpen(createReq("dst"))
	ro := c.mustOpen(oplockReq("src", 0, smb2.FileReadData))
	wo := c.mustOpen(oplockReq("dst", 0, smb2.FileWriteData))
	full := c.mustOpen(createReq("full"))
	dir := c.mustOpen(dirReq(""))
	abs := c.mustOpen(modReq("abs", func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileOpenReparsePoint }))
	empty := c.mustOpen(createReq("new-link"))
	stream := c.mustOpen(createReq("src:s"))
	key := resumeKey(t, c, src)
	other := connect(t, addr)
	locked := other.mustOpen(createReq("src"))
	chunk := func(k [24]byte, chunks ...smb2.Chunk) []byte {
		return (&smb2.CopychunkRequest{SourceKey: k, Chunks: chunks}).Encode()
	}
	many := make([]smb2.Chunk, 257)
	for i := range many {
		many[i] = smb2.Chunk{Length: 1}
	}
	badKey := key
	badKey[0] ^= 1
	vni := func(mod func(v *smb2.ValidateNegotiateInfo)) []byte {
		r := c.negReq()
		v := &smb2.ValidateNegotiateInfo{Capabilities: r.Capabilities, GUID: c.guid, SecurityMode: r.SecurityMode, Dialects: r.Dialects}
		if mod != nil {
			mod(v)
		}
		return v.EncodeRequest()
	}
	symlink := func(target string) []byte {
		return (&smb2.SymlinkReparse{SubstituteName: target, PrintName: target, Relative: true}).Encode()
	}
	anyID := smb2.AnyFileID
	tests := []struct {
		name   string
		fid    smb2.FileID
		code   uint32
		in     []byte
		max    uint32
		fail   string
		status smb2.Status
	}{
		{name: "validate negotiate", fid: anyID, code: smb2.FSCTLValidateNegotiateInfo, in: vni(nil), max: 64},
		{name: "validate negotiate malformed", fid: anyID, code: smb2.FSCTLValidateNegotiateInfo, in: []byte{1}, max: 64,
			status: smb2.StatusInvalidParameter},
		{name: "network interfaces", fid: anyID, code: smb2.FSCTLQueryNetworkInterfaceInfo, max: 4096},
		{name: "network interfaces on a file", fid: src, code: smb2.FSCTLQueryNetworkInterfaceInfo, max: 4096, status: smb2.StatusInvalidParameter},
		{name: "dfs referral", fid: anyID, code: smb2.FSCTLDfsGetReferrals, in: smb2.EncodeDFSReferralRequest(`\x\data`), max: 4096,
			status: smb2.StatusFsDriverRequired},
		{name: "pipe wait", fid: anyID, code: smb2.FSCTLPipeWait, max: 64},
		{name: "unknown file", fid: smb2.FileID{9}, code: smb2.FSCTLSetSparse, max: 64, status: smb2.StatusFileClosed},
		{name: "unknown code", fid: src, code: 0x12345678, max: 64, status: smb2.StatusInvalidDeviceRequest},
		{name: "output buffer too small", fid: src, code: smb2.FSCTLSrvRequestResumeKey, max: 4, status: smb2.StatusBufferTooSmall},
		{name: "copychunk", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(key, smb2.Chunk{SourceOffset: 2, TargetOffset: 0, Length: 4}), max: 64},
		{name: "copychunk read access", fid: wo, code: smb2.FSCTLSrvCopychunk, in: chunk(key, smb2.Chunk{Length: 1}), max: 64,
			status: smb2.StatusAccessDenied},
		{name: "copychunk malformed", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: []byte{1}, max: 64, status: smb2.StatusInvalidParameter},
		{name: "copychunk empty chunk", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(key, smb2.Chunk{}), max: 64,
			status: smb2.StatusInvalidParameter},
		{name: "copychunk too many chunks", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(key, many...), max: 64,
			status: smb2.StatusInvalidParameter},
		{name: "copychunk source offset past MaxInt64", fid: dst, code: smb2.FSCTLSrvCopychunkWrite,
			in: chunk(key, smb2.Chunk{SourceOffset: math.MaxInt64, Length: 2}), max: 64, status: smb2.StatusInvalidParameter},
		{name: "copychunk target offset past MaxInt64", fid: dst, code: smb2.FSCTLSrvCopychunkWrite,
			in: chunk(key, smb2.Chunk{TargetOffset: math.MaxUint64, Length: 1}), max: 64, status: smb2.StatusInvalidParameter},
		{name: "copychunk unknown source", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(badKey, smb2.Chunk{Length: 1}), max: 64,
			status: smb2.StatusObjectNameNotFound},
		{name: "copychunk source without read", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(resumeKey(t, c, wo), smb2.Chunk{Length: 1}),
			max: 64, status: smb2.StatusAccessDenied},
		{name: "copychunk from a directory", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(resumeKey(t, c, dir), smb2.Chunk{Length: 1}),
			max: 64, status: smb2.StatusObjectNameNotFound},
		{name: "copychunk into a directory", fid: dir, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(key, smb2.Chunk{Length: 1}), max: 64,
			status: smb2.StatusInvalidDeviceRequest},
		{name: "copychunk past source end", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(key, smb2.Chunk{SourceOffset: 10, Length: 100}),
			max: 64, status: smb2.StatusInvalidViewSize},
		{name: "copychunk read fails", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(key, smb2.Chunk{Length: 1}), max: 64, fail: "read",
			status: smb2.StatusAccessDenied},
		{name: "copychunk write fails", fid: dst, code: smb2.FSCTLSrvCopychunkWrite, in: chunk(key, smb2.Chunk{Length: 1}), max: 64, fail: "write",
			status: smb2.StatusAccessDenied},
		{name: "get reparse", fid: abs, code: smb2.FSCTLGetReparsePoint, max: 4096},
		{name: "get reparse of a file", fid: src, code: smb2.FSCTLGetReparsePoint, max: 4096, status: smb2.StatusNotAReparsePoint},
		{name: "get reparse stat fails", fid: abs, code: smb2.FSCTLGetReparsePoint, max: 4096, fail: "stat:abs", status: smb2.StatusAccessDenied},
		{name: "set reparse malformed", fid: empty, code: smb2.FSCTLSetReparsePoint, in: []byte{0xc, 0, 0, 0xa0, 1}, max: 64,
			status: smb2.StatusInvalidParameter},
		{name: "set reparse other tag", fid: empty, code: smb2.FSCTLSetReparsePoint, in: []byte{1, 0, 0, 0x80, 0, 0, 0, 0}, max: 64,
			status: smb2.StatusIOReparseTagNotHandled},
		{name: "set reparse absolute", fid: empty, code: smb2.FSCTLSetReparsePoint, in: symlink(`\??\C:\x`), max: 64, status: smb2.StatusAccessDenied},
		{name: "set reparse without access", fid: ro, code: smb2.FSCTLSetReparsePoint, in: symlink("x"), max: 64, status: smb2.StatusAccessDenied},
		{name: "set reparse on data", fid: full, code: smb2.FSCTLSetReparsePoint, in: symlink("x"), max: 64, status: smb2.StatusDirectoryNotEmpty},
		{name: "set reparse on a directory", fid: c.mustOpen(modReq("rdir", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, smb2.GenericAll
		})), code: smb2.FSCTLSetReparsePoint, in: symlink("x"), max: 64, status: smb2.StatusInvalidParameter},
		{name: "set reparse on a stream", fid: stream, code: smb2.FSCTLSetReparsePoint, in: symlink("x"), max: 64, status: smb2.StatusInvalidParameter},
		{name: "set reparse stat fails", fid: empty, code: smb2.FSCTLSetReparsePoint, in: symlink("x"), max: 64, fail: "fstat",
			status: smb2.StatusAccessDenied},
		{name: "set reparse remove fails", fid: empty, code: smb2.FSCTLSetReparsePoint, in: symlink("x"), max: 64, fail: "remove",
			status: smb2.StatusAccessDenied},
		{name: "set reparse", fid: c.mustOpen(createReq("good-link")), code: smb2.FSCTLSetReparsePoint, in: symlink(`sub\target`), max: 64},
		{name: "delete reparse", fid: abs, code: smb2.FSCTLDeleteReparsePoint, max: 64, status: smb2.StatusNotSupported},
		{name: "set sparse", fid: src, code: smb2.FSCTLSetSparse, max: 64},
		{name: "trim", fid: src, code: smb2.FSCTLFileLevelTrim, max: 64},
		{name: "zero data", fid: full, code: smb2.FSCTLSetZeroData, in: ranges(1, 3), max: 64},
		{name: "zero data short", fid: full, code: smb2.FSCTLSetZeroData, in: []byte{1}, max: 64, status: smb2.StatusInvalidParameter},
		{name: "zero data on a directory", fid: dir, code: smb2.FSCTLSetZeroData, in: ranges(0, 1), max: 64, status: smb2.StatusInvalidDeviceRequest},
		{name: "zero data without write", fid: ro, code: smb2.FSCTLSetZeroData, in: ranges(0, 1), max: 64, status: smb2.StatusAccessDenied},
		{name: "zero data inverted", fid: full, code: smb2.FSCTLSetZeroData, in: ranges(5, 1), max: 64, status: smb2.StatusInvalidParameter},
		{name: "zero data stat fails", fid: full, code: smb2.FSCTLSetZeroData, in: ranges(0, 1), max: 64, fail: "fstat", status: smb2.StatusAccessDenied},
		{name: "zero data write fails", fid: full, code: smb2.FSCTLSetZeroData, in: ranges(0, 2), max: 64, fail: "write", status: smb2.StatusAccessDenied},
		{name: "allocated ranges", fid: src, code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, math.MaxInt64), max: 64},
		{name: "allocated ranges short", fid: src, code: smb2.FSCTLQueryAllocatedRanges, in: []byte{1}, max: 64, status: smb2.StatusInvalidParameter},
		{name: "allocated ranges too small", fid: src, code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 4), max: 8, status: smb2.StatusBufferTooSmall},
		{name: "allocated ranges stat fails", fid: src, code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 4), max: 64, fail: "fstat",
			status: smb2.StatusAccessDenied},
		{name: "snapshots none", fid: src, code: smb2.FSCTLSrvEnumerateSnapshots, max: 64},
		{name: "get compression", fid: src, code: smb2.FSCTLGetCompression, max: 64},
		{name: "set compression off", fid: src, code: smb2.FSCTLSetCompression, in: []byte{0, 0}, max: 64},
		{name: "set compression on", fid: src, code: smb2.FSCTLSetCompression, in: []byte{1, 0}, max: 64, status: smb2.StatusNotSupported},
		{name: "object id", fid: src, code: smb2.FSCTLCreateOrGetObjectID, max: 64},
		{name: "object id stat fails", fid: src, code: smb2.FSCTLGetObjectID, max: 64, fail: "fstat", status: smb2.StatusAccessDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.fail != "" {
				defer efs.set(tt.fail, fs.ErrPermission)()
			}
			h, _ := c.ioctl(tt.fid, tt.code, tt.in, tt.max)
			want(t, h.Status, tt.status)
		})
	}
	t.Run("copychunk lock conflict", func(t *testing.T) {
		want(t, other.status(smb2.Lock, lockReq(locked, smb2.LockElement{Length: 4, Flags: smb2.LockFlagExclusive | smb2.LockFlagFailImmediately})), 0)
		h, _ := c.ioctl(dst, smb2.FSCTLSrvCopychunk, chunk(key, smb2.Chunk{Length: 2}), 64)
		want(t, h.Status, smb2.StatusFileLockConflict)
	})
	t.Run("copychunk over the limits", func(t *testing.T) {
		h, _ := c.ioctl(dst, smb2.FSCTLSrvCopychunk, chunk(key, smb2.Chunk{Length: 2 << 20}), 64)
		want(t, h.Status, smb2.StatusInvalidParameter)
	})
	t.Run("copychunk source closed", func(t *testing.T) {
		k := resumeKey(t, c, ro)
		want(t, c.closeFile(ro), 0)
		h, _ := c.ioctl(dst, smb2.FSCTLSrvCopychunkWrite, chunk(k, smb2.Chunk{Length: 1}), 64)
		want(t, h.Status, smb2.StatusObjectNameNotFound)
	})
	t.Run("validate negotiate mismatch drops the connection", func(t *testing.T) {
		v := connect(t, addr)
		v.write(v.build(smb2.Ioctl, (&smb2.IoctlRequest{CtlCode: smb2.FSCTLValidateNegotiateInfo, FileID: anyID, MaxOutputResponse: 64,
			Flags: smb2.IoctlIsFSCTL, Input: vni(func(v *smb2.ValidateNegotiateInfo) { v.Dialects = v.Dialects[:1] })}).Encode()))
		v.closed()
	})
	t.Run("rejected", func(t *testing.T) {
		want(t, c.status(smb2.Ioctl, []byte{57, 0}), smb2.StatusInvalidParameter)
		want(t, c.status(smb2.Ioctl, (&smb2.IoctlRequest{CtlCode: smb2.FSCTLSetSparse, FileID: src, MaxOutputResponse: 64}).Encode()),
			smb2.StatusNotSupported)
		h, _ := c.ioctl(src, smb2.FSCTLSetSparse, nil, 16<<20)
		want(t, h.Status, smb2.StatusInvalidParameter)
	})
}

func TestIoctlOnBackends(t *testing.T) {
	rich := newRichFS()
	seed(t, rich, "f", "x")
	rich.snaps = []time.Time{time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)}
	tests := []struct {
		name   string
		fs     vfs.FS
		code   uint32
		in     []byte
		status smb2.Status
	}{
		{name: "snapshots", fs: rich, code: smb2.FSCTLSrvEnumerateSnapshots},
		{name: "snapshots fail", fs: &richFS{FS: newSeeded(t), sd: map[string][]byte{}, fail: fs.ErrPermission}, code: smb2.FSCTLSrvEnumerateSnapshots,
			status: smb2.StatusAccessDenied},
		{name: "no symlink support, get", fs: &errFS{FS: newSeeded(t)}, code: smb2.FSCTLGetReparsePoint, status: smb2.StatusNotAReparsePoint},
		{name: "no symlink support, set", fs: &errFS{FS: newSeeded(t)}, code: smb2.FSCTLSetReparsePoint,
			in: (&smb2.SymlinkReparse{SubstituteName: "x", PrintName: "x", Relative: true}).Encode(), status: smb2.StatusNotSupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = tt.fs })
			c := connect(t, addr)
			h, _ := c.ioctl(c.mustOpen(createReq("f")), tt.code, tt.in, 4096)
			want(t, h.Status, tt.status)
		})
	}
	t.Run("configured interfaces", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) {
			s.Interfaces = []smb2.NetworkInterface{{IfIndex: 3, Family: 23, IP: net.ParseIP("::1"), LinkSpeed: 1}}
		})
		c := connect(t, addr)
		h, resp := c.ioctl(smb2.AnyFileID, smb2.FSCTLQueryNetworkInterfaceInfo, nil, 4096)
		want(t, h.Status, 0)
		ir, _ := smb2.DecodeIoctlResponse(resp)
		ifs, err := smb2.DecodeInterfaces(ir.Output)
		if err != nil || len(ifs) != 1 || ifs[0].IfIndex != 3 {
			t.Fatalf("interfaces %v %+v", err, ifs)
		}
	})
}

// MS-SMB2 3.3.5.15.6.2: a copychunk over the server's limits fails with
// STATUS_INVALID_PARAMETER and an SRV_COPYCHUNK_RESPONSE holding them.
func TestCopychunkLimitsResponse(t *testing.T) {
	m := memfs.New()
	seed(t, m, "src", "data")
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := connect(t, addr)
	key := resumeKey(t, c, c.mustOpen(createReq("src")))
	dst := c.mustOpen(createReq("dst"))
	for _, code := range []uint32{smb2.FSCTLSrvCopychunk, smb2.FSCTLSrvCopychunkWrite} {
		h, resp := c.ioctl(dst, code, (&smb2.CopychunkRequest{SourceKey: key, Chunks: []smb2.Chunk{{Length: 2 << 20}}}).Encode(), 64)
		want(t, h.Status, smb2.StatusInvalidParameter)
		ir, err := smb2.DecodeIoctlResponse(resp)
		if err != nil {
			t.Fatalf("code %#x: %v", code, err)
		}
		cr, err := smb2.DecodeCopychunkResponse(ir.Output)
		if err != nil || cr.ChunksWritten != 256 || cr.ChunkBytesWritten != 1<<20 || cr.TotalBytesWritten != 16<<20 {
			t.Fatalf("code %#x: limits %v %+v", code, err, cr)
		}
	}
}

func TestCopychunkPartial(t *testing.T) {
	m := memfs.New()
	seed(t, m, "src", "0123456789")
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := connect(t, addr)
	key := resumeKey(t, c, c.mustOpen(createReq("src")))
	dst := c.mustOpen(createReq("dst"))
	chunk := func(k [24]byte, chunks ...smb2.Chunk) []byte {
		return (&smb2.CopychunkRequest{SourceKey: k, Chunks: chunks}).Encode()
	}
	t.Run("output buffer too small", func(t *testing.T) {
		h, _ := c.ioctl(dst, smb2.FSCTLSrvCopychunk, chunk(key, smb2.Chunk{Length: 4}), 11)
		want(t, h.Status, smb2.StatusInvalidParameter)
	})
	t.Run("second chunk past the source end", func(t *testing.T) {
		h, resp := c.ioctl(dst, smb2.FSCTLSrvCopychunk, chunk(key, smb2.Chunk{Length: 4}, smb2.Chunk{SourceOffset: 4, TargetOffset: 4, Length: 8}), 64)
		want(t, h.Status, smb2.StatusInvalidViewSize)
		ir, err := smb2.DecodeIoctlResponse(resp)
		if err != nil {
			t.Fatal(err)
		}
		cr, err := smb2.DecodeCopychunkResponse(ir.Output)
		if err != nil || cr.ChunksWritten != 1 || cr.ChunkBytesWritten != 0 || cr.TotalBytesWritten != 4 {
			t.Fatalf("response %v %+v", err, cr)
		}
	})
}

// holeErrFS serves files whose hole operations fail with err.
type holeErrFS struct {
	*memfs.FS
	err error
}

type holeErrFile struct {
	vfs.File
	err error
}

func (h holeErrFile) PunchHole(int64, int64) error                      { return h.err }
func (h holeErrFile) AllocatedRanges(int64, int64) ([]vfs.Range, error) { return nil, h.err }

func (h holeErrFS) OpenFile(name string, flag int, perm fsMode) (vfs.File, error) {
	f, err := h.FS.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	return holeErrFile{f, h.err}, nil
}

func TestSparse(t *testing.T) {
	type step struct {
		name   string
		code   uint32
		in     []byte
		max    uint32
		status smb2.Status
		ranges []smb2.Range // checked when non-nil
		sparse int          // 1 set, -1 clear, 0 unchecked
	}
	ioctls := func(t *testing.T, c *client, fid smb2.FileID, steps []step) {
		t.Helper()
		for _, s := range steps {
			h, resp := c.ioctl(fid, s.code, s.in, s.max)
			want(t, h.Status, s.status)
			if s.ranges != nil {
				ir, err := smb2.DecodeIoctlResponse(resp)
				if err != nil {
					t.Fatal(err)
				}
				rs, err := smb2.DecodeRanges(ir.Output)
				if err != nil || !slices.Equal(rs, s.ranges) {
					t.Fatalf("%s: ranges %v %v, want %v", s.name, err, rs, s.ranges)
				}
			}
			if s.sparse != 0 {
				h, resp := c.queryInfo(fid, smb2.InfoFile, smb2.FileBasicInformation, 100)
				want(t, h.Status, 0)
				br, _ := smb2.DecodeBufferResponse(resp)
				bi, _ := smb2.DecodeFileBasicInfo(br.Buffer)
				if got := bi.FileAttributes&smb2.FileAttributeSparseFile != 0; got != (s.sparse > 0) {
					t.Fatalf("%s: attributes %#x", s.name, bi.FileAttributes)
				}
			}
		}
	}
	set, clr := []byte{1}, []byte{0}
	t.Run("memfs", func(t *testing.T) {
		m := memfs.New()
		_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
		c := connect(t, addr)
		f := c.mustOpen(createReq("f"))
		want(t, c.writeAt(f, 0, make([]byte, 8192)), 0)
		want(t, c.writeAt(f, 1<<20, []byte("x")), 0)
		ioctls(t, c, f, []step{
			{name: "not sparse: one range", code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 2<<20), max: 64,
				ranges: []smb2.Range{{Offset: 0, Length: 1<<20 + 1}}, sparse: -1},
			{name: "set", code: smb2.FSCTLSetSparse, in: set, sparse: 1},
			{name: "the gap is a hole", code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 2<<20), max: 64,
				ranges: []smb2.Range{{Offset: 0, Length: 8192}, {Offset: 1 << 20, Length: 1}}},
			{name: "truncated", code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 2<<20), max: 31, status: smb2.StatusBufferOverflow,
				ranges: []smb2.Range{{Offset: 0, Length: 8192}}},
			{name: "too small", code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 2<<20), max: 15, status: smb2.StatusBufferTooSmall},
			{name: "wrapping", code: smb2.FSCTLQueryAllocatedRanges, in: ranges(512, math.MaxUint64), max: 64, status: smb2.StatusInvalidParameter},
			{name: "punch", code: smb2.FSCTLSetZeroData, in: ranges(4096, 8192)},
			{name: "punched", code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 8192), max: 64, ranges: []smb2.Range{{Offset: 0, Length: 4096}}},
			{name: "set again without a buffer", code: smb2.FSCTLSetSparse, sparse: 1},
			{name: "clear", code: smb2.FSCTLSetSparse, in: clr, sparse: -1},
			{name: "clear again", code: smb2.FSCTLSetSparse, in: clr, sparse: -1},
			{name: "cleared: one range", code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 8192), max: 64,
				ranges: []smb2.Range{{Offset: 0, Length: 8192}}},
		})
		dir := c.mustOpen(modReq("d", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, smb2.GenericAll
		}))
		ioctls(t, c, dir, []step{{name: "directory", code: smb2.FSCTLSetSparse, in: set, status: smb2.StatusInvalidParameter}})
		ioctls(t, c, c.mustOpen(oplockReq("f", 0, smb2.GenericRead)), []step{
			{name: "without write access", code: smb2.FSCTLSetSparse, in: set, status: smb2.StatusAccessDenied}})
		stream := c.mustOpen(createReq("f:s"))
		want(t, c.writeAt(stream, 0, []byte("ab")), 0)
		ioctls(t, c, stream, []step{
			{name: "stream", code: smb2.FSCTLSetSparse, in: set},
			{name: "zero data of a stream", code: smb2.FSCTLSetZeroData, in: ranges(0, 1)},
		})
	})
	t.Run("backends", func(t *testing.T) {
		boom := &richFS{FS: newSeeded(t), sd: map[string][]byte{}, fail: fs.ErrPermission}
		holes := holeErrFS{FS: newSeeded(t), err: fs.ErrPermission}
		unsupported := holeErrFS{FS: newSeeded(t), err: vfs.ErrNotSupported}
		for _, tt := range []struct {
			name  string
			fs    vfs.FS
			steps []step
		}{
			{"no attributes", &errFS{FS: newSeeded(t)}, []step{{name: "set is a no-op", code: smb2.FSCTLSetSparse, in: set}}},
			{"attributes fail", boom, []step{{name: "set", code: smb2.FSCTLSetSparse, in: set, status: smb2.StatusAccessDenied}}},
			{"hole operations fail", holes, []step{
				{name: "set", code: smb2.FSCTLSetSparse, in: set},
				{name: "punch", code: smb2.FSCTLSetZeroData, in: ranges(0, 1), status: smb2.StatusAccessDenied},
				{name: "ranges", code: smb2.FSCTLQueryAllocatedRanges, in: ranges(0, 1), max: 64, status: smb2.StatusAccessDenied},
			}},
			{"no holes", unsupported, []step{
				{name: "set", code: smb2.FSCTLSetSparse, in: set},
				{name: "zeros written instead", code: smb2.FSCTLSetZeroData, in: ranges(0, 1)},
			}},
		} {
			t.Run(tt.name, func(t *testing.T) {
				_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = tt.fs })
				c := connect(t, addr)
				ioctls(t, c, c.mustOpen(createReq("f")), tt.steps)
			})
		}
	})
}

// Linux clients make FIFOs, sockets and symlinks as NFS reparse points.
// Device nodes are refused.
func TestNFSReparse(t *testing.T) {
	m := memfs.New()
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := connect(t, addr)
	nfs := func(typ uint64, data []byte) []byte { return (&smb2.NFSReparse{Type: typ, Data: data}).Encode() }
	for _, tt := range []struct {
		name   string
		in     []byte
		mode   fs.FileMode
		status smb2.Status
	}{
		{name: "fifo", in: nfs(smb2.NFSSpecFileFIFO, nil), mode: fs.ModeNamedPipe},
		{name: "socket", in: nfs(smb2.NFSSpecFileSock, nil), mode: fs.ModeSocket},
		{name: "symlink", in: nfs(smb2.NFSSpecFileLnk, smb2.EncodeUTF16("a/b")), mode: fs.ModeSymlink},
		{name: "absolute symlink", in: nfs(smb2.NFSSpecFileLnk, smb2.EncodeUTF16(`C:\x`)), status: smb2.StatusAccessDenied},
		{name: "char device", in: nfs(smb2.NFSSpecFileChr, make([]byte, 8)), status: smb2.StatusAccessDenied},
		{name: "block device", in: nfs(smb2.NFSSpecFileBlk, make([]byte, 8)), status: smb2.StatusAccessDenied},
		{name: "unknown type", in: nfs(7, nil), status: smb2.StatusInvalidParameter},
		{name: "malformed", in: []byte{0x14, 0, 0, 0x80, 4, 0, 0, 0, 1, 2, 3, 4}, status: smb2.StatusInvalidParameter},
		{name: "short", in: []byte{0x14, 0}, status: smb2.StatusInvalidParameter},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name := "n-" + tt.name
			r := createReq(name)
			r.CreateDisposition = smb2.FileCreate
			fid := c.mustOpen(r)
			h, _ := c.ioctl(fid, smb2.FSCTLSetReparsePoint, tt.in, 64)
			want(t, h.Status, tt.status)
			want(t, c.closeFile(fid), 0)
			fi, err := m.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode.Type() != tt.mode {
				t.Fatalf("mode %v", fi.Mode)
			}
		})
	}
	t.Run("get", func(t *testing.T) {
		for name, typ := range map[string]uint64{"n-fifo": smb2.NFSSpecFileFIFO, "n-socket": smb2.NFSSpecFileSock} {
			r := createReq(name)
			r.CreateDisposition, r.CreateOptions, r.DesiredAccess = smb2.FileOpen, smb2.FileOpenReparsePoint, smb2.FileReadAttributes
			fid := c.mustOpen(r)
			h, resp := c.ioctl(fid, smb2.FSCTLGetReparsePoint, nil, 4096)
			want(t, h.Status, 0)
			ir, err := smb2.DecodeIoctlResponse(resp)
			if err != nil {
				t.Fatal(err)
			}
			if rp, err := smb2.DecodeNFSReparse(ir.Output); err != nil || rp.Type != typ || len(rp.Data) != 0 {
				t.Fatalf("%s: %+v %v", name, rp, err)
			}
			want(t, c.closeFile(fid), 0)
		}
	})
	t.Run("plain open", func(t *testing.T) {
		r := createReq("n-fifo")
		r.CreateDisposition = smb2.FileOpen
		st, _ := c.open(r)
		want(t, st, smb2.StatusIOReparseTagNotHandled)
	})
	t.Run("no mknod support", func(t *testing.T) {
		_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = &errFS{FS: memfs.New()} })
		c := connect(t, addr)
		h, _ := c.ioctl(c.mustOpen(createReq("f")), smb2.FSCTLSetReparsePoint, nfs(smb2.NFSSpecFileFIFO, nil), 64)
		want(t, h.Status, smb2.StatusNotSupported)
	})
}
