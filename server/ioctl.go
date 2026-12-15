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
	"errors"
	"io"
	"io/fs"
	"math"
	"net"
	"strings"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
)

const (
	copychunkMaxChunks = 256
	copychunkMaxChunk  = 1 << 20
	copychunkMaxTotal  = 16 << 20
)

func (c *conn) ioctl(r *request) reply {
	req, err := smb2.DecodeIoctlRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	if req.Flags&smb2.IoctlIsFSCTL == 0 {
		return fail(smb2.StatusNotSupported)
	}
	if req.MaxOutputResponse > maxIO || !c.chargeOK(r.hdr, max(uint32(len(req.Input)), req.MaxOutputResponse)) {
		return fail(smb2.StatusInvalidParameter)
	}
	out, st := c.fsctl(r, req)
	if st != 0 && st != smb2.StatusBufferOverflow {
		if out != nil && (req.CtlCode == smb2.FSCTLSrvCopychunk || req.CtlCode == smb2.FSCTLSrvCopychunkWrite) {
			return reply{status: st, body: (&smb2.IoctlResponse{CtlCode: req.CtlCode, FileID: req.FileID, Output: out}).Encode()}
		}
		return fail(st)
	}
	if uint32(len(out)) > req.MaxOutputResponse {
		if req.CtlCode != smb2.FSCTLPipeTransceive {
			return fail(smb2.StatusBufferTooSmall)
		}
	}
	return reply{status: st, body: (&smb2.IoctlResponse{CtlCode: req.CtlCode, FileID: req.FileID, Output: out}).Encode()}
}

func (c *conn) fsctl(r *request, req *smb2.IoctlRequest) ([]byte, smb2.Status) {
	switch req.CtlCode {
	case smb2.FSCTLValidateNegotiateInfo:
		return c.validateNegotiate(req.Input)
	case smb2.FSCTLQueryNetworkInterfaceInfo:
		if req.FileID != smb2.AnyFileID {
			return nil, smb2.StatusInvalidParameter
		}
		return c.interfaces(), 0
	case smb2.FSCTLDfsGetReferrals, smb2.FSCTLDfsGetReferralsEx:
		return c.referral(req.CtlCode, req.Input)
	case smb2.FSCTLPipeWait:
		return nil, 0
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return nil, st
	}
	if o.pipe != nil {
		if req.CtlCode == smb2.FSCTLPipeTransceive {
			return o.pipe.transceive(req.Input, req.MaxOutputResponse)
		}
		if req.CtlCode == smb2.FSCTLPipePeek {
			return o.pipe.peek(), 0
		}
		return nil, smb2.StatusInvalidDeviceRequest
	}
	switch req.CtlCode {
	case smb2.FSCTLSrvRequestResumeKey:
		out := append(o.fid[:0:0], o.fid[:]...)
		out = le.AppendUint64(out, o.id)
		return append(le.AppendUint32(out, 0), 0, 0, 0, 0), 0
	case smb2.FSCTLSrvCopychunk, smb2.FSCTLSrvCopychunkWrite:
		return c.copychunk(r, o, req)
	case smb2.FSCTLGetReparsePoint:
		return getReparse(o)
	case smb2.FSCTLSetReparsePoint:
		return nil, c.setReparse(o, req.Input)
	case smb2.FSCTLDeleteReparsePoint:
		return nil, smb2.StatusNotSupported
	case smb2.FSCTLSetSparse:
		return nil, setSparse(o, req.Input)
	case smb2.FSCTLFileLevelTrim:
		return nil, 0
	case smb2.FSCTLSetZeroData:
		return nil, c.zeroData(o, req.Input)
	case smb2.FSCTLQueryAllocatedRanges:
		return allocatedRanges(o, req.Input, req.MaxOutputResponse)
	case smb2.FSCTLSrvEnumerateSnapshots:
		return snapshots(o, req.MaxOutputResponse)
	case smb2.FSCTLGetCompression:
		return []byte{0, 0}, 0
	case smb2.FSCTLSetCompression:
		if len(req.Input) >= 2 && le.Uint16(req.Input) == 0 {
			return nil, 0
		}
		return nil, smb2.StatusNotSupported
	case smb2.FSCTLGetObjectID, smb2.FSCTLCreateOrGetObjectID:
		fi, err := o.stat()
		if err != nil {
			return nil, statusOf(err)
		}
		out := le.AppendUint64(nil, fileIndex(fi, o.name))
		out = le.AppendUint64(out, volumeID(o.tree.share))
		return append(out, make([]byte, 48)...), 0
	}
	return nil, smb2.StatusInvalidDeviceRequest
}

// validateNegotiate answers FSCTL_VALIDATE_NEGOTIATE_INFO, MS-SMB2
// 3.3.5.15.12; a mismatch means tampering, and the connection is dropped.
func (c *conn) validateNegotiate(in []byte) ([]byte, smb2.Status) {
	v, err := smb2.DecodeValidateNegotiateRequest(in)
	if err != nil {
		return nil, smb2.StatusInvalidParameter
	}
	c.mu.Lock()
	match := v.Capabilities == c.clientCaps && v.GUID == c.clientGUID && v.SecurityMode == c.clientMode &&
		len(v.Dialects) == len(c.clientDialects)
	for i := range v.Dialects {
		match = match && v.Dialects[i] == c.clientDialects[i]
	}
	resp := &smb2.ValidateNegotiateInfo{Capabilities: c.capabilities, GUID: c.srv.GUID, SecurityMode: c.serverMode,
		Dialects: []smb2.Dialect{c.dialect}}
	c.mu.Unlock()
	if !match {
		c.close()
		return nil, smb2.StatusAccessDenied
	}
	return resp.EncodeResponse(), 0
}

func (c *conn) interfaces() []byte {
	ifs := c.srv.Interfaces
	if len(ifs) == 0 {
		if a, ok := c.nc.LocalAddr().(*net.TCPAddr); ok {
			n := smb2.NetworkInterface{IfIndex: 1, LinkSpeed: 10_000_000_000}
			if ip4 := a.IP.To4(); ip4 != nil {
				n.Family, n.IP = 2, ip4
			} else {
				n.Family, n.IP = 23, a.IP.To16()
			}
			ifs = []smb2.NetworkInterface{n}
		}
	}
	return smb2.EncodeInterfaces(ifs)
}

func (c *conn) copychunk(r *request, dst *open, req *smb2.IoctlRequest) ([]byte, smb2.Status) {
	if dst.f == nil {
		return nil, smb2.StatusInvalidDeviceRequest
	}
	need := uint32(smb2.FileWriteData)
	if req.CtlCode == smb2.FSCTLSrvCopychunk {
		need |= smb2.FileReadData
	}
	if dst.access&need != need {
		return nil, smb2.StatusAccessDenied
	}
	cc, err := smb2.DecodeCopychunkRequest(req.Input)
	if err != nil || req.MaxOutputResponse < 12 {
		return nil, smb2.StatusInvalidParameter
	}
	limits := (&smb2.CopychunkResponse{ChunksWritten: copychunkMaxChunks, ChunkBytesWritten: copychunkMaxChunk,
		TotalBytesWritten: copychunkMaxTotal}).Encode()
	var total uint64
	for _, ch := range cc.Chunks {
		if ch.Length == 0 || ch.Length > copychunkMaxChunk {
			return limits, smb2.StatusInvalidParameter
		}
		total += uint64(ch.Length)
	}
	if len(cc.Chunks) > copychunkMaxChunks || total > copychunkMaxTotal {
		return limits, smb2.StatusInvalidParameter
	}
	st := &c.srv.state
	st.mu.Lock()
	src := st.opens[le.Uint64(cc.SourceKey[16:])]
	st.mu.Unlock()
	if src == nil || [16]byte(cc.SourceKey[:16]) != src.fid || src.f == nil {
		return nil, smb2.StatusObjectNameNotFound
	}
	src.mu.Lock()
	srcOK := !src.closed && src.sess != nil && strings.EqualFold(src.user, r.sess.user)
	src.mu.Unlock()
	if !srcOK {
		return nil, smb2.StatusObjectNameNotFound
	}
	if src.access&smb2.FileReadData == 0 {
		return nil, smb2.StatusAccessDenied
	}
	resp := &smb2.CopychunkResponse{}
	buf := make([]byte, copychunkMaxChunk)
	for _, ch := range cc.Chunks {
		if ch.SourceOffset > math.MaxInt64-uint64(ch.Length) || ch.TargetOffset > math.MaxInt64-uint64(ch.Length) {
			return nil, smb2.StatusInvalidParameter
		}
		if c.srv.ioConflict(src, ch.SourceOffset, uint64(ch.Length), false) ||
			c.srv.ioConflict(dst, ch.TargetOffset, uint64(ch.Length), true) {
			return nil, smb2.StatusFileLockConflict
		}
		n, err := src.f.ReadAt(buf[:ch.Length], int64(ch.SourceOffset))
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, statusOf(err)
		}
		if n < int(ch.Length) {
			return resp.Encode(), smb2.StatusInvalidViewSize
		}
		if _, err := dst.f.WriteAt(buf[:n], int64(ch.TargetOffset)); err != nil {
			return nil, statusOf(err)
		}
		resp.ChunksWritten++
		resp.TotalBytesWritten += uint32(n)
	}
	c.srv.breakReaders(dst)
	c.srv.changed(dst.tree.share, dst.name, smb2.FileActionModified, false)
	return resp.Encode(), 0
}

func getReparse(o *open) ([]byte, smb2.Status) {
	fi, err := o.fs.Stat(o.name)
	if err != nil {
		return nil, statusOf(err)
	}
	switch fi.Mode.Type() {
	case fs.ModeNamedPipe:
		return (&smb2.NFSReparse{Type: smb2.NFSSpecFileFIFO}).Encode(), 0
	case fs.ModeSocket:
		return (&smb2.NFSReparse{Type: smb2.NFSSpecFileSock}).Encode(), 0
	}
	sfs, ok := o.fs.(vfs.SymlinkFS)
	if !ok || fi.Mode&fs.ModeSymlink == 0 {
		return nil, smb2.StatusNotAReparsePoint
	}
	t, err := sfs.Readlink(o.name)
	if err != nil {
		return nil, statusOf(err)
	}
	w := strings.ReplaceAll(t, "/", `\`)
	return (&smb2.SymlinkReparse{SubstituteName: w, PrintName: w, Relative: !strings.HasPrefix(t, "/")}).Encode(), 0
}

// setReparse turns a freshly created empty file into a symlink, or into
// the FIFO or socket of an NFS reparse point.
func (c *conn) setReparse(o *open, in []byte) smb2.Status {
	mk, st := reparseMaker(o.fs, in)
	if st != 0 {
		return st
	}
	if o.access&(smb2.FileWriteData|smb2.FileWriteAttributes) == 0 {
		return smb2.StatusAccessDenied
	}
	perm := fs.FileMode(0o644)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.isDir || o.stream != "" {
		return smb2.StatusInvalidParameter
	}
	if o.f != nil {
		fi, err := o.f.Stat()
		if err != nil {
			return statusOf(err)
		}
		if fi.Size != 0 {
			return smb2.StatusDirectoryNotEmpty
		}
		perm = fi.Mode.Perm()
		if err := o.f.Close(); err != nil {
			return statusOf(err)
		}
		o.f = nil
	}
	if err := o.fs.Remove(o.name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return statusOf(err)
	}
	if err := mk(o.name, perm); err != nil {
		return statusOf(err)
	}
	o.reparse = true
	return 0
}

// reparseMaker returns what makes the reparse point in: a symlink, or a
// FIFO or socket. Device nodes are refused: they would open the server's
// devices to whoever can write the share.
func reparseMaker(fsys vfs.FS, in []byte) (func(name string, perm fs.FileMode) error, smb2.Status) {
	if len(in) < 4 {
		return nil, smb2.StatusInvalidParameter
	}
	switch le.Uint32(in) {
	case smb2.ReparseTagSymlink:
		rp, err := smb2.DecodeSymlinkReparse(in)
		if err != nil {
			return nil, smb2.StatusInvalidParameter
		}
		return symlinkMaker(fsys, strings.ReplaceAll(rp.SubstituteName, `\`, "/"))
	case smb2.ReparseTagNFS:
		rp, err := smb2.DecodeNFSReparse(in)
		if err != nil {
			return nil, smb2.StatusInvalidParameter
		}
		var typ fs.FileMode
		switch rp.Type {
		case smb2.NFSSpecFileLnk:
			return symlinkMaker(fsys, smb2.DecodeUTF16(rp.Data))
		case smb2.NFSSpecFileFIFO:
			typ = fs.ModeNamedPipe
		case smb2.NFSSpecFileSock:
			typ = fs.ModeSocket
		case smb2.NFSSpecFileChr, smb2.NFSSpecFileBlk:
			return nil, smb2.StatusAccessDenied
		default:
			return nil, smb2.StatusInvalidParameter
		}
		m, ok := fsys.(vfs.MknodFS)
		if !ok {
			return nil, smb2.StatusNotSupported
		}
		return func(name string, perm fs.FileMode) error { return m.Mknod(name, typ|perm) }, 0
	}
	return nil, smb2.StatusIOReparseTagNotHandled
}

func symlinkMaker(fsys vfs.FS, target string) (func(string, fs.FileMode) error, smb2.Status) {
	sfs, ok := fsys.(vfs.SymlinkFS)
	if !ok {
		return nil, smb2.StatusNotSupported
	}
	if strings.HasPrefix(target, "/??/") || (len(target) > 1 && target[1] == ':') {
		return nil, smb2.StatusAccessDenied
	}
	return func(name string, _ fs.FileMode) error { return sfs.Symlink(target, name) }, 0
}

func (c *conn) zeroData(o *open, in []byte) smb2.Status {
	if len(in) < 16 {
		return smb2.StatusInvalidParameter
	}
	if o.f == nil {
		return smb2.StatusInvalidDeviceRequest
	}
	if o.access&smb2.FileWriteData == 0 {
		return smb2.StatusAccessDenied
	}
	off, end := le.Uint64(in), le.Uint64(in[8:])
	if end < off {
		return smb2.StatusInvalidParameter
	}
	fi, err := o.f.Stat()
	if err != nil {
		return statusOf(err)
	}
	end = min(end, uint64(fi.Size))
	if sf, ok := o.f.(vfs.SparseFile); ok && off < end && isSparse(o) {
		err := sf.PunchHole(int64(off), int64(end-off))
		if err == nil {
			off = end
		} else if !errors.Is(err, vfs.ErrNotSupported) {
			return statusOf(err)
		}
	}
	zero := make([]byte, min(end-min(off, end), 1<<20))
	for off < end {
		n := min(uint64(len(zero)), end-off)
		if _, err := o.f.WriteAt(zero[:n], int64(off)); err != nil {
			return statusOf(err)
		}
		off += n
	}
	c.srv.breakReaders(o)
	c.srv.changed(o.tree.share, o.name, smb2.FileActionModified, false)
	return 0
}

func allocatedRanges(o *open, in []byte, max uint32) ([]byte, smb2.Status) {
	if len(in) < 16 {
		return nil, smb2.StatusInvalidParameter
	}
	off, n := le.Uint64(in), le.Uint64(in[8:])
	if off > math.MaxInt64 || n > math.MaxInt64-off {
		return nil, smb2.StatusInvalidParameter
	}
	fi, err := o.stat()
	if err != nil {
		return nil, statusOf(err)
	}
	end := min(off+n, uint64(fi.Size))
	var rs []smb2.Range
	if sf, ok := o.f.(vfs.SparseFile); ok && isSparse(o) {
		data, err := sf.AllocatedRanges(int64(off), int64(n))
		if err != nil {
			return nil, statusOf(err)
		}
		for _, r := range data {
			rs = append(rs, smb2.Range{Offset: uint64(r.Offset), Length: uint64(r.Length)})
		}
	} else if off < end {
		rs = append(rs, smb2.Range{Offset: off, Length: end - off})
	}
	if fit := int(max / 16); len(rs) > fit {
		if fit == 0 {
			return nil, smb2.StatusBufferTooSmall
		}
		return smb2.EncodeRanges(rs[:fit]), smb2.StatusBufferOverflow
	}
	return smb2.EncodeRanges(rs), 0
}

// isSparse reports a file marked sparse with FSCTL_SET_SPARSE.
func isSparse(o *open) bool {
	if o.stream != "" {
		return false
	}
	fi, err := o.fs.Stat(o.name)
	return err == nil && fi.Attributes&smb2.FileAttributeSparseFile != 0
}

// setSparse sets or clears FILE_ATTRIBUTE_SPARSE_FILE, MS-FSA 2.1.5.10.31;
// no input buffer means set.
func setSparse(o *open, in []byte) smb2.Status {
	if o.isDir {
		return smb2.StatusInvalidParameter
	}
	if o.access&(smb2.FileWriteData|smb2.FileAppendData|smb2.FileWriteAttributes) == 0 {
		return smb2.StatusAccessDenied
	}
	afs, ok := o.fs.(vfs.AttrFS)
	if !ok || o.stream != "" {
		return 0
	}
	fi, err := o.fs.Stat(o.name)
	if err != nil {
		return statusOf(err)
	}
	a := fi.Attributes &^ smb2.FileAttributeSparseFile
	if len(in) == 0 || in[0] != 0 {
		a |= smb2.FileAttributeSparseFile
	}
	if a != fi.Attributes {
		if err := afs.SetAttributes(o.name, a); err != nil {
			return statusOf(err)
		}
	}
	return 0
}

func snapshots(o *open, max uint32) ([]byte, smb2.Status) {
	var tokens []string
	if sfs, ok := o.tree.share.FS.(vfs.SnapshotFS); ok {
		ts, err := sfs.Snapshots()
		if err != nil {
			return nil, statusOf(err)
		}
		for _, t := range ts {
			tokens = append(tokens, t.UTC().Format(gmtLayout))
		}
	}
	return smb2.EncodeSnapshots(tokens, int(max)), 0
}
