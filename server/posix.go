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
	"bytes"
	"errors"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
)

// posixCreate reads the POSIX create context of a CREATE on a connection
// that negotiated the extensions; elsewhere it is ignored, as Samba does.
func (c *conn) posixCreate(req *smb2.CreateRequest) (bool, fs.FileMode, smb2.Status) {
	d, ok := smb2.FindContext(req.Contexts, smb2.CreatePosixContext)
	if !ok || !c.posix {
		return false, 0, 0
	}
	if len(d) != 4 {
		return false, 0, smb2.StatusInvalidParameter
	}
	return true, smb2.PosixFileMode(le.Uint32(d)&0o7777, 0), 0
}

// parsePosixName splits a POSIX pathname as Samba does: only a slash
// separates, repeated ones collapse, any other character is allowed but
// the backslash no backend may see; there are no streams nor @GMT tokens.
// Names never hold NUL: decoding stops there.
func parsePosixName(name string) ([]string, string, time.Time, smb2.Status) {
	if strings.HasPrefix(name, "/") {
		return nil, "", time.Time{}, smb2.StatusInvalidParameter
	}
	var comps []string
	for _, comp := range strings.Split(name, "/") {
		switch {
		case comp == "":
		case comp == ".." && len(comps) == 0:
			return nil, "", time.Time{}, smb2.StatusObjectPathSyntaxBad
		case comp == "..":
			comps = comps[:len(comps)-1]
		case comp == ".", strings.ContainsRune(comp, '\\'):
			return nil, "", time.Time{}, smb2.StatusObjectNameInvalid
		case len(comp) > 255:
			return nil, "", time.Time{}, smb2.StatusNameTooLong
		default:
			comps = append(comps, comp)
		}
	}
	return comps, "", time.Time{}, 0
}

// resolvePosix walks comps case-sensitively.
func resolvePosix(fsys vfs.FS, comps []string) (*target, smb2.Status) {
	cur := "."
	for i, comp := range comps {
		cur = path.Join(cur, comp)
		fi, err := fsys.Stat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist) && i == len(comps)-1:
			return &target{path: cur}, 0
		case errors.Is(err, fs.ErrNotExist):
			return nil, smb2.StatusObjectPathNotFound
		case err != nil:
			return nil, statusOf(err)
		case i == len(comps)-1:
			return &target{path: cur, info: fi}, 0
		case !fi.Mode.IsDir() && fi.Mode&fs.ModeSymlink == 0:
			return nil, smb2.StatusObjectPathNotFound
		}
	}
	fi, err := fsys.Stat(".")
	if err != nil {
		return nil, statusOf(err)
	}
	return &target{path: ".", info: fi}, 0
}

// keyPath is the file state key of a path of sh: folded unless the
// backend tells names differing in case apart. A colon is a stream
// separator in keys; POSIX names may hold one, so it is escaped to NUL,
// which no name holds.
func keyPath(sh *Share, p string) string {
	p = strings.ReplaceAll(p, ":", "\x00")
	if caseSensitive(sh) {
		return p
	}
	return strings.ToLower(p)
}

func caseSensitive(sh *Share) bool {
	c, ok := sh.FS.(vfs.CaseFS)
	return ok && c.CaseSensitive()
}

// isSpecial reports a FIFO, socket or device: no data is served from
// those, they are reported as NFS reparse points like Samba does.
func isSpecial(m fs.FileMode) bool {
	return m&(fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice|fs.ModeCharDevice) != 0
}

// posixInfo is the POSIX part of fi: owners as Samba maps them,
// S-1-22-1-uid and S-1-22-2-gid, or the null SID when unknown.
func posixInfo(fi *vfs.Info) smb2.PosixInfo {
	p := smb2.PosixInfo{NumberOfLinks: max(fi.Nlink, 1), Mode: smb2.PosixMode(fi.Mode), Owner: smb2.NullSID, Group: smb2.NullSID}
	switch {
	case fi.Mode&fs.ModeSymlink != 0:
		p.ReparseTag = smb2.ReparseTagSymlink
	case isSpecial(fi.Mode):
		p.ReparseTag = smb2.ReparseTagNFS
	}
	if fi.Owner != nil {
		p.Owner, p.Group = smb2.UnixUserSID(fi.Owner.UID), smb2.UnixGroupSID(fi.Owner.GID)
	}
	return p
}

// filePosixInfo is FILE_POSIX_INFORMATION for fi at p.
func filePosixInfo(sh *Share, fsys vfs.FS, fi *vfs.Info, p string) *smb2.FilePosixInfo {
	c, a, w, ch := times(fi)
	f := &smb2.FilePosixInfo{CreationTime: c, LastAccessTime: a, LastWriteTime: w, ChangeTime: ch,
		EndOfFile: size(fi), AllocationSize: allocation(fi), FileAttributes: attributes(fsys, fi),
		Inode: fileIndex(fi, p), Device: uint32(volumeID(sh)), PosixInfo: posixInfo(fi)}
	if f.ReparseTag != 0 {
		f.FileAttributes |= smb2.FileAttributeReparsePoint
	}
	return f
}

// fsPosixInfo is FILE_FS_POSIX_INFORMATION; backends do not count inodes.
func fsPosixInfo(sh *Share, sizes *vfs.FsInfo) []byte {
	bs := uint64(max(sizes.BlockSize, 512))
	f := &smb2.FsPosixInfo{OptimalTransferSize: uint32(bs), BlockSize: uint32(bs), TotalBlocks: sizes.TotalBytes / bs,
		BlocksAvailable: sizes.FreeBytes / bs, UserBlocksAvailable: sizes.AvailableBytes / bs, FsIdentifier: volumeID(sh)}
	return f.Encode()
}

// nfsModeSID is S-1-5-88-3-mode without its mode sub-authority.
var nfsModeSID = makeSID(5, 88, 3, 0)[:16]

// nfsMode finds the mode a POSIX chmod carries: Linux sets a DACL holding
// an S-1-5-88-3-mode ACE, as Windows NFS does.
func nfsMode(d *sd) (fs.FileMode, bool) {
	for _, ace := range aces(d.dacl) {
		sid := ace[min(8, len(ace)):]
		if sidLen(sid) == 20 && bytes.Equal(sid[:16], nfsModeSID) {
			return smb2.PosixFileMode(le.Uint32(sid[16:])&0o7777, 0), true
		}
	}
	return 0, false
}

// posixChmod returns the mode a SET_INFO of a DACL on a POSIX open
// carries, if any.
func posixChmod(o *open, req *smb2.SetInfoRequest) (fs.FileMode, bool) {
	if !o.posix || req.AdditionalInformation&smb2.DACLSecurityInformation == 0 {
		return 0, false
	}
	d, ok := parseSD(req.Buffer)
	if !ok {
		return 0, false
	}
	return nfsMode(d)
}

// unlinkPosix drops the name of a file whose POSIX open with a pending
// delete closes while others still have it open, as unlink(2): those keep
// the data, and the name is free for a new file. The caller holds st.mu.
func (st *state) unlinkPosix(o *open, f *file) bool {
	if !o.posix || !f.deletePending || o.readOnly || len(f.streams) > 0 {
		return false
	}
	st.unlinkLocked(f)
	return true
}

// unlinkLocked detaches f from its name: no open on it deletes by name
// any more, since the name may be another file's by then.
func (st *state) unlinkLocked(f *file) {
	f.unlinked = true
	f.deletePending = false
	if st.files[f.key] == f {
		delete(st.files, f.key)
	}
}

// unlinked detaches the opens of p after a POSIX rename replaced it.
func (s *Server) unlinked(sh *Share, p string) {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if f := st.files[fileKey{share: sh, path: keyPath(sh, p)}]; f != nil {
		st.unlinkLocked(f)
	}
}

// isUnlinked reports an open whose name was removed or replaced.
func (o *open) isUnlinked() bool {
	st := &o.server().state
	st.mu.Lock()
	defer st.mu.Unlock()
	return o.file != nil && o.file.unlinked
}

// handleInfo are the SET_INFO classes served from the handle rather than
// the name, still allowed once the name is gone.
var handleInfo = map[uint8]bool{
	smb2.FileEndOfFileInformation: true, smb2.FileAllocationInformation: true, smb2.FilePositionInformation: true,
	smb2.FileModeInformation: true, smb2.FileValidDataLengthInformation: true,
}

// stoppedOnSymlink answers a POSIX open of a symlink not asking for the
// link itself: POSIX clients resolve links, as SMB clients of Windows do.
func stoppedOnSymlink(fsys vfs.FS, name string) reply {
	sl, ok := fsys.(vfs.SymlinkFS)
	if !ok {
		return fail(smb2.StatusStoppedOnSymlink)
	}
	target, err := sl.Readlink(name)
	if err != nil {
		return fail(statusOf(err))
	}
	e := smb2.SymlinkError{SubstituteName: strings.ReplaceAll(target, "/", `\`), PrintName: target}
	if !strings.HasPrefix(target, "/") {
		e.Flags = smb2.SymlinkFlagRelative
	}
	d := e.Encode()
	ctx := le.AppendUint32(le.AppendUint32(nil, uint32(len(d))), 0) // an error context, MS-SMB2 2.2.2.1
	return reply{status: smb2.StatusStoppedOnSymlink, errCtx: 1, errData: append(ctx, d...)}
}
