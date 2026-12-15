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
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
)

func getEAs(fsys vfs.FS, name string) ([]smb2.EA, error) {
	x, ok := fsys.(vfs.XattrFS)
	if !ok {
		return nil, nil
	}
	names, err := x.ListXattr(name)
	if err != nil {
		return nil, err
	}
	var eas []smb2.EA
	for _, n := range names {
		v, err := x.GetXattr(name, n)
		if err != nil {
			continue // removed meanwhile
		}
		eas = append(eas, smb2.EA{Name: n, Value: v})
	}
	return eas, nil
}

func setEAs(fsys vfs.FS, name string, eas []smb2.EA) error {
	x, ok := fsys.(vfs.XattrFS)
	if !ok {
		return smb2.StatusEaTooLarge
	}
	for _, ea := range eas {
		var err error
		if len(ea.Value) == 0 {
			err = x.RemoveXattr(name, ea.Name)
			if errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
		} else {
			err = x.SetXattr(name, ea.Name, ea.Value)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func eaSize(fsys vfs.FS, name string) uint32 {
	eas, err := getEAs(fsys, name)
	if err != nil || len(eas) == 0 {
		return 0
	}
	return uint32(len(smb2.EncodeEAs(eas)))
}

func (c *conn) queryInfo(r *request) reply {
	req, err := smb2.DecodeQueryInfoRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	if req.OutputBufferLength > maxIO || !c.chargeOK(r.hdr, max(req.OutputBufferLength, uint32(len(req.Input)))) {
		return fail(smb2.StatusInvalidParameter)
	}
	var out []byte
	variable := false
	switch req.InfoType {
	case smb2.InfoFile:
		if o.pipe != nil {
			return o.pipe.queryInfo(req)
		}
		out, variable, st = c.fileInfo(o, req)
	case smb2.InfoFilesystem:
		out, st = c.fsInfo(o, req.FileInfoClass)
	case smb2.InfoSecurity:
		// Asking for no part needs no right and gets an empty SD.
		if req.AdditionalInformation != 0 && o.access&smb2.ReadControl == 0 {
			return fail(smb2.StatusAccessDenied)
		}
		out, st = securityDescriptor(o, req.AdditionalInformation)
		if st == 0 && uint32(len(out)) > req.OutputBufferLength {
			return reply{status: smb2.StatusBufferTooSmall, errData: le.AppendUint32(nil, uint32(len(out)))}
		}
	case smb2.InfoQuota:
		st = smb2.StatusNotSupported
	default:
		st = smb2.StatusInvalidParameter
	}
	if st != 0 {
		return fail(st)
	}
	if variable && req.InfoType == smb2.InfoFile && req.OutputBufferLength < fixedInfoSize(req.FileInfoClass) {
		return fail(smb2.StatusInfoLengthMismatch)
	}
	if uint32(len(out)) > req.OutputBufferLength {
		if !variable {
			return fail(smb2.StatusInfoLengthMismatch)
		}
		return reply{status: smb2.StatusBufferOverflow, body: (&smb2.BufferResponse{Buffer: out[:req.OutputBufferLength]}).Encode()}
	}
	return ok((&smb2.BufferResponse{Buffer: out}).Encode())
}

// restrictedInfo are the file classes that need FILE_READ_ATTRIBUTES;
// Windows serves the others on any open.
var restrictedInfo = map[uint8]bool{
	smb2.FileBasicInformation: true, smb2.FileAllInformation: true, smb2.FileNetworkOpenInformation: true,
	smb2.FileAttributeTagInformation: true, smb2.FileIdInformation: true,
}

// fixedInfoSize is the fixed part of a variable-length file class; a
// buffer shorter than it is INFO_LENGTH_MISMATCH, not BUFFER_OVERFLOW.
func fixedInfoSize(class uint8) uint32 {
	switch class {
	case smb2.FileAllInformation:
		return 104
	case smb2.FileStreamInformation:
		return 32
	case smb2.FileAlternateNameInformation:
		return 8
	}
	return 4
}

func (c *conn) fileInfo(o *open, req *smb2.QueryInfoRequest) ([]byte, bool, smb2.Status) {
	class := req.FileInfoClass
	if restrictedInfo[class] && o.access&smb2.FileReadAttributes == 0 {
		return nil, false, smb2.StatusAccessDenied
	}
	fi, err := o.stat()
	if err != nil {
		return nil, false, statusOf(err)
	}
	cr, la, lw, ch := times(fi)
	attrs := attributes(o.fs, fi)
	if o.reparse {
		attrs |= smb2.FileAttributeReparsePoint
	}
	basic := smb2.FileBasicInfo{CreationTime: cr, LastAccessTime: la, LastWriteTime: lw, ChangeTime: ch, FileAttributes: attrs}
	o.mu.Lock()
	deletePending := o.file != nil && o.file.deletePending
	pos, access, mode := o.position, o.access, o.options&0x3e
	o.mu.Unlock()
	nlink := max(fi.Nlink, 1)
	standard := smb2.FileStandardInfo{AllocationSize: allocation(fi), EndOfFile: size(fi), NumberOfLinks: nlink,
		DeletePending: deletePending, Directory: fi.Mode.IsDir()}
	switch class {
	case smb2.FileBasicInformation:
		return basic.Encode(), false, 0
	case smb2.FileStandardInformation:
		return standard.Encode(), false, 0
	case smb2.FileInternalInformation:
		return le.AppendUint64(nil, fileIndex(fi, o.name)), false, 0
	case smb2.FileEaInformation:
		return le.AppendUint32(nil, eaSize(o.fs, o.name)), false, 0
	case smb2.FileAccessInformation:
		return le.AppendUint32(nil, access), false, 0
	case smb2.FilePositionInformation:
		return le.AppendUint64(nil, pos), false, 0
	case smb2.FileModeInformation:
		return le.AppendUint32(nil, mode), false, 0
	case smb2.FileAlignmentInformation:
		return le.AppendUint32(nil, 0), false, 0
	case smb2.FileAllInformation:
		all := &smb2.FileAllInfo{Basic: basic, Standard: standard, IndexNumber: fileIndex(fi, o.name),
			EaSize: eaSize(o.fs, o.name), AccessFlags: access, Position: pos, Mode: mode, Name: `\` + winName(o.name)}
		return all.Encode(), true, 0
	case smb2.FileNormalizedNameInformation:
		n := smb2.EncodeUTF16(winName(o.name))
		return append(le.AppendUint32(nil, uint32(len(n))), n...), true, 0
	case smb2.FileAlternateNameInformation:
		n := smb2.EncodeUTF16(shortName(path.Base(o.name), fileIndex(fi, o.name)))
		return append(le.AppendUint32(nil, uint32(len(n))), n...), true, 0
	case smb2.FileStreamInformation:
		var streams []smb2.StreamInfo
		if !fi.Mode.IsDir() {
			streams = append(streams, smb2.StreamInfo{Name: "::$DATA", Size: size(fi), AllocationSize: allocation(fi)})
		}
		if sfs, ok := o.fs.(vfs.StreamFS); ok {
			list, err := sfs.ListStreams(o.name)
			if err != nil {
				return nil, false, statusOf(err)
			}
			for _, s := range list {
				streams = append(streams, smb2.StreamInfo{Name: ":" + s.Name + ":$DATA", Size: uint64(s.Size), AllocationSize: allocation(s)})
			}
		}
		return smb2.EncodeStreams(streams), true, 0
	case smb2.FileFullEaInformation:
		if o.access&smb2.FileReadEA == 0 {
			return nil, false, smb2.StatusAccessDenied
		}
		eas, err := getEAs(o.fs, o.name)
		if err != nil {
			return nil, false, statusOf(err)
		}
		if len(eas) == 0 {
			return nil, false, smb2.StatusNoEasOnFile
		}
		b := smb2.EncodeEAs(eas)
		if uint32(len(b)) > req.OutputBufferLength {
			return nil, false, smb2.StatusBufferTooSmall
		}
		return b, true, 0
	case smb2.FileCompressionInformation:
		b := le.AppendUint64(nil, size(fi))
		return append(b, make([]byte, 8)...), false, 0
	case smb2.FileNetworkOpenInformation:
		n := &smb2.FileNetworkOpenInfo{CreationTime: cr, LastAccessTime: la, LastWriteTime: lw, ChangeTime: ch,
			AllocationSize: allocation(fi), EndOfFile: size(fi), FileAttributes: attrs}
		return n.Encode(), false, 0
	case smb2.FileAttributeTagInformation:
		var tag uint32
		if attrs&smb2.FileAttributeReparsePoint != 0 {
			tag = reparseTagSymlink
		}
		return le.AppendUint32(le.AppendUint32(nil, attrs), tag), false, 0
	case smb2.FileIdInformation:
		b := le.AppendUint64(nil, volumeID(o.tree.share))
		b = le.AppendUint64(b, fileIndex(fi, o.name))
		return le.AppendUint64(b, 0), false, 0
	case smb2.FilePosixInformation:
		switch {
		case o.posix && access&smb2.FileReadAttributes == 0:
			return nil, false, smb2.StatusAccessDenied
		case o.posix:
			p := filePosixInfo(o.tree.share, o.fs, fi, o.name)
			p.FileAttributes |= attrs & smb2.FileAttributeReparsePoint
			return p.Encode(), false, 0
		case c.posix:
			return nil, false, smb2.StatusInvalidLevel
		}
	}
	return nil, false, smb2.StatusInvalidInfoClass
}

func (c *conn) fsInfo(o *open, class uint8) ([]byte, smb2.Status) {
	fsys := o.fs
	sizes := &vfs.FsInfo{TotalBytes: 1 << 40, FreeBytes: 1 << 40, AvailableBytes: 1 << 40, BlockSize: 4096}
	if s, ok := fsys.(vfs.StatFS); ok {
		v, err := s.Statfs()
		if err != nil {
			return nil, statusOf(err)
		}
		sizes = v
	}
	bs := uint64(max(sizes.BlockSize, 512))
	fsSize := &smb2.FsSizeInfo{TotalAllocationUnits: sizes.TotalBytes / bs, CallerAvailableUnits: sizes.AvailableBytes / bs,
		ActualAvailableUnits: sizes.FreeBytes / bs, SectorsPerAllocationUnit: uint32(bs / 512), BytesPerSector: 512}
	switch class {
	case smb2.FileFsVolumeInformation:
		v := &smb2.FsVolumeInfo{CreationTime: smb2.NewFiletime(c.srv.start), SerialNumber: uint32(volumeID(o.tree.share)),
			Label: o.tree.share.Name}
		return v.Encode(), 0
	case smb2.FileFsSizeInformation:
		return fsSize.EncodeSize(), 0
	case smb2.FileFsFullSizeInformation:
		return fsSize.EncodeFull(), 0
	case smb2.FileFsDeviceInformation:
		return le.AppendUint32(le.AppendUint32(nil, 7), 0x20), 0
	case smb2.FileFsAttributeInformation:
		attrs := uint32(0x2 | 0x4 | 0x40) // case preserved, unicode, sparse
		if _, ok := fsys.(vfs.SecurityFS); ok {
			attrs |= 0x8
		}
		if _, ok := fsys.(vfs.SymlinkFS); ok {
			attrs |= 0x80
		}
		if _, ok := fsys.(vfs.StreamFS); ok {
			attrs |= 0x40000
		}
		if o.readOnly {
			attrs |= 0x80000
		}
		if _, ok := fsys.(vfs.LinkFS); ok {
			attrs |= 0x400000
		}
		if _, ok := fsys.(vfs.XattrFS); ok {
			attrs |= 0x800000
		}
		return (&smb2.FsAttributeInfo{Attributes: attrs, MaximumComponentNameLength: 255, Name: "NTFS"}).Encode(), 0
	case smb2.FileFsSectorSizeInformation:
		var b []byte
		for range 4 {
			b = le.AppendUint32(b, 512)
		}
		b = le.AppendUint32(b, 0x3)
		return append(b, make([]byte, 8)...), 0
	case smb2.FileFsObjectIdInformation:
		return append(append([]byte(nil), c.srv.GUID[:]...), make([]byte, 48)...), 0
	case smb2.FileFsPosixInformation:
		if o.posix {
			return fsPosixInfo(o.tree.share, sizes), 0
		}
	}
	return nil, smb2.StatusInvalidInfoClass
}

// securityDescriptor returns the parts info asks for of the stored
// descriptor, or of one granting everyone full access when the backend
// keeps none.
func securityDescriptor(o *open, info uint32) ([]byte, smb2.Status) {
	cur, st := storedSD(o)
	if st != 0 {
		return nil, st
	}
	return cur.filter(info).encode(), 0
}

func storedSD(o *open) (*sd, smb2.Status) {
	if sfs, ok := o.fs.(vfs.SecurityFS); ok {
		cur, err := loadSD(sfs, o.name)
		if err != nil {
			return nil, statusOf(err)
		}
		if cur != nil {
			return cur, 0
		}
	}
	return defaultSD(o.sess.sids()[0]), 0
}

// defaultSD is owned by whoever asks and grants everyone full access.
func defaultSD(owner []byte) *sd {
	ace := []byte{aceAllowed, 0}
	ace = le.AppendUint16(ace, uint16(8+len(sidEveryone)))
	ace = le.AppendUint32(ace, allBits)
	ace = append(ace, sidEveryone...)
	return &sd{control: seDACLPresent, owner: owner, group: sidUsers, dacl: encodeACL([][]byte{ace})}
}

func (c *conn) setInfo(r *request) reply {
	req, err := smb2.DecodeSetInfoRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	if o.pipe != nil {
		return fail(smb2.StatusNotSupported)
	}
	if o.readOnly {
		return fail(smb2.StatusAccessDenied)
	}
	if (req.InfoType != smb2.InfoFile || !handleInfo[req.FileInfoClass]) && o.isUnlinked() {
		return fail(smb2.StatusFileDeleted)
	}
	if req.InfoType == smb2.InfoFile && req.FileInfoClass == smb2.FileRenameInformation &&
		o.access&smb2.Delete != 0 && r.hdr.NextCommand == 0 {
		// A rename waits for other leases to give up their handle caching.
		if waits := c.srv.breakHandles(o); len(waits) > 0 {
			return r.goAsync(func(ctx context.Context) reply {
				c.srv.waitBreaks(ctx, waits)
				if st := c.setFileInfo(r, o, req); st != 0 {
					return fail(st)
				}
				return ok(smb2.EncodeSetInfoResponse())
			})
		}
	}
	switch req.InfoType {
	case smb2.InfoFile:
		st = c.setFileInfo(r, o, req)
	case smb2.InfoSecurity:
		if o.access&(smb2.WriteDAC|smb2.WriteOwner) == 0 {
			return fail(smb2.StatusAccessDenied)
		}
		if mode, ok := posixChmod(o, req); ok {
			if err := o.fs.Chmod(o.name, mode); err != nil {
				return fail(statusOf(err))
			}
			c.srv.changed(o.tree.share, o.name, smb2.FileActionModified, o.isDir)
			break
		}
		sfs, ok := o.fs.(vfs.SecurityFS)
		if !ok {
			return fail(smb2.StatusNotSupported)
		}
		upd, ok := parseSD(req.Buffer)
		if !ok {
			return fail(smb2.StatusInvalidSecurityDescr)
		}
		cur, st := storedSD(o)
		if st != 0 {
			return fail(st)
		}
		cur.merge(upd, req.AdditionalInformation)
		if err := sfs.SetSecurity(o.name, cur.encode()); err != nil {
			return fail(statusOf(err))
		}
		c.srv.changed(o.tree.share, o.name, smb2.FileActionModified, o.isDir)
	default:
		st = smb2.StatusNotSupported
	}
	if st != 0 {
		return fail(st)
	}
	return ok(smb2.EncodeSetInfoResponse())
}

func (c *conn) setFileInfo(r *request, o *open, req *smb2.SetInfoRequest) smb2.Status {
	b := req.Buffer
	need := func(n int) bool { return len(b) >= n }
	switch req.FileInfoClass {
	case smb2.FileBasicInformation:
		if o.access&smb2.FileWriteAttributes == 0 {
			return smb2.StatusAccessDenied
		}
		bi, err := smb2.DecodeFileBasicInfo(b)
		if err != nil {
			return smb2.StatusInfoLengthMismatch
		}
		return c.setBasic(o, bi)
	case smb2.FileRenameInformation, smb2.FileLinkInformation:
		ri, err := smb2.DecodeFileRenameInfo(b)
		if err != nil {
			return smb2.StatusInfoLengthMismatch
		}
		if req.FileInfoClass == smb2.FileLinkInformation {
			return c.link(r, o, ri)
		}
		return c.rename(r, o, ri)
	case smb2.FileDispositionInformation, smb2.FileDispositionInformationEx:
		if !need(1) {
			return smb2.StatusInfoLengthMismatch
		}
		del := b[0]&1 != 0
		return c.srv.setDisposition(o, del)
	case smb2.FilePositionInformation:
		if !need(8) {
			return smb2.StatusInfoLengthMismatch
		}
		o.mu.Lock()
		o.position = le.Uint64(b)
		o.mu.Unlock()
		return 0
	case smb2.FileModeInformation:
		if !need(4) {
			return smb2.StatusInfoLengthMismatch
		}
		return 0
	case smb2.FileEndOfFileInformation, smb2.FileAllocationInformation:
		if !need(8) {
			return smb2.StatusInfoLengthMismatch
		}
		if o.f == nil || o.isDir {
			return smb2.StatusInvalidParameter
		}
		if o.access&(smb2.FileWriteData|smb2.FileAppendData) == 0 {
			return smb2.StatusAccessDenied
		}
		n := int64(le.Uint64(b))
		if n < 0 {
			return smb2.StatusInvalidParameter
		}
		if req.FileInfoClass == smb2.FileAllocationInformation {
			fi, err := o.f.Stat()
			if err != nil {
				return statusOf(err)
			}
			if n >= fi.Size {
				if n > fi.Size {
					c.srv.breakReaders(o)
				}
				return 0
			}
		}
		if err := o.f.Truncate(n); err != nil {
			return statusOf(err)
		}
		c.srv.breakReaders(o)
		c.srv.changed(o.tree.share, o.name, actionFor(smb2.FileActionModified, o.stream), false)
		return 0
	case smb2.FileFullEaInformation:
		if o.access&smb2.FileWriteEA == 0 {
			return smb2.StatusAccessDenied
		}
		eas, err := smb2.DecodeEAs(b)
		if err != nil {
			return smb2.StatusInvalidParameter
		}
		if err := setEAs(o.fs, o.name, eas); err != nil {
			return statusOf(err)
		}
		c.srv.changed(o.tree.share, o.name, smb2.FileActionModified, o.isDir)
		return 0
	case smb2.FileValidDataLengthInformation:
		return 0
	}
	return smb2.StatusInvalidInfoClass
}

func (c *conn) setBasic(o *open, bi *smb2.FileBasicInfo) smb2.Status {
	fsys := o.fs
	set := func(t smb2.Filetime) bool { return t != 0 && t != 0xffffffffffffffff && t != 0xfffffffffffffffe }
	if bi.FileAttributes&smb2.FileAttributeTemporary != 0 && o.isDir {
		return smb2.StatusInvalidParameter
	}
	if set(bi.LastWriteTime) || set(bi.LastAccessTime) {
		fi, err := fsys.Stat(o.name)
		if err != nil {
			return statusOf(err)
		}
		atime, mtime := fi.AccessTime, fi.ModTime
		if atime.IsZero() {
			atime = mtime
		}
		if set(bi.LastWriteTime) {
			mtime = bi.LastWriteTime.Time()
		}
		if set(bi.LastAccessTime) {
			atime = bi.LastAccessTime.Time()
		}
		if err := fsys.Chtimes(o.name, atime, mtime); err != nil {
			return statusOf(err)
		}
	}
	if a := bi.FileAttributes; a != 0 {
		fi, err := fsys.Stat(o.name)
		if err != nil {
			return statusOf(err)
		}
		perm := fi.Mode.Perm()
		if !fi.Mode.IsDir() && fi.Mode&fs.ModeSymlink == 0 {
			if a&smb2.FileAttributeReadonly != 0 {
				perm &^= 0o222
			} else if perm&0o222 == 0 {
				perm |= 0o200
			}
		}
		chmod := func() smb2.Status {
			if perm != fi.Mode.Perm() {
				if err := fsys.Chmod(o.name, perm); err != nil {
					return statusOf(err)
				}
			}
			return 0
		}
		// A read-only file may refuse its attributes: make it writable
		// before storing them, read-only after.
		if perm&0o200 != 0 {
			if st := chmod(); st != 0 {
				return st
			}
		}
		if afs, ok := fsys.(vfs.AttrFS); ok {
			// A directory keeps READONLY as a plain attribute; bits a
			// client cannot set here, like SPARSE_FILE, are kept.
			settable := smb2.FileAttributeHidden | smb2.FileAttributeSystem | smb2.FileAttributeArchive
			if fi.Mode.IsDir() {
				settable |= smb2.FileAttributeReadonly
			}
			extra := a&settable | fi.Attributes&^(settable|smb2.FileAttributeReadonly)
			if err := afs.SetAttributes(o.name, extra); err != nil {
				return statusOf(err)
			}
		}
		if perm&0o200 == 0 {
			if st := chmod(); st != 0 {
				return st
			}
		}
	}
	c.srv.changed(o.tree.share, o.name, smb2.FileActionModified, o.isDir)
	return 0
}

func (s *Server) setDisposition(o *open, del bool) smb2.Status {
	if o.access&smb2.Delete == 0 {
		return smb2.StatusAccessDenied
	}
	if del {
		if o.isDir && o.stream == "" {
			list, err := o.fs.ReadDir(o.name)
			if err != nil {
				return statusOf(err)
			}
			if len(list) > 0 {
				return smb2.StatusDirectoryNotEmpty
			}
		} else if !o.reparse && !o.posix {
			fi, err := o.fs.Stat(o.name)
			if err == nil && fi.Mode.Perm()&0o222 == 0 && fi.Mode&fs.ModeSymlink == 0 && o.stream == "" {
				return smb2.StatusCannotDelete
			}
		}
		if o.name == "." && o.stream == "" {
			return smb2.StatusCannotDelete
		}
	}
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	o.file.deletePending = del
	if !del {
		for _, x := range o.file.opens {
			x.deleteOnClose = false
		}
	}
	return 0
}

// resolveTarget parses a rename or link destination.
func resolveTarget(o *open, name string) (*target, smb2.Status) {
	parse, lookup := parseName, resolve
	if o.posix {
		parse, lookup = parsePosixName, resolvePosix
	}
	comps, stream, snap, st := parse(name)
	if st != 0 {
		return nil, st
	}
	if stream != "" || !snap.IsZero() {
		return nil, smb2.StatusNotSupported
	}
	if len(comps) == 0 {
		return nil, smb2.StatusObjectNameInvalid
	}
	return lookup(o.fs, comps)
}

func (c *conn) rename(r *request, o *open, ri *smb2.FileRenameInfo) smb2.Status {
	if o.access&smb2.Delete == 0 {
		return smb2.StatusAccessDenied
	}
	if strings.HasPrefix(ri.FileName, ":") && !o.posix {
		return smb2.StatusNotSupported
	}
	if o.stream != "" || o.name == "." {
		return smb2.StatusInvalidParameter
	}
	tg, st := resolveTarget(o, ri.FileName)
	if st != 0 {
		return st
	}
	srv := c.srv
	old := o.name
	same := strings.EqualFold(tg.path, old) && (!o.posix || tg.path == old)
	replaced := tg.info != nil && !same
	if replaced {
		if !ri.ReplaceIfExists {
			return smb2.StatusObjectNameCollision
		}
		if tg.info.Mode.IsDir() {
			return smb2.StatusAccessDenied
		}
		// POSIX renames over an open file, as rename(2).
		if !o.posix && srv.hasOpens(o.tree.share, tg.path, false) {
			return smb2.StatusAccessDenied
		}
	}
	if o.isDir && !o.posix && srv.hasOpens(o.tree.share, old, true) {
		return smb2.StatusAccessDenied
	}
	newPath := tg.path
	if tg.info == nil || same {
		newPath = path.Join(parentOf(tg.path), path.Base(strings.ReplaceAll(strings.Trim(ri.FileName, `\`), `\`, "/")))
	}
	if newPath == old {
		return 0
	}
	if st := srv.parentBusy(o.tree.share, parentOf(newPath)); st != 0 {
		return st
	}
	before, err := o.stat()
	if err != nil {
		return statusOf(err)
	}
	if err := o.fs.Rename(old, newPath); err != nil {
		return statusOf(err)
	}
	if replaced {
		srv.unlinked(o.tree.share, newPath)
	}
	srv.moved(o.tree.share, old, newPath)
	if after, err := o.stat(); err == nil && !after.ChangeTime.Equal(before.ChangeTime) {
		o.mu.Lock()
		o.renamed = [2]time.Time{before.ChangeTime, after.ChangeTime}
		o.mu.Unlock()
	}
	srv.changes(o.tree.share, []change{{old, smb2.FileActionRenamedOldName, o.isDir}, {newPath, smb2.FileActionRenamedNewName, o.isDir}})
	return 0
}

// parentBusy refuses a rename into dir while dir is open for delete,
// like Windows and Samba.
func (s *Server) parentBusy(sh *Share, dir string) smb2.Status {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	f := st.files[fileKey{share: sh, path: keyPath(sh, dir)}]
	if f == nil {
		return 0
	}
	for _, x := range f.opens {
		if x.access&smb2.Delete != 0 {
			return smb2.StatusSharingViolation
		}
	}
	return 0
}

// hasOpens reports opens on p, or under it when below is set.
func (s *Server) hasOpens(sh *Share, p string, below bool) bool {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	lp := keyPath(sh, p)
	for k, f := range st.files {
		if k.share != sh || len(f.opens) == 0 {
			continue
		}
		kp := k.path
		if i := strings.IndexByte(kp, ':'); i >= 0 {
			kp = kp[:i]
		}
		if (!below && kp == lp) || (below && strings.HasPrefix(kp, lp+"/")) || (below && lp == ".") {
			return true
		}
	}
	return false
}

// moved rekeys opens after a rename.
func (s *Server) moved(sh *Share, old, nw string) {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	// Keys hold streams after a colon; open names never do.
	rekey := func(p, old, nw string, streams bool) (string, bool) {
		switch {
		case p == old:
			return nw, true
		case strings.HasPrefix(p, old+"/"), streams && strings.HasPrefix(p, old+":"):
			return nw + p[len(old):], true
		}
		return p, false
	}
	ko, kn := keyPath(sh, old), keyPath(sh, nw)
	for k, f := range st.files {
		if k.share != sh {
			continue
		}
		if np, ok := rekey(k.path, ko, kn, true); ok {
			delete(st.files, k)
			f.key = fileKey{share: sh, path: np}
			st.files[f.key] = f
		}
	}
	fold := func(p string) string { return p }
	if !caseSensitive(sh) {
		fold = strings.ToLower
	}
	lo := fold(old)
	for _, o := range st.opens {
		if o.tree == nil || o.tree.share != sh {
			continue
		}
		o.mu.Lock()
		if _, ok := rekey(fold(o.name), lo, "", false); ok {
			o.name = nw + o.name[len(old):]
		}
		o.mu.Unlock()
	}
}

func (c *conn) link(r *request, o *open, ri *smb2.FileRenameInfo) smb2.Status {
	lfs, ok := o.fs.(vfs.LinkFS)
	if !ok {
		return smb2.StatusNotSupported
	}
	if o.isDir || o.stream != "" {
		return smb2.StatusFileIsADirectory
	}
	tg, st := resolveTarget(o, ri.FileName)
	if st != 0 {
		return st
	}
	if tg.info != nil {
		if !ri.ReplaceIfExists {
			return smb2.StatusObjectNameCollision
		}
		if c.srv.hasOpens(o.tree.share, tg.path, false) {
			return smb2.StatusAccessDenied
		}
		if err := o.fs.Remove(tg.path); err != nil {
			return statusOf(err)
		}
	}
	if err := lfs.Link(o.name, tg.path); err != nil {
		return statusOf(err)
	}
	c.srv.changed(o.tree.share, tg.path, smb2.FileActionAdded, false)
	return 0
}

// shortName returns an 8.3 name: the name itself when it fits, otherwise
// a mangled one made unique by the file's index.
func shortName(name string, index uint64) string {
	if name == "." || name == "" {
		return name
	}
	up := strings.ToUpper(name)
	base, ext, _ := strings.Cut(up, ".")
	valid := func(s string, n int) bool {
		if len(s) > n || strings.ContainsAny(s, " .+,;=[]\"\x00") {
			return false
		}
		for _, r := range s {
			if r > 0x7e {
				return false
			}
		}
		return true
	}
	if base != "" && valid(base, 8) && valid(ext, 3) && strings.Count(up, ".") <= 1 {
		return up
	}
	clean := func(s string, n int) string {
		var b strings.Builder
		for _, r := range s {
			if b.Len() == n {
				break
			}
			if r < 0x7f && r > ' ' && !strings.ContainsRune(".+,;=[]\"", r) {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	if i := strings.LastIndexByte(up, '.'); i >= 0 {
		base, ext = up[:i], clean(up[i+1:], 3)
	} else {
		base, ext = up, ""
	}
	short := fmt.Sprintf("%s~%X", clean(base, 2), index&0xfff)
	if ext != "" {
		short += "." + ext
	}
	return short
}
