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
	"io/fs"
	"slices"
	"strings"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
)

const reparseTagSymlink = 0xA000000C

func dirClassOK(class uint8) bool {
	switch class {
	case smb2.FileDirectoryInformation, smb2.FileFullDirectoryInformation, smb2.FileBothDirectoryInformation,
		smb2.FileNamesInformation, smb2.FileIdBothDirectoryInformation, smb2.FileIdFullDirectoryInformation:
		return true
	}
	return false
}

func dirEntry(fsys vfs.FS, fi *vfs.Info, name, full string) smb2.DirEntry {
	c, a, w, ch := times(fi)
	e := smb2.DirEntry{CreationTime: c, LastAccessTime: a, LastWriteTime: w, ChangeTime: ch,
		EndOfFile: size(fi), AllocationSize: allocation(fi), FileAttributes: attributes(fsys, fi),
		FileID: fileIndex(fi, full), Name: name}
	if fi.Mode&fs.ModeSymlink != 0 {
		e.EaSize = reparseTagSymlink
	}
	if short := shortName(name, e.FileID); short != strings.ToUpper(name) {
		e.ShortName = short
	}
	return e
}

func (c *conn) queryDirectory(r *request) reply {
	req, err := smb2.DecodeQueryDirectoryRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	if !o.isDir {
		return fail(smb2.StatusInvalidParameter)
	}
	if o.access&smb2.FileListDirectory == 0 {
		return fail(smb2.StatusAccessDenied)
	}
	posixClass := req.FileInformationClass == smb2.FilePosixInformation
	switch {
	case posixClass && c.posix && !o.posix:
		return fail(smb2.StatusInvalidLevel)
	case !dirClassOK(req.FileInformationClass) && (!posixClass || !o.posix):
		return fail(smb2.StatusInvalidInfoClass)
	}
	if !c.chargeOK(r.hdr, req.OutputBufferLength) || req.OutputBufferLength > maxIO {
		return fail(smb2.StatusInvalidParameter)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	restart := req.Flags&(smb2.RestartScans|smb2.Reopen) != 0 || !o.dirDone
	if restart {
		pattern := req.FileName
		if pattern == "" {
			pattern = "*"
		}
		list, err := o.fs.ReadDir(o.name)
		if err != nil {
			return fail(statusOf(err))
		}
		self, err := o.fs.Stat(o.name)
		if err != nil {
			return fail(statusOf(err))
		}
		parent := self
		if o.name != "." {
			if p, err := o.fs.Stat(parentOf(o.name)); err == nil {
				parent = p
			}
		}
		dot, dotdot := *self, *parent
		dot.Name, dotdot.Name = ".", ".."
		list = append(list, o.tree.share.dfsLinksIn(o.name, list, self)...)
		all := append([]*vfs.Info{&dot, &dotdot}, list...)
		short := strings.ContainsRune(pattern, '~') && !o.posix
		matches := matchPattern
		if o.posix {
			matches = matchPosix
		}
		o.dirList = slices.DeleteFunc(all, func(fi *vfs.Info) bool {
			if matches(pattern, fi.Name) {
				return false
			}
			return !short || !matchPattern(pattern, shortName(fi.Name, fileIndex(fi, fullPath(o.name, fi.Name))))
		})
		o.dirPos = 0
		o.dirDone = true
		o.dirPattern = pattern
		if len(o.dirList) == 0 {
			return fail(smb2.StatusNoSuchFile)
		}
	}
	if !restart {
		o.dropRemoved(int(req.OutputBufferLength)/16 + 1)
	}
	rest := o.dirList[o.dirPos:]
	if len(rest) == 0 {
		return fail(smb2.StatusNoMoreFiles)
	}
	if req.Flags&smb2.ReturnSingleEntry != 0 {
		rest = rest[:1]
	}
	entries := make([]smb2.DirEntry, len(rest))
	for i, fi := range rest {
		full := fi.Name
		if fi.Name != "." && fi.Name != ".." {
			full = fullPath(o.name, fi.Name)
		}
		entries[i] = dirEntry(o.fs, fi, fi.Name, full)
		if posixClass {
			p := filePosixInfo(o.tree.share, o.fs, fi, full)
			entries[i].FileAttributes, entries[i].Device, entries[i].Posix = p.FileAttributes, p.Device, &p.PosixInfo
		}
		if o.tree.share.isDFSLink(full) {
			dfsLinkEntry(&entries[i])
		}
	}
	b, n := smb2.EncodeDirEntries(req.FileInformationClass, entries, int(req.OutputBufferLength))
	if n == 0 {
		return fail(smb2.StatusInfoLengthMismatch)
	}
	o.dirPos += n
	return ok((&smb2.BufferResponse{Buffer: b}).Encode())
}

// dropRemoved forgets entries removed since the listing was taken, up
// to the n next ones; Windows does not return them on a continuation.
func (o *open) dropRemoved(n int) {
	for i := o.dirPos; i < len(o.dirList) && i-o.dirPos < n; {
		name := o.dirList[i].Name
		if full := fullPath(o.name, name); name != "." && name != ".." && !o.tree.share.isDFSLink(full) {
			if _, err := o.fs.Stat(full); errors.Is(err, fs.ErrNotExist) {
				o.dirList = slices.Delete(o.dirList, i, i+1)
				continue
			}
		}
		i++
	}
}

func parentOf(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return "."
	}
	return p[:i]
}
