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

package client

import (
	"context"
	"io/fs"
	"strings"

	"github.com/PlakarKorp/go-smb/smb2"
)

// posixPath is the CREATE name of a path with the POSIX extensions:
// slash-separated, a backslash being an ordinary character there.
func posixPath(name string) string {
	name = strings.Trim(name, "/")
	if name == "." {
		return ""
	}
	return strings.TrimPrefix(name, "./")
}

// targetPath is a rename or link destination in the form opens use.
func (sh *Share) targetPath(name string) string {
	if sh.s.c.posix {
		return posixPath(name)
	}
	return winPath(name)
}

// createMode is the POSIXPerms of the create context: zero for an open,
// which the spec requires.
func createMode(o *OpenOptions) uint32 {
	if o.CreateDisposition == smb2.FileOpen {
		return 0
	}
	m := o.Mode
	if m&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) == 0 {
		m = 0o644
		if o.CreateOptions&smb2.FileDirectoryFile != 0 {
			m = 0o755
		}
	}
	return smb2.PosixMode(m.Perm()|m&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)) & 0o7777
}

func statClass(sh *Share) uint8 {
	if sh.s.c.posix {
		return smb2.FilePosixInformation
	}
	return smb2.FileAllInformation
}

func decodeStat(name string, class uint8, b []byte) (*FileInfo, error) {
	if class == smb2.FilePosixInformation {
		p, err := smb2.DecodeFilePosixInfo(b)
		if err != nil {
			return nil, err
		}
		return &FileInfo{name: name, size: int64(p.EndOfFile), attrs: p.FileAttributes, modTime: p.LastWriteTime.Time(),
			sys: p, posix: &p.PosixInfo}, nil
	}
	all, err := smb2.DecodeFileAllInfo(b)
	if err != nil {
		return nil, err
	}
	return newFileInfo(name, all), nil
}

// posixChmod sets a DACL holding one S-1-5-88-3-mode ACE, the chmod of
// the Linux client: the extensions define no SET_INFO class for it.
func (sh *Share) posixChmod(ctx context.Context, name string, mode fs.FileMode) error {
	m := smb2.PosixMode(mode.Perm()|mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)) & 0o7777
	ace := []byte{0, 0, 28, 0, 0, 0, 0, 0, 1, 3, 0, 0, 0, 0, 0, 5}
	ace = le.AppendUint32(ace, 88)
	ace = le.AppendUint32(ace, 3)
	ace = le.AppendUint32(ace, m)
	acl := append([]byte{2, 0, 8 + 28, 0, 1, 0, 0, 0}, ace...)
	sd := []byte{1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0}
	o := &OpenOptions{DesiredAccess: smb2.WriteDAC, CreateDisposition: smb2.FileOpen,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete}
	set := sh.req(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoSecurity,
		AdditionalInformation: smb2.DACLSecurityInformation, Buffer: append(sd, acl...), FileID: smb2.AnyFileID}).Encode())
	if _, err := sh.pathOp(ctx, name, o, set); err != nil {
		return &fs.PathError{Op: "chmod", Path: name, Err: mapErr(err)}
	}
	return nil
}
