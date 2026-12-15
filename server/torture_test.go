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
	"testing"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

// changeTime is the ChangeTime FileBasicInformation reports for fid.
func (c *client) changeTime(fid smb2.FileID) uint64 {
	c.t.Helper()
	h, resp := c.queryInfo(fid, smb2.InfoFile, smb2.FileBasicInformation, 40)
	want(c.t, h.Status, 0)
	br, err := smb2.DecodeBufferResponse(resp)
	if err != nil || len(br.Buffer) < 32 {
		c.t.Fatalf("basic info: %v", err)
	}
	return le.Uint64(br.Buffer[24:])
}

// smbtorture smb2.rename.simple_modtime: the handle a file was renamed
// through keeps reporting the change time it had, MS-FSA 2.1.5.15.11
// note 187 (NTFS defers the update until the handle closes).
func TestRenameKeepsChangeTime(t *testing.T) {
	m := memfs.New()
	if err := m.Mkdir("d", 0o777); err != nil {
		t.Fatal(err)
	}
	efs := &errFS{FS: m}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = streamErrFS{efs} })
	c := connect(t, addr)
	tests := []struct {
		name, from, to string
		req            *smb2.CreateRequest
		fail           string
		status         smb2.Status
	}{
		{name: "file", from: "f", to: "g", req: createReq("f")},
		{name: "directory", from: "d", to: "e", req: dirReq("d")},
		{name: "stat fails", from: "h", to: "i", req: createReq("h"), fail: "fstat", status: smb2.StatusUnsuccessful},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c.t = t
			st, cr := c.open(tt.req)
			want(t, st, 0)
			if tt.fail != "" {
				defer efs.set(tt.fail, errors.New("injected"))()
			}
			want(t, c.setInfo(cr.FileID, smb2.InfoFile, smb2.FileRenameInformation, renameInfo(tt.to, false)), tt.status)
			if tt.status != 0 {
				return
			}
			if got := c.changeTime(cr.FileID); got != cr.ChangeTime {
				t.Fatalf("change time after rename %d, want %d", got, cr.ChangeTime)
			}
			want(t, c.closeFile(cr.FileID), 0)
			fid := c.mustOpen(modReq(tt.to, func(r *smb2.CreateRequest) {
				r.DesiredAccess, r.CreateDisposition, r.CreateOptions = smb2.GenericRead, smb2.FileOpen, tt.req.CreateOptions
			}))
			if got := c.changeTime(fid); got == cr.ChangeTime {
				t.Fatal("change time unchanged once the renaming handle closed")
			}
			want(t, c.closeFile(fid), 0)
		})
	}
}

// smbtorture smb2.acls.OVERWRITE_READ_ONLY_FILE: the write access an
// overwrite needs is checked against other opens' sharing, but the handle
// does not hold it.
func TestOverwriteSharing(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connect(t, addr)
	readOpen := func(name string, disp uint32) *smb2.CreateRequest {
		return modReq(name, func(r *smb2.CreateRequest) {
			r.DesiredAccess, r.ShareAccess, r.CreateDisposition = smb2.FileReadData, smb2.FileShareRead, disp
		})
	}
	for _, disp := range []uint32{smb2.FileSupersede, smb2.FileOverwrite, smb2.FileOverwriteIf} {
		t.Run(fmt.Sprint(disp), func(t *testing.T) {
			c.t = t
			name := fmt.Sprintf("f%d", disp)
			want(t, c.closeFile(c.mustOpen(createReq(name))), 0)
			first := c.mustOpen(readOpen(name, smb2.FileOpen))
			st, _ := c.open(readOpen(name, disp))
			want(t, st, smb2.StatusSharingViolation)
			want(t, c.closeFile(first), 0)
			first = c.mustOpen(readOpen(name, disp))
			want(t, c.closeFile(c.mustOpen(readOpen(name, smb2.FileOpen))), 0)
			want(t, c.closeFile(first), 0)
		})
	}
}
