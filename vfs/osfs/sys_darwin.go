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

package osfs

import (
	"golang.org/x/sys/unix"
	"io/fs"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
)

func fillSys(info *vfs.Info, fi fs.FileInfo) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	info.FileID = st.Ino
	info.Nlink = uint32(st.Nlink)
	info.Owner = &vfs.Owner{UID: st.Uid, GID: st.Gid}
	info.AccessTime = time.Unix(st.Atimespec.Unix())
	info.ChangeTime = time.Unix(st.Ctimespec.Unix())
	info.BirthTime = time.Unix(st.Birthtimespec.Unix())
}

const errNoAttr = unix.ENOATTR

// pcCaseSensitive is _PC_CASE_SENSITIVE, missing from x/sys.
const pcCaseSensitive = 11

// caseSensitive asks the volume: APFS and HFS+ are usually not.
func caseSensitive(dir string) bool {
	v, err := unix.Pathconf(dir, pcCaseSensitive)
	return err == nil && v == 1
}

// futimens sets the times of fd.
func futimens(fd int, ts [2]unix.Timespec) error {
	tv := func(t unix.Timespec) unix.Timeval { return unix.Timeval{Sec: t.Sec, Usec: int32(t.Nsec / 1000)} }
	return unix.Futimes(fd, []unix.Timeval{tv(ts[0]), tv(ts[1])})
}

// PunchHole implements vfs.SparseFile; holes are not punched on macOS.
func (f file) PunchHole(off, length int64) error { return vfs.ErrNotSupported }
