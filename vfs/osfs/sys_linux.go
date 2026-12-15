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
	"strconv"
	"syscall"
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
)

// caseSensitive is true on Linux, short of ext4 or f2fs casefold
// directories, which the root alone cannot tell.
func caseSensitive(string) bool { return true }

func fillSys(info *vfs.Info, fi fs.FileInfo) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	info.FileID = st.Ino
	info.Nlink = uint32(st.Nlink)
	info.Owner = &vfs.Owner{UID: st.Uid, GID: st.Gid}
	info.AccessTime = time.Unix(st.Atim.Unix())
	info.ChangeTime = time.Unix(st.Ctim.Unix())
}

const errNoAttr = unix.ENODATA

// futimens sets the times of fd. x/sys Futimes goes through nanoseconds
// in an int64, which wraps after 2262.
func futimens(fd int, ts [2]unix.Timespec) error {
	return unix.UtimesNanoAt(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(fd), ts[:], 0)
}

// PunchHole implements vfs.SparseFile.
func (f file) PunchHole(off, length int64) error {
	return mapErr(unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, off, length))
}
