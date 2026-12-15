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

package smb2

import (
	"io/fs"
	"strconv"
	"strings"
)

// SMB3 POSIX Extensions, https://codeberg.org/SMB3UNIX/smb3_posix_spec.
const (
	// PosixExtensionsAvailable is the negotiate context type, 2.2.3.1.8.
	PosixExtensionsAvailable uint16 = 0x0100
	// PosixTag is version 1 of the extensions: the negotiate context
	// data and the create context name.
	PosixTag = CreatePosixContext
	// FilePosixInformation is the QUERY_INFO and QUERY_DIRECTORY class,
	// 2.3.1.1.
	FilePosixInformation uint8 = 0x64
	// FileFsPosixInformation is the filesystem class, 2.3.2.1.
	FileFsPosixInformation uint8 = 0x64
)

// POSIX file types, carried in bits 12 to 15 of a wire mode as Samba and
// Linux do; older servers leave them zero.
const (
	PosixTypeFile uint32 = iota
	PosixTypeDir
	PosixTypeSymlink
	PosixTypeCharDevice
	PosixTypeBlockDevice
	PosixTypeFIFO
	PosixTypeSocket
)

const posixTypeShift = 12

// PosixMode encodes m as a wire mode: permission, setuid, setgid and
// sticky bits, and the file type.
func PosixMode(m fs.FileMode) uint32 {
	w := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		w |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		w |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		w |= 0o1000
	}
	t := PosixTypeFile
	switch {
	case m.IsDir():
		t = PosixTypeDir
	case m&fs.ModeSymlink != 0:
		t = PosixTypeSymlink
	case m&fs.ModeNamedPipe != 0:
		t = PosixTypeFIFO
	case m&fs.ModeSocket != 0:
		t = PosixTypeSocket
	case m&fs.ModeCharDevice != 0:
		t = PosixTypeCharDevice
	case m&fs.ModeDevice != 0:
		t = PosixTypeBlockDevice
	}
	return w | t<<posixTypeShift
}

// PosixFileMode decodes a wire mode. A zero type with the directory
// attribute set is a directory: servers older than Samba 4.20 send only
// the permission bits.
func PosixFileMode(w, attrs uint32) fs.FileMode {
	m := fs.FileMode(w & 0o777)
	if w&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if w&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if w&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	switch w >> posixTypeShift & 0xf {
	case PosixTypeFile:
		if attrs&FileAttributeDirectory != 0 {
			m |= fs.ModeDir
		}
	case PosixTypeDir:
		m |= fs.ModeDir
	case PosixTypeSymlink:
		m |= fs.ModeSymlink
	case PosixTypeCharDevice:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case PosixTypeBlockDevice:
		m |= fs.ModeDevice
	case PosixTypeFIFO:
		m |= fs.ModeNamedPipe
	case PosixTypeSocket:
		m |= fs.ModeSocket
	default:
		m |= fs.ModeIrregular
	}
	return m
}

// NullSID is S-1-0-0, the owner Samba reports when it knows none.
var NullSID = []byte{1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

func unixSID(kind, id uint32) []byte {
	b := []byte{1, 2, 0, 0, 0, 0, 0, 22}
	b = le.AppendUint32(b, kind)
	return le.AppendUint32(b, id)
}

// UnixUserSID returns S-1-22-1-uid.
func UnixUserSID(uid uint32) []byte { return unixSID(1, uid) }

// UnixGroupSID returns S-1-22-2-gid.
func UnixGroupSID(gid uint32) []byte { return unixSID(2, gid) }

func unixID(sid []byte, kind uint32) (uint32, bool) {
	if len(sid) != 16 || sid[0] != 1 || sid[1] != 2 || string(sid[2:8]) != "\x00\x00\x00\x00\x00\x16" || le.Uint32(sid[8:]) != kind {
		return 0, false
	}
	return le.Uint32(sid[12:]), true
}

// SIDString formats a binary SID, MS-DTYP 2.4.2.1; a malformed one gives
// "".
func SIDString(sid []byte) string {
	if sidSize(sid) != len(sid) {
		return ""
	}
	var auth uint64
	for _, c := range sid[2:8] {
		auth = auth<<8 | uint64(c)
	}
	var sb strings.Builder
	sb.WriteString("S-1-")
	sb.WriteString(strconv.FormatUint(auth, 10))
	for i := 8; i < len(sid); i += 4 {
		sb.WriteByte('-')
		sb.WriteString(strconv.FormatUint(uint64(le.Uint32(sid[i:])), 10))
	}
	return sb.String()
}

// sidSize returns the length of the SID b starts with, or -1. A SID has
// at most 15 sub-authorities, MS-DTYP 2.4.2.2.
func sidSize(b []byte) int {
	if len(b) < 8 || b[0] != 1 || b[1] > 15 || len(b) < 8+4*int(b[1]) {
		return -1
	}
	return 8 + 4*int(b[1])
}

func (d *decoder) sid() []byte {
	if d.bad {
		return nil
	}
	n := sidSize(d.b[d.off:])
	if n < 0 {
		d.bad = true
		return nil
	}
	return append([]byte(nil), d.take(n)...)
}

// PosixInfo is the POSIX part shared by the create context response,
// FILE_POSIX_INFORMATION and SMB2_FIND_POSIX_INFORMATION, 2.2.14.2.16.
type PosixInfo struct {
	NumberOfLinks uint32
	ReparseTag    uint32
	// Mode is the wire mode, see PosixMode and PosixFileMode.
	Mode uint32
	// Owner and Group are binary SIDs.
	Owner, Group []byte
}

// Encode returns the structure.
func (p *PosixInfo) Encode() []byte {
	b := le.AppendUint32(nil, p.NumberOfLinks)
	b = le.AppendUint32(b, p.ReparseTag)
	b = le.AppendUint32(b, p.Mode)
	b = append(b, p.Owner...)
	return append(b, p.Group...)
}

func (d *decoder) posix() PosixInfo {
	p := PosixInfo{NumberOfLinks: d.u32(), ReparseTag: d.u32(), Mode: d.u32()}
	p.Owner = d.sid()
	p.Group = d.sid()
	return p
}

// DecodePosixInfo decodes the create context response.
func DecodePosixInfo(b []byte) (*PosixInfo, error) {
	d := &decoder{b: b}
	p := d.posix()
	return &p, d.err()
}

// UID returns the uid of an S-1-22-1 owner.
func (p *PosixInfo) UID() (uint32, bool) { return unixID(p.Owner, 1) }

// GID returns the gid of an S-1-22-2 group.
func (p *PosixInfo) GID() (uint32, bool) { return unixID(p.Group, 2) }

// FilePosixInfo is FILE_POSIX_INFORMATION, 2.3.1.1.
type FilePosixInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime Filetime
	EndOfFile, AllocationSize                               uint64
	FileAttributes                                          uint32
	Inode                                                   uint64
	Device                                                  uint32
	PosixInfo
}

// Encode returns the structure.
func (f *FilePosixInfo) Encode() []byte {
	b := le.AppendUint64(nil, uint64(f.CreationTime))
	b = le.AppendUint64(b, uint64(f.LastAccessTime))
	b = le.AppendUint64(b, uint64(f.LastWriteTime))
	b = le.AppendUint64(b, uint64(f.ChangeTime))
	b = le.AppendUint64(b, f.EndOfFile)
	b = le.AppendUint64(b, f.AllocationSize)
	b = le.AppendUint32(b, f.FileAttributes)
	b = le.AppendUint64(b, f.Inode)
	b = le.AppendUint32(b, f.Device)
	b = le.AppendUint32(b, 0)
	return append(b, f.PosixInfo.Encode()...)
}

func (d *decoder) filePosix() FilePosixInfo {
	f := FilePosixInfo{CreationTime: Filetime(d.u64()), LastAccessTime: Filetime(d.u64()),
		LastWriteTime: Filetime(d.u64()), ChangeTime: Filetime(d.u64())}
	f.EndOfFile, f.AllocationSize = d.u64(), d.u64()
	f.FileAttributes = d.u32()
	f.Inode = d.u64()
	f.Device = d.u32()
	d.skip(4)
	f.PosixInfo = d.posix()
	return f
}

// DecodeFilePosixInfo decodes FILE_POSIX_INFORMATION.
func DecodeFilePosixInfo(b []byte) (*FilePosixInfo, error) {
	d := &decoder{b: b}
	f := d.filePosix()
	return &f, d.err()
}

// FsPosixInfo is FILE_FS_POSIX_INFORMATION, 2.3.2.1: struct statvfs.
type FsPosixInfo struct {
	OptimalTransferSize uint32
	BlockSize           uint32
	TotalBlocks         uint64
	BlocksAvailable     uint64
	UserBlocksAvailable uint64
	TotalFileNodes      uint64
	FreeFileNodes       uint64
	FsIdentifier        uint64
}

// Encode returns the 56-byte structure.
func (f *FsPosixInfo) Encode() []byte {
	b := le.AppendUint32(nil, f.OptimalTransferSize)
	b = le.AppendUint32(b, f.BlockSize)
	b = le.AppendUint64(b, f.TotalBlocks)
	b = le.AppendUint64(b, f.BlocksAvailable)
	b = le.AppendUint64(b, f.UserBlocksAvailable)
	b = le.AppendUint64(b, f.TotalFileNodes)
	b = le.AppendUint64(b, f.FreeFileNodes)
	return le.AppendUint64(b, f.FsIdentifier)
}

// DecodeFsPosixInfo decodes FILE_FS_POSIX_INFORMATION.
func DecodeFsPosixInfo(b []byte) (*FsPosixInfo, error) {
	d := &decoder{b: b}
	f := &FsPosixInfo{OptimalTransferSize: d.u32(), BlockSize: d.u32(), TotalBlocks: d.u64(), BlocksAvailable: d.u64(),
		UserBlocksAvailable: d.u64(), TotalFileNodes: d.u64(), FreeFileNodes: d.u64(), FsIdentifier: d.u64()}
	return f, d.err()
}
