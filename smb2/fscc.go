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

import "time"

// Filetime is a Windows FILETIME: 100ns intervals since 1601-01-01 UTC.
type Filetime uint64

const unixEpochFiletime = 116444736000000000

// Time converts f to a time.Time. Zero stays the zero time.
func (f Filetime) Time() time.Time {
	if f == 0 {
		return time.Time{}
	}
	d := int64(f) - unixEpochFiletime
	return time.Unix(d/1e7, d%1e7*100).UTC()
}

// NewFiletime converts t; the zero time becomes 0 ("do not change" in SET_INFO).
func NewFiletime(t time.Time) Filetime {
	if t.IsZero() {
		return 0
	}
	return Filetime(t.Unix()*1e7 + int64(t.Nanosecond()/100) + unixEpochFiletime)
}

// FileBasicInfo is FILE_BASIC_INFORMATION, MS-FSCC 2.4.7.
type FileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime Filetime
	FileAttributes                                          uint32
}

// Encode returns the 40-byte structure.
func (f *FileBasicInfo) Encode() []byte {
	b := le.AppendUint64(nil, uint64(f.CreationTime))
	b = le.AppendUint64(b, uint64(f.LastAccessTime))
	b = le.AppendUint64(b, uint64(f.LastWriteTime))
	b = le.AppendUint64(b, uint64(f.ChangeTime))
	b = le.AppendUint32(b, f.FileAttributes)
	return le.AppendUint32(b, 0)
}

func (d *decoder) basic() FileBasicInfo {
	f := FileBasicInfo{Filetime(d.u64()), Filetime(d.u64()), Filetime(d.u64()), Filetime(d.u64()), d.u32()}
	d.skip(4)
	return f
}

// DecodeFileBasicInfo decodes FILE_BASIC_INFORMATION.
func DecodeFileBasicInfo(b []byte) (*FileBasicInfo, error) {
	d := &decoder{b: b}
	f := d.basic()
	return &f, d.err()
}

// FileStandardInfo is FILE_STANDARD_INFORMATION, MS-FSCC 2.4.41.
type FileStandardInfo struct {
	AllocationSize, EndOfFile uint64
	NumberOfLinks             uint32
	DeletePending, Directory  bool
}

// Encode returns the 24-byte structure.
func (f *FileStandardInfo) Encode() []byte {
	b := le.AppendUint64(nil, f.AllocationSize)
	b = le.AppendUint64(b, f.EndOfFile)
	b = le.AppendUint32(b, f.NumberOfLinks)
	return append(b, boolByte(f.DeletePending), boolByte(f.Directory), 0, 0)
}

func boolByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

func (d *decoder) standard() FileStandardInfo {
	f := FileStandardInfo{AllocationSize: d.u64(), EndOfFile: d.u64(), NumberOfLinks: d.u32()}
	f.DeletePending, f.Directory = d.u8() != 0, d.u8() != 0
	d.skip(2)
	return f
}

// DecodeFileStandardInfo decodes FILE_STANDARD_INFORMATION.
func DecodeFileStandardInfo(b []byte) (*FileStandardInfo, error) {
	d := &decoder{b: b}
	f := d.standard()
	return &f, d.err()
}

// FileAllInfo is FILE_ALL_INFORMATION, MS-FSCC 2.4.2.
type FileAllInfo struct {
	Basic       FileBasicInfo
	Standard    FileStandardInfo
	IndexNumber uint64
	EaSize      uint32
	AccessFlags uint32
	Position    uint64
	Mode        uint32
	Alignment   uint32
	Name        string
}

// Encode returns the structure.
func (f *FileAllInfo) Encode() []byte {
	name := EncodeUTF16(f.Name)
	b := append(f.Basic.Encode(), f.Standard.Encode()...)
	b = le.AppendUint64(b, f.IndexNumber)
	b = le.AppendUint32(b, f.EaSize)
	b = le.AppendUint32(b, f.AccessFlags)
	b = le.AppendUint64(b, f.Position)
	b = le.AppendUint32(b, f.Mode)
	b = le.AppendUint32(b, f.Alignment)
	b = le.AppendUint32(b, uint32(len(name)))
	return append(b, name...)
}

// DecodeFileAllInfo decodes FILE_ALL_INFORMATION. A truncated name, as
// servers send when the buffer is short, is tolerated.
func DecodeFileAllInfo(b []byte) (*FileAllInfo, error) {
	d := &decoder{b: b}
	f := &FileAllInfo{Basic: d.basic(), Standard: d.standard()}
	f.IndexNumber = d.u64()
	f.EaSize = d.u32()
	f.AccessFlags = d.u32()
	f.Position = d.u64()
	f.Mode = d.u32()
	f.Alignment = d.u32()
	n := int(d.u32())
	if err := d.err(); err != nil {
		return nil, err
	}
	f.Name = DecodeUTF16(b[d.off:min(d.off+n, len(b))])
	return f, nil
}

// FileNetworkOpenInfo is FILE_NETWORK_OPEN_INFORMATION, MS-FSCC 2.4.29.
type FileNetworkOpenInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime Filetime
	AllocationSize, EndOfFile                               uint64
	FileAttributes                                          uint32
}

// Encode returns the 56-byte structure.
func (f *FileNetworkOpenInfo) Encode() []byte {
	b := le.AppendUint64(nil, uint64(f.CreationTime))
	b = le.AppendUint64(b, uint64(f.LastAccessTime))
	b = le.AppendUint64(b, uint64(f.LastWriteTime))
	b = le.AppendUint64(b, uint64(f.ChangeTime))
	b = le.AppendUint64(b, f.AllocationSize)
	b = le.AppendUint64(b, f.EndOfFile)
	b = le.AppendUint32(b, f.FileAttributes)
	return le.AppendUint32(b, 0)
}

// DecodeFileNetworkOpenInfo decodes FILE_NETWORK_OPEN_INFORMATION.
func DecodeFileNetworkOpenInfo(b []byte) (*FileNetworkOpenInfo, error) {
	d := &decoder{b: b}
	f := &FileNetworkOpenInfo{Filetime(d.u64()), Filetime(d.u64()), Filetime(d.u64()), Filetime(d.u64()), d.u64(), d.u64(), d.u32()}
	return f, d.err()
}

// DirEntry is one entry of a directory listing, the union of the fields of
// the FILE_*_DIRECTORY_INFORMATION classes, MS-FSCC 2.4.
type DirEntry struct {
	FileIndex                                               uint32
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime Filetime
	EndOfFile, AllocationSize                               uint64
	FileAttributes                                          uint32
	EaSize                                                  uint32
	ShortName                                               string
	FileID                                                  uint64
	Name                                                    string
	// Device and Posix are the extra fields of FilePosixInformation,
	// where FileID is the inode; Posix is nil in the other classes.
	Device uint32
	Posix  *PosixInfo
}

// dirFixed returns the fixed size before the name of a directory class.
func dirFixed(class uint8) int {
	switch class {
	case FileDirectoryInformation:
		return 64
	case FileFullDirectoryInformation:
		return 68
	case FileBothDirectoryInformation:
		return 94
	case FileIdFullDirectoryInformation:
		return 80
	case FileIdBothDirectoryInformation:
		return 104
	case FileNamesInformation:
		return 12
	}
	return -1
}

// EncodeDirEntries encodes entries in class, each 8-byte aligned. It stops
// before exceeding max bytes and returns how many entries it encoded.
func EncodeDirEntries(class uint8, entries []DirEntry, max int) ([]byte, int) {
	var b []byte
	last := -1
	for i, e := range entries {
		rec := encodeDirEntry(class, &e)
		start := pad8(len(b))
		if start+len(rec) > max {
			return b, i
		}
		for len(b) < start {
			b = append(b, 0)
		}
		if last >= 0 {
			le.PutUint32(b[last:], uint32(start-last))
		}
		last = start
		b = append(b, rec...)
	}
	return b, len(entries)
}

func encodeDirEntry(class uint8, e *DirEntry) []byte {
	name := EncodeUTF16(e.Name)
	b := le.AppendUint32(nil, 0)
	b = le.AppendUint32(b, e.FileIndex)
	if class == FilePosixInformation {
		p := FilePosixInfo{CreationTime: e.CreationTime, LastAccessTime: e.LastAccessTime, LastWriteTime: e.LastWriteTime,
			ChangeTime: e.ChangeTime, EndOfFile: e.EndOfFile, AllocationSize: e.AllocationSize, FileAttributes: e.FileAttributes,
			Inode: e.FileID, Device: e.Device}
		if e.Posix != nil {
			p.PosixInfo = *e.Posix
		}
		b = append(b, p.Encode()...)
		b = le.AppendUint32(b, uint32(len(name)))
		return append(b, name...)
	}
	if class == FileNamesInformation {
		b = le.AppendUint32(b, uint32(len(name)))
		return append(b, name...)
	}
	b = le.AppendUint64(b, uint64(e.CreationTime))
	b = le.AppendUint64(b, uint64(e.LastAccessTime))
	b = le.AppendUint64(b, uint64(e.LastWriteTime))
	b = le.AppendUint64(b, uint64(e.ChangeTime))
	b = le.AppendUint64(b, e.EndOfFile)
	b = le.AppendUint64(b, e.AllocationSize)
	b = le.AppendUint32(b, e.FileAttributes)
	b = le.AppendUint32(b, uint32(len(name)))
	if class == FileDirectoryInformation {
		return append(b, name...)
	}
	b = le.AppendUint32(b, e.EaSize)
	switch class {
	case FileBothDirectoryInformation, FileIdBothDirectoryInformation:
		short := EncodeUTF16(e.ShortName)
		if len(short) > 24 {
			short = short[:24]
		}
		b = append(b, byte(len(short)), 0)
		b = append(b, short...)
		b = append(b, make([]byte, 24-len(short))...)
		if class == FileIdBothDirectoryInformation {
			b = le.AppendUint16(b, 0)
			b = le.AppendUint64(b, e.FileID)
		}
	case FileIdFullDirectoryInformation:
		b = le.AppendUint32(b, 0)
		b = le.AppendUint64(b, e.FileID)
	}
	return append(b, name...)
}

// DecodeDirEntries decodes a QUERY_DIRECTORY output buffer.
func DecodeDirEntries(class uint8, b []byte) ([]DirEntry, error) {
	if class == FilePosixInformation {
		return decodePosixDirEntries(b)
	}
	fixed := dirFixed(class)
	if fixed < 0 {
		return nil, ErrMalformed
	}
	var out []DirEntry
	for off := 0; off < len(b); {
		d := &decoder{b: b, off: off}
		next := int(d.u32())
		e := DirEntry{FileIndex: d.u32()}
		var nameLen int
		if class == FileNamesInformation {
			nameLen = int(d.u32())
		} else {
			e.CreationTime, e.LastAccessTime = Filetime(d.u64()), Filetime(d.u64())
			e.LastWriteTime, e.ChangeTime = Filetime(d.u64()), Filetime(d.u64())
			e.EndOfFile, e.AllocationSize = d.u64(), d.u64()
			e.FileAttributes = d.u32()
			nameLen = int(d.u32())
			if class != FileDirectoryInformation {
				e.EaSize = d.u32()
			}
			switch class {
			case FileBothDirectoryInformation, FileIdBothDirectoryInformation:
				sl := int(d.u8())
				d.skip(1)
				e.ShortName = DecodeUTF16(d.take(24)[:min(sl, 24)])
				if class == FileIdBothDirectoryInformation {
					d.skip(2)
					e.FileID = d.u64()
				}
			case FileIdFullDirectoryInformation:
				d.skip(4)
				e.FileID = d.u64()
			}
		}
		e.Name = DecodeUTF16(d.at(off+fixed, nameLen))
		if err := d.err(); err != nil {
			return nil, err
		}
		out = append(out, e)
		if next == 0 {
			break
		}
		if next < fixed {
			return nil, ErrMalformed
		}
		off += next
	}
	return out, nil
}

// decodePosixDirEntries decodes SMB2_FIND_POSIX_INFORMATION entries,
// whose SIDs make each one variable before the name.
func decodePosixDirEntries(b []byte) ([]DirEntry, error) {
	var out []DirEntry
	for off := 0; off < len(b); {
		d := &decoder{b: b, off: off}
		next := int(d.u32())
		e := DirEntry{FileIndex: d.u32()}
		p := d.filePosix()
		e.Name = DecodeUTF16(d.take(int(d.u32())))
		if err := d.err(); err != nil {
			return nil, err
		}
		e.CreationTime, e.LastAccessTime, e.LastWriteTime, e.ChangeTime = p.CreationTime, p.LastAccessTime, p.LastWriteTime, p.ChangeTime
		e.EndOfFile, e.AllocationSize, e.FileAttributes = p.EndOfFile, p.AllocationSize, p.FileAttributes
		e.FileID, e.Device, e.Posix = p.Inode, p.Device, &p.PosixInfo
		out = append(out, e)
		if next == 0 {
			break
		}
		if next < d.off-off {
			return nil, ErrMalformed
		}
		off += next
	}
	return out, nil
}

// FileRenameInfo is FILE_RENAME_INFORMATION_TYPE_2, MS-FSCC 2.4.37.2; also
// used for FileLinkInformation.
type FileRenameInfo struct {
	ReplaceIfExists bool
	RootDirectory   uint64
	FileName        string
}

// Encode returns the structure.
func (f *FileRenameInfo) Encode() []byte {
	name := EncodeUTF16(f.FileName)
	b := []byte{boolByte(f.ReplaceIfExists), 0, 0, 0, 0, 0, 0, 0}
	b = le.AppendUint64(b, f.RootDirectory)
	b = le.AppendUint32(b, uint32(len(name)))
	return append(b, name...)
}

// DecodeFileRenameInfo decodes the structure.
func DecodeFileRenameInfo(b []byte) (*FileRenameInfo, error) {
	d := &decoder{b: b}
	f := &FileRenameInfo{ReplaceIfExists: d.u8() != 0}
	d.skip(7)
	f.RootDirectory = d.u64()
	n := int(d.u32())
	f.FileName = DecodeUTF16(d.take(n))
	return f, d.err()
}

// StreamInfo is one FILE_STREAM_INFORMATION entry, MS-FSCC 2.4.43.
type StreamInfo struct {
	Name           string
	Size           uint64
	AllocationSize uint64
}

// EncodeStreams encodes stream entries.
func EncodeStreams(streams []StreamInfo) []byte {
	var b []byte
	last := -1
	for _, s := range streams {
		start := pad8(len(b))
		for len(b) < start {
			b = append(b, 0)
		}
		if last >= 0 {
			le.PutUint32(b[last:], uint32(start-last))
		}
		last = start
		name := EncodeUTF16(s.Name)
		b = le.AppendUint32(b, 0)
		b = le.AppendUint32(b, uint32(len(name)))
		b = le.AppendUint64(b, s.Size)
		b = le.AppendUint64(b, s.AllocationSize)
		b = append(b, name...)
	}
	return b
}

// DecodeStreams decodes FILE_STREAM_INFORMATION entries.
func DecodeStreams(b []byte) ([]StreamInfo, error) {
	var out []StreamInfo
	for off := 0; off < len(b); {
		d := &decoder{b: b, off: off}
		next := int(d.u32())
		n := int(d.u32())
		s := StreamInfo{Size: d.u64(), AllocationSize: d.u64()}
		s.Name = DecodeUTF16(d.take(n))
		if err := d.err(); err != nil {
			return nil, err
		}
		out = append(out, s)
		if next == 0 {
			break
		}
		if next < 24 {
			return nil, ErrMalformed
		}
		off += next
	}
	return out, nil
}

// EA is one extended attribute, FILE_FULL_EA_INFORMATION, MS-FSCC 2.4.15.
type EA struct {
	Name  string
	Value []byte
	Flags uint8
}

// EncodeEAs encodes extended attributes, each 4-byte aligned.
func EncodeEAs(eas []EA) []byte {
	var b []byte
	last := -1
	for _, e := range eas {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		if last >= 0 {
			le.PutUint32(b[last:], uint32(len(b)-last))
		}
		last = len(b)
		b = le.AppendUint32(b, 0)
		b = append(b, e.Flags, byte(len(e.Name)))
		b = le.AppendUint16(b, uint16(len(e.Value)))
		b = append(b, e.Name...)
		b = append(b, 0)
		b = append(b, e.Value...)
	}
	return b
}

// DecodeEAs decodes FILE_FULL_EA_INFORMATION entries.
func DecodeEAs(b []byte) ([]EA, error) {
	var out []EA
	for off := 0; off < len(b); {
		d := &decoder{b: b, off: off}
		next := int(d.u32())
		e := EA{Flags: d.u8()}
		nl := int(d.u8())
		vl := int(d.u16())
		e.Name = string(d.take(nl))
		d.skip(1)
		e.Value = append([]byte(nil), d.take(vl)...)
		if err := d.err(); err != nil {
			return nil, err
		}
		out = append(out, e)
		if next == 0 {
			break
		}
		off += next
	}
	return out, nil
}

// FsSizeInfo is FILE_FS_FULL_SIZE_INFORMATION, MS-FSCC 2.5.4. The plain
// FILE_FS_SIZE_INFORMATION is its first 24 bytes without the caller field.
type FsSizeInfo struct {
	TotalAllocationUnits     uint64
	CallerAvailableUnits     uint64
	ActualAvailableUnits     uint64
	SectorsPerAllocationUnit uint32
	BytesPerSector           uint32
}

// EncodeFull returns FILE_FS_FULL_SIZE_INFORMATION.
func (f *FsSizeInfo) EncodeFull() []byte {
	b := le.AppendUint64(nil, f.TotalAllocationUnits)
	b = le.AppendUint64(b, f.CallerAvailableUnits)
	b = le.AppendUint64(b, f.ActualAvailableUnits)
	b = le.AppendUint32(b, f.SectorsPerAllocationUnit)
	return le.AppendUint32(b, f.BytesPerSector)
}

// EncodeSize returns FILE_FS_SIZE_INFORMATION.
func (f *FsSizeInfo) EncodeSize() []byte {
	b := le.AppendUint64(nil, f.TotalAllocationUnits)
	b = le.AppendUint64(b, f.CallerAvailableUnits)
	b = le.AppendUint32(b, f.SectorsPerAllocationUnit)
	return le.AppendUint32(b, f.BytesPerSector)
}

// DecodeFsFullSizeInfo decodes FILE_FS_FULL_SIZE_INFORMATION.
func DecodeFsFullSizeInfo(b []byte) (*FsSizeInfo, error) {
	d := &decoder{b: b}
	f := &FsSizeInfo{d.u64(), d.u64(), d.u64(), d.u32(), d.u32()}
	return f, d.err()
}

// FsVolumeInfo is FILE_FS_VOLUME_INFORMATION, MS-FSCC 2.5.9.
type FsVolumeInfo struct {
	CreationTime    Filetime
	SerialNumber    uint32
	SupportsObjects bool
	Label           string
}

// Encode returns the structure.
func (f *FsVolumeInfo) Encode() []byte {
	label := EncodeUTF16(f.Label)
	b := le.AppendUint64(nil, uint64(f.CreationTime))
	b = le.AppendUint32(b, f.SerialNumber)
	b = le.AppendUint32(b, uint32(len(label)))
	b = append(b, boolByte(f.SupportsObjects), 0)
	return append(b, label...)
}

// DecodeFsVolumeInfo decodes the structure.
func DecodeFsVolumeInfo(b []byte) (*FsVolumeInfo, error) {
	d := &decoder{b: b}
	f := &FsVolumeInfo{CreationTime: Filetime(d.u64()), SerialNumber: d.u32()}
	n := int(d.u32())
	f.SupportsObjects = d.u8() != 0
	d.skip(1)
	if err := d.err(); err != nil {
		return nil, err
	}
	f.Label = DecodeUTF16(b[d.off:min(d.off+n, len(b))])
	return f, nil
}

// FsAttributeInfo is FILE_FS_ATTRIBUTE_INFORMATION, MS-FSCC 2.5.1.
type FsAttributeInfo struct {
	Attributes                 uint32
	MaximumComponentNameLength uint32
	Name                       string
}

// Filesystem attribute flags.
const (
	FileCaseSensitiveSearch        uint32 = 0x00000001
	FileCasePreservedNames         uint32 = 0x00000002
	FileUnicodeOnDisk              uint32 = 0x00000004
	FilePersistentACLs             uint32 = 0x00000008
	FileSupportsSparseFiles        uint32 = 0x00000040
	FileSupportsReparsePoints      uint32 = 0x00000080
	FileNamedStreams               uint32 = 0x00040000
	FileSupportsExtendedAttributes uint32 = 0x00800000
	FileSupportsHardLinks          uint32 = 0x00400000
)

// Encode returns the structure.
func (f *FsAttributeInfo) Encode() []byte {
	name := EncodeUTF16(f.Name)
	b := le.AppendUint32(nil, f.Attributes)
	b = le.AppendUint32(b, f.MaximumComponentNameLength)
	b = le.AppendUint32(b, uint32(len(name)))
	return append(b, name...)
}

// DecodeFsAttributeInfo decodes the structure.
func DecodeFsAttributeInfo(b []byte) (*FsAttributeInfo, error) {
	d := &decoder{b: b}
	f := &FsAttributeInfo{Attributes: d.u32(), MaximumComponentNameLength: d.u32()}
	n := int(d.u32())
	if err := d.err(); err != nil {
		return nil, err
	}
	f.Name = DecodeUTF16(b[d.off:min(d.off+n, len(b))])
	return f, nil
}

// NotifyEvent is one FILE_NOTIFY_INFORMATION entry, MS-FSCC 2.7.1.
type NotifyEvent struct {
	Action uint32
	Name   string
}

// EncodeNotify encodes events, each 4-byte aligned.
func EncodeNotify(events []NotifyEvent) []byte {
	var b []byte
	last := -1
	for _, e := range events {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		if last >= 0 {
			le.PutUint32(b[last:], uint32(len(b)-last))
		}
		last = len(b)
		name := EncodeUTF16(e.Name)
		b = le.AppendUint32(b, 0)
		b = le.AppendUint32(b, e.Action)
		b = le.AppendUint32(b, uint32(len(name)))
		b = append(b, name...)
	}
	return b
}

// DecodeNotify decodes FILE_NOTIFY_INFORMATION entries.
func DecodeNotify(b []byte) ([]NotifyEvent, error) {
	var out []NotifyEvent
	for off := 0; off < len(b); {
		d := &decoder{b: b, off: off}
		next := int(d.u32())
		e := NotifyEvent{Action: d.u32()}
		e.Name = DecodeUTF16(d.take(int(d.u32())))
		if err := d.err(); err != nil {
			return nil, err
		}
		out = append(out, e)
		if next == 0 {
			break
		}
		off += next
	}
	return out, nil
}
