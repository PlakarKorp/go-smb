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

// Package vfs is the filesystem interface the SMB server serves from.
//
// Names are slash-separated, relative to the share root, and valid in the
// sense of fs.ValidPath ("." is the root). The server never hands a
// backend a name containing ".." or a backslash.
package vfs

import (
	"errors"
	"io"
	"io/fs"
	"time"
)

// Info describes a file. Zero times are reported as unknown.
type Info struct {
	Name       string
	Size       int64
	Mode       fs.FileMode
	ModTime    time.Time
	AccessTime time.Time
	ChangeTime time.Time
	BirthTime  time.Time
	// FileID is a stable per-file number, 0 if the backend has none.
	FileID uint64
	Nlink  uint32
	// Attributes are extra DOS attributes (hidden, system, archive) the
	// backend stores; directory, read-only and reparse bits are derived
	// from Mode.
	Attributes uint32
	// Owner is the POSIX owner, nil if the backend has none.
	Owner *Owner
}

// Owner is a POSIX file owner, served by the SMB3 POSIX extensions.
type Owner struct {
	UID, GID uint32
}

// File is an open file or directory.
type File interface {
	io.ReaderAt
	io.WriterAt
	io.Closer
	Stat() (*Info, error)
	Truncate(size int64) error
	Sync() error
}

// FS is the minimal backend.
type FS interface {
	// Stat does not follow a final symlink.
	Stat(name string) (*Info, error)
	// OpenFile follows os.OpenFile semantics. Directories open read-only.
	OpenFile(name string, flag int, perm fs.FileMode) (File, error)
	ReadDir(name string) ([]*Info, error)
	Mkdir(name string, perm fs.FileMode) error
	// Remove removes a file or an empty directory.
	Remove(name string) error
	// Rename replaces newname if it exists and is not a non-empty directory.
	Rename(oldname, newname string) error
	Chtimes(name string, atime, mtime time.Time) error
	Chmod(name string, mode fs.FileMode) error
}

// SparseFile is an optional File capability: holes that read as zeros
// and hold no data, served for sparse files.
type SparseFile interface {
	// PunchHole deallocates off..off+length, which then reads as zeros;
	// the size does not change.
	PunchHole(off, length int64) error
	// AllocatedRanges lists the data ranges within off..off+length.
	AllocatedRanges(off, length int64) ([]Range, error)
}

// Range is a byte range of a file.
type Range struct {
	Offset, Length int64
}

// Optional capabilities, discovered with type assertions.
type (
	// SymlinkFS supports symbolic links.
	SymlinkFS interface {
		Symlink(target, name string) error
		Readlink(name string) (string, error)
	}
	// MknodFS creates FIFOs and sockets: mode is fs.ModeNamedPipe or
	// fs.ModeSocket with permission bits.
	MknodFS interface {
		Mknod(name string, mode fs.FileMode) error
	}
	// LinkFS supports hard links.
	LinkFS interface {
		Link(oldname, newname string) error
	}
	// XattrFS stores extended attributes, served as SMB EAs.
	XattrFS interface {
		ListXattr(name string) ([]string, error)
		GetXattr(name, attr string) ([]byte, error)
		SetXattr(name, attr string, value []byte) error
		RemoveXattr(name, attr string) error
	}
	// StreamFS stores named data streams ("file:stream").
	StreamFS interface {
		ListStreams(name string) ([]*Info, error)
		OpenStream(name, stream string, flag int) (File, error)
		RemoveStream(name, stream string) error
	}
	// FoldFS finds the entry of dir whose name matches name ignoring
	// case, faster than ReadDir: SMB names are case-insensitive.
	FoldFS interface {
		LookupFold(dir, name string) (string, error)
	}
	// CaseFS reports whether names differing only in case are distinct
	// files. Without it, the server treats them as one file.
	CaseFS interface {
		CaseSensitive() bool
	}
	// AttrFS stores DOS attributes.
	AttrFS interface {
		SetAttributes(name string, attrs uint32) error
	}
	// StatFS reports volume sizes.
	StatFS interface {
		Statfs() (*FsInfo, error)
	}
	// SecurityFS stores self-relative security descriptors.
	SecurityFS interface {
		GetSecurity(name string) ([]byte, error)
		SetSecurity(name string, sd []byte) error
	}
	// SnapshotFS exposes previous versions, served as @GMT tokens.
	SnapshotFS interface {
		Snapshots() ([]time.Time, error)
		At(t time.Time) (FS, error)
	}
)

// FsInfo describes a volume.
type FsInfo struct {
	TotalBytes     uint64
	FreeBytes      uint64
	AvailableBytes uint64
	BlockSize      uint32
}

// Errors backends return, matched with errors.Is; fs.ErrNotExist,
// fs.ErrExist and fs.ErrPermission are understood as well.
var (
	ErrNotEmpty     = errors.New("directory not empty")
	ErrIsDir        = errors.New("is a directory")
	ErrNotDir       = errors.New("not a directory")
	ErrNotSupported = errors.New("not supported")
	ErrNoSpace      = errors.New("no space left")
)
