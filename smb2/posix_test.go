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

package smb2_test

import (
	"bytes"
	"io/fs"
	"reflect"
	"testing"

	"github.com/PlakarKorp/go-smb/smb2"
)

func TestPosixMode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  fs.FileMode
		wire  uint32
		attrs uint32
	}{
		{"file", 0o644, 0o644, 0},
		{"dir", fs.ModeDir | 0o755, 0o755 | 1<<12, smb2.FileAttributeDirectory},
		{"symlink", fs.ModeSymlink | 0o777, 0o777 | 2<<12, 0},
		{"char device", fs.ModeDevice | fs.ModeCharDevice | 0o620, 0o620 | 3<<12, 0},
		{"block device", fs.ModeDevice | 0o660, 0o660 | 4<<12, 0},
		{"fifo", fs.ModeNamedPipe | 0o600, 0o600 | 5<<12, 0},
		{"socket", fs.ModeSocket | 0o755, 0o755 | 6<<12, 0},
		{"special bits", fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky | 0o755, 0o7755, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := smb2.PosixMode(tc.mode); got != tc.wire {
				t.Fatalf("PosixMode = %#o, want %#o", got, tc.wire)
			}
			if got := smb2.PosixFileMode(tc.wire, tc.attrs); got != tc.mode {
				t.Fatalf("PosixFileMode = %v, want %v", got, tc.mode)
			}
		})
	}
	t.Run("old server directory", func(t *testing.T) {
		if got := smb2.PosixFileMode(0o755, smb2.FileAttributeDirectory); got != fs.ModeDir|0o755 {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("unknown type", func(t *testing.T) {
		if got := smb2.PosixFileMode(0o644|9<<12, 0); got != fs.ModeIrregular|0o644 {
			t.Fatalf("got %v", got)
		}
	})
}

func TestSIDs(t *testing.T) {
	for _, tc := range []struct {
		name string
		sid  []byte
		str  string
	}{
		{"user", smb2.UnixUserSID(1000), "S-1-22-1-1000"},
		{"group", smb2.UnixGroupSID(50), "S-1-22-2-50"},
		{"null", smb2.NullSID, "S-1-0-0"},
		{"truncated", smb2.UnixUserSID(1)[:15], ""},
		{"trailing", append(smb2.UnixUserSID(1), 0), ""},
		{"revision", []byte{2, 0, 0, 0, 0, 0, 0, 1}, ""},
		{"too many", append([]byte{1, 16, 0, 0, 0, 0, 0, 5}, make([]byte, 64)...), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := smb2.SIDString(tc.sid); got != tc.str {
				t.Fatalf("SIDString = %q, want %q", got, tc.str)
			}
		})
	}
}

func TestPosixIDs(t *testing.T) {
	for _, tc := range []struct {
		name         string
		owner, group []byte
		uid, gid     uint32
		ok           bool
	}{
		{"unix", smb2.UnixUserSID(1000), smb2.UnixGroupSID(100), 1000, 100, true},
		{"swapped", smb2.UnixGroupSID(1000), smb2.UnixUserSID(100), 0, 0, false},
		{"null", smb2.NullSID, smb2.NullSID, 0, 0, false},
		{"other authority", []byte{1, 2, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 1, 0, 0, 0}, nil, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &smb2.PosixInfo{Owner: tc.owner, Group: tc.group}
			uid, uok := p.UID()
			gid, gok := p.GID()
			if uid != tc.uid || gid != tc.gid || uok != tc.ok || gok != tc.ok {
				t.Fatalf("UID %d %v, GID %d %v", uid, uok, gid, gok)
			}
		})
	}
}

func posixSample() smb2.PosixInfo {
	return smb2.PosixInfo{NumberOfLinks: 2, ReparseTag: smb2.ReparseTagNFS, Mode: 0o640 | 5<<12,
		Owner: smb2.UnixUserSID(1000), Group: smb2.UnixGroupSID(1000)}
}

func TestPosixInfo(t *testing.T) {
	p := posixSample()
	b := p.Encode()
	if len(b) != 12+16+16 {
		t.Fatalf("len %d", len(b))
	}
	got, err := smb2.DecodePosixInfo(b)
	if err != nil || !reflect.DeepEqual(*got, p) {
		t.Fatalf("got %+v, %v", got, err)
	}
	for _, n := range []int{0, 11, 12, 27, 28, 43} {
		if _, err := smb2.DecodePosixInfo(b[:n]); err == nil {
			t.Errorf("decoded %d bytes", n)
		}
	}
	bad := append([]byte(nil), b...)
	bad[13] = 16 // owner sub-authority count beyond 15
	if _, err := smb2.DecodePosixInfo(bad); err == nil {
		t.Error("decoded a SID with 16 sub-authorities")
	}
}

func TestFilePosixInfo(t *testing.T) {
	f := &smb2.FilePosixInfo{CreationTime: 1, LastAccessTime: 2, LastWriteTime: 3, ChangeTime: 4, EndOfFile: 5,
		AllocationSize: 4096, FileAttributes: smb2.FileAttributeArchive, Inode: 77, Device: 9, PosixInfo: posixSample()}
	b := f.Encode()
	if len(b) != 80+32 {
		t.Fatalf("len %d", len(b))
	}
	if le.Uint64(b[52:]) != 77 || le.Uint32(b[60:]) != 9 || le.Uint32(b[68:]) != 2 {
		t.Fatal("fields out of place")
	}
	got, err := smb2.DecodeFilePosixInfo(b)
	if err != nil || !reflect.DeepEqual(got, f) {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := smb2.DecodeFilePosixInfo(b[:79]); err == nil {
		t.Fatal("decoded a truncated structure")
	}
}

func TestFsPosixInfo(t *testing.T) {
	f := &smb2.FsPosixInfo{OptimalTransferSize: 1 << 20, BlockSize: 4096, TotalBlocks: 100, BlocksAvailable: 50,
		UserBlocksAvailable: 40, TotalFileNodes: 1000, FreeFileNodes: 900, FsIdentifier: 0xabcdef}
	b := f.Encode()
	if len(b) != 56 {
		t.Fatalf("len %d", len(b))
	}
	got, err := smb2.DecodeFsPosixInfo(b)
	if err != nil || *got != *f {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := smb2.DecodeFsPosixInfo(b[:55]); err == nil {
		t.Fatal("decoded a truncated structure")
	}
}

func TestPosixDirEntries(t *testing.T) {
	p := posixSample()
	entries := []smb2.DirEntry{
		{FileIndex: 1, CreationTime: 1, LastAccessTime: 2, LastWriteTime: 3, ChangeTime: 4, EndOfFile: 5, AllocationSize: 4096,
			FileAttributes: smb2.FileAttributeArchive, FileID: 42, Device: 7, Posix: &p, Name: "Case:Sensitive?"},
		{FileIndex: 2, FileAttributes: smb2.FileAttributeDirectory, FileID: 43, Posix: &smb2.PosixInfo{Mode: 0o755 | 1<<12,
			Owner: smb2.NullSID, Group: smb2.NullSID}, Name: "d"},
	}
	b, n := smb2.EncodeDirEntries(smb2.FilePosixInformation, entries, 1<<16)
	if n != 2 {
		t.Fatalf("encoded %d", n)
	}
	got, err := smb2.DecodeDirEntries(smb2.FilePosixInformation, b)
	if err != nil || !reflect.DeepEqual(got, entries) {
		t.Fatalf("got %+v, %v", got, err)
	}
	// The encoder fills a missing Posix with zeros, which decode as
	// malformed SIDs: callers always set it.
	z, _ := smb2.EncodeDirEntries(smb2.FilePosixInformation, []smb2.DirEntry{{Name: "x"}}, 1<<16)
	if _, err := smb2.DecodeDirEntries(smb2.FilePosixInformation, z); err == nil {
		t.Fatal("decoded an entry without SIDs")
	}
	t.Run("rejects", func(t *testing.T) {
		short := append([]byte(nil), b...)
		le.PutUint32(short, 8) // next inside the first entry
		for name, buf := range map[string][]byte{"truncated": b[:100], "next too small": short, "name past end": b[:len(b)-2]} {
			if _, err := smb2.DecodeDirEntries(smb2.FilePosixInformation, buf); err == nil {
				t.Errorf("%s: decoded", name)
			}
		}
	})
	if !bytes.Contains(b, smb2.EncodeUTF16("Case:Sensitive?")) {
		t.Fatal("name missing")
	}
}
