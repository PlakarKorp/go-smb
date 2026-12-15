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
	"hash/fnv"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
)

// target is a parsed CREATE name.
type target struct {
	path   string // slash-separated, resolved case, "." for the root
	stream string // "" for the default data stream
	info   *vfs.Info
}

const gmtLayout = "@GMT-2006.01.02-15.04.05"

// parseName splits an SMB name into components, a stream and an @GMT
// snapshot token, rejecting what no backend should see.
func parseName(name string) (comps []string, stream string, snap time.Time, st smb2.Status) {
	// Samba takes a slash for a separator too; no backend name holds one.
	name = strings.Trim(strings.ReplaceAll(name, "/", `\`), `\`)
	if name == "" {
		return nil, "", snap, 0
	}
	for _, comp := range strings.Split(name, `\`) {
		switch {
		case comp == ".." && len(comps) == 0:
			return nil, "", snap, smb2.StatusObjectPathSyntaxBad
		case comp == "..":
			comps = comps[:len(comps)-1]
			continue
		case comp == "" || comp == ".":
			return nil, "", snap, smb2.StatusObjectNameInvalid
		case strings.ContainsAny(strings.SplitN(comp, ":", 2)[0], "<>\"|?*\x00"), strings.ContainsRune(comp, 0):
			return nil, "", snap, smb2.StatusObjectNameInvalid
		case len(comp) > 255:
			return nil, "", snap, smb2.StatusNameTooLong
		}
		comps = append(comps, comp)
	}
	if len(comps) == 0 {
		return nil, "", snap, 0
	}
	if t, err := time.Parse(gmtLayout, comps[0]); err == nil {
		snap = t
		comps = comps[1:]
	}
	for i, comp := range comps {
		j := strings.IndexByte(comp, ':')
		if j < 0 {
			continue
		}
		if i != len(comps)-1 {
			return nil, "", snap, smb2.StatusObjectNameInvalid
		}
		stream = comp[j+1:]
		comps[i] = comp[:j]
		if k := strings.IndexByte(stream, ':'); k >= 0 {
			if !strings.EqualFold(stream[k+1:], "$DATA") {
				return nil, "", snap, smb2.StatusObjectNameInvalid
			}
			stream = stream[:k]
		}
		if comps[i] == "" && stream != "" {
			return nil, "", snap, smb2.StatusObjectNameInvalid
		}
	}
	return comps, stream, snap, 0
}

// resolve walks comps case-insensitively. A missing last component gives
// a target with nil info; a missing directory fails.
func resolve(fsys vfs.FS, comps []string) (*target, smb2.Status) {
	cur := "."
	var info *vfs.Info
	for i, comp := range comps {
		cand := path.Join(cur, comp)
		fi, err := fsys.Stat(cand)
		mangled := strings.ContainsRune(comp, '~')
		ffs, fold := fsys.(vfs.FoldFS)
		if err != nil && errors.Is(err, fs.ErrNotExist) && fold && !mangled {
			if name, lerr := ffs.LookupFold(cur, comp); lerr == nil {
				cand = path.Join(cur, name)
				fi, err = fsys.Stat(cand)
			}
		} else if err != nil && errors.Is(err, fs.ErrNotExist) {
			if parent, perr := fsys.ReadDir(cur); perr == nil {
				for _, e := range parent {
					if strings.EqualFold(e.Name, comp) ||
						mangled && strings.EqualFold(shortName(e.Name, fileIndex(e, path.Join(cur, e.Name))), comp) {
						cand = path.Join(cur, e.Name)
						fi, err = e, nil
						break
					}
				}
			}
		}
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				return nil, statusOf(err)
			}
			if i != len(comps)-1 {
				return nil, smb2.StatusObjectPathNotFound
			}
			return &target{path: cand}, 0
		}
		if i != len(comps)-1 && !fi.Mode.IsDir() && fi.Mode&fs.ModeSymlink == 0 {
			return nil, smb2.StatusObjectPathNotFound
		}
		cur, info = cand, fi
	}
	if info == nil {
		fi, err := fsys.Stat(".")
		if err != nil {
			return nil, statusOf(err)
		}
		info = fi
	}
	return &target{path: cur, info: info}, 0
}

// tunnel remembers which long name an 8.3 name stood for, so a file
// deleted and created again by its short name gets its long name back,
// like NTFS name tunneling.
type tunnel struct {
	mu    sync.Mutex
	names map[string]tunneled
}

type tunneled struct {
	long string
	at   time.Time
}

const (
	tunnelTTL = 15 * time.Second
	tunnelMax = 1024
)

func (t *tunnel) remember(short, long string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.names) >= tunnelMax {
		t.names = nil
	}
	if t.names == nil {
		t.names = map[string]tunneled{}
	}
	t.names[strings.ToLower(short)] = tunneled{long, time.Now()}
}

func (t *tunnel) lookup(short string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.names[strings.ToLower(short)]
	return e.long, ok && time.Since(e.at) < tunnelTTL
}

// statusOf maps a backend error to an NTSTATUS.
func statusOf(err error) smb2.Status {
	var st smb2.Status
	switch {
	case err == nil:
		return smb2.StatusSuccess
	case errors.As(err, &st):
		return st
	case errors.Is(err, fs.ErrNotExist):
		return smb2.StatusObjectNameNotFound
	case errors.Is(err, fs.ErrExist):
		return smb2.StatusObjectNameCollision
	case errors.Is(err, fs.ErrPermission):
		return smb2.StatusAccessDenied
	case errors.Is(err, vfs.ErrNotEmpty):
		return smb2.StatusDirectoryNotEmpty
	case errors.Is(err, vfs.ErrIsDir):
		return smb2.StatusFileIsADirectory
	case errors.Is(err, vfs.ErrNotDir):
		return smb2.StatusNotADirectory
	case errors.Is(err, vfs.ErrNotSupported), errors.Is(err, errors.ErrUnsupported):
		return smb2.StatusNotSupported
	case errors.Is(err, vfs.ErrNoSpace):
		return smb2.StatusDiskFull
	case errors.Is(err, fs.ErrInvalid):
		return smb2.StatusInvalidParameter
	}
	return smb2.StatusUnsuccessful
}

// attributes derives DOS attributes from a vfs.Info. A backend that cannot
// store them reports regular files as ARCHIVE, like a fresh NTFS file.
func attributes(fsys vfs.FS, fi *vfs.Info) uint32 {
	a := fi.Attributes &^ (smb2.FileAttributeDirectory | smb2.FileAttributeReadonly | smb2.FileAttributeReparsePoint | smb2.FileAttributeNormal)
	if fi.Mode.IsDir() {
		a |= smb2.FileAttributeDirectory | fi.Attributes&smb2.FileAttributeReadonly
	}
	if fi.Mode&fs.ModeSymlink != 0 {
		a |= smb2.FileAttributeReparsePoint
	}
	if fi.Mode.Perm()&0o222 == 0 && !fi.Mode.IsDir() {
		a |= smb2.FileAttributeReadonly
	}
	if _, ok := fsys.(vfs.AttrFS); !ok && fi.Mode.IsRegular() {
		a |= smb2.FileAttributeArchive
	}
	if a == 0 {
		a = smb2.FileAttributeNormal
	}
	return a
}

func ft(t, fallback time.Time) smb2.Filetime {
	if t.IsZero() {
		t = fallback
	}
	if t.IsZero() {
		return 0
	}
	return smb2.NewFiletime(t)
}

// times returns creation, access, write and change times.
func times(fi *vfs.Info) (c, a, w, ch smb2.Filetime) {
	return ft(fi.BirthTime, fi.ModTime), ft(fi.AccessTime, fi.ModTime), ft(fi.ModTime, time.Time{}), ft(fi.ChangeTime, fi.ModTime)
}

func allocation(fi *vfs.Info) uint64 {
	if fi.Mode.IsDir() {
		return 0
	}
	return (uint64(fi.Size) + 4095) &^ 4095
}

func size(fi *vfs.Info) uint64 {
	if fi.Mode.IsDir() {
		return 0
	}
	return uint64(fi.Size)
}

// fileIndex is a stable per-file number, from the backend or the path.
func fileIndex(fi *vfs.Info, p string) uint64 {
	if fi.FileID != 0 {
		return fi.FileID
	}
	h := fnv.New64a()
	h.Write([]byte(strings.ToLower(p)))
	return h.Sum64() >> 1
}

// winName converts a vfs path to an SMB name relative to the share.
func winName(p string) string {
	if p == "." {
		return ""
	}
	return strings.ReplaceAll(p, "/", `\`)
}

// matchPattern implements the wildcards of QUERY_DIRECTORY, including the
// DOS forms (<, >, "), case-insensitively.
func matchPattern(pattern, name string) bool {
	if pattern == "" || pattern == "*" || pattern == "*.*" {
		return true
	}
	return match([]rune(strings.ToUpper(pattern)), []rune(strings.ToUpper(name)))
}

// matchPosix is matchPattern for POSIX opens: case-sensitive.
func matchPosix(pattern, name string) bool {
	if pattern == "*" {
		return true
	}
	return match([]rune(pattern), []rune(name))
}

func match(p, n []rune) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for i := 0; i <= len(n); i++ {
				if match(p[1:], n[i:]) {
					return true
				}
			}
			return false
		case '<': // DOS_STAR: any run up to the last dot
			for i := 0; i <= len(n); i++ {
				if match(p[1:], n[i:]) {
					return true
				}
				if i < len(n) && n[i] == '.' && !strings.ContainsRune(string(n[i+1:]), '.') {
					return match(p[1:], n[i:])
				}
			}
			return false
		case '?':
			if len(n) == 0 {
				return false
			}
		case '>': // DOS_QM: any char, or none at a dot or the end
			if len(n) == 0 || n[0] == '.' {
				return match(p[1:], n)
			}
		case '"': // DOS_DOT: a dot, or nothing at the end
			if len(n) == 0 {
				return match(p[1:], n)
			}
			if n[0] != '.' {
				return false
			}
		default:
			if len(n) == 0 || n[0] != p[0] {
				return false
			}
		}
		p, n = p[1:], n[1:]
	}
	return len(n) == 0
}
