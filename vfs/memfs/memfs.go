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

// Package memfs is an in-memory vfs.FS implementing every optional
// capability: symlinks, hard links, xattrs, streams, DOS attributes,
// security descriptors and snapshots.
package memfs

import (
	"cmp"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
)

type node struct {
	id                         uint64
	mode                       fs.FileMode
	data                       []byte
	holes                      []vfs.Range // sorted, within data
	target                     string
	children                   map[string]*node
	xattrs                     map[string][]byte
	streams                    map[string][]byte
	attrs                      uint32
	sd                         []byte
	nlink                      uint32
	atime, mtime, ctime, btime time.Time
}

// FS is an in-memory filesystem, safe for concurrent use.
type FS struct {
	mu        sync.Mutex
	root      *node
	nextID    uint64
	snapshots map[time.Time]*FS
	now       func() time.Time
	// Capacity is the reported volume size; writes beyond it fail. It
	// bounds the memory a client can make the filesystem hold.
	Capacity int64
	used     int64
}

// New returns an empty filesystem.
func New() *FS {
	f := &FS{nextID: 1, now: time.Now, Capacity: 1 << 30}
	f.root = f.newNode(fs.ModeDir | 0o755)
	return f
}

func (f *FS) newNode(mode fs.FileMode) *node {
	t := f.now()
	n := &node{id: f.nextID, mode: mode, nlink: 1, atime: t, mtime: t, ctime: t, btime: t}
	f.nextID++
	if mode.IsDir() {
		n.children = map[string]*node{}
	}
	return n
}

func split(name string) []string {
	if name == "." || name == "" {
		return nil
	}
	return strings.Split(name, "/")
}

// walk resolves name without following its final component. Intermediate
// symlinks are followed within the filesystem, up to a depth.
func (f *FS) walk(name string) (*node, error) {
	return f.walkDepth(name, 0)
}

func (f *FS) walkDepth(name string, depth int) (*node, error) {
	if depth > 16 {
		return nil, &fs.PathError{Op: "walk", Path: name, Err: fs.ErrInvalid}
	}
	n := f.root
	parts := split(name)
	for i, p := range parts {
		if !n.mode.IsDir() {
			return nil, &fs.PathError{Op: "walk", Path: name, Err: vfs.ErrNotDir}
		}
		c, ok := n.children[p]
		if !ok {
			return nil, &fs.PathError{Op: "walk", Path: name, Err: fs.ErrNotExist}
		}
		// A link mid-path is followed to its end, through links to links.
		for at := strings.Join(parts[:i+1], "/"); c.mode&fs.ModeSymlink != 0 && i < len(parts)-1; {
			t, err := linkTarget(at, c.target)
			if err != nil {
				return nil, &fs.PathError{Op: "walk", Path: name, Err: err}
			}
			depth++
			if c, err = f.walkDepth(t, depth); err != nil {
				return nil, err
			}
			at = t
		}
		n = c
	}
	return n, nil
}

// linkTarget resolves a symlink's target against the link's path,
// refusing targets outside the filesystem.
func linkTarget(link, target string) (string, error) {
	t := path.Join(path.Dir(link), target)
	if path.IsAbs(target) {
		t = strings.TrimPrefix(path.Clean(target), "/")
		if t == "" {
			t = "."
		}
	}
	if t == ".." || strings.HasPrefix(t, "../") {
		return "", fs.ErrPermission
	}
	return t, nil
}

func (f *FS) parent(name string) (*node, string, error) {
	dir, base := path.Split(name)
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "."
	}
	p, err := f.walk(dir)
	if err != nil {
		return nil, "", err
	}
	if !p.mode.IsDir() {
		return nil, "", &fs.PathError{Op: "walk", Path: name, Err: vfs.ErrNotDir}
	}
	return p, base, nil
}

func (n *node) info(name string) *vfs.Info {
	size := int64(len(n.data))
	if n.mode&fs.ModeSymlink != 0 {
		size = int64(len(n.target))
	}
	return &vfs.Info{Name: path.Base(name), Size: size, Mode: n.mode, ModTime: n.mtime, AccessTime: n.atime,
		ChangeTime: n.ctime, BirthTime: n.btime, FileID: n.id, Nlink: n.nlink, Attributes: n.attrs}
}

// Stat implements vfs.FS.
func (f *FS) Stat(name string) (*vfs.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(name)
	if err != nil {
		return nil, err
	}
	return n.info(name), nil
}

type file struct {
	fs     *FS
	n      *node
	name   string
	data   *[]byte // the file's data or one of its streams
	write  bool
	closed bool
}

// OpenFile implements vfs.FS.
func (f *FS) OpenFile(name string, flag int, perm fs.FileMode) (vfs.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(name)
	for depth := 0; err == nil && n.mode&fs.ModeSymlink != 0 && flag&os.O_EXCL == 0; depth++ {
		if depth > 16 {
			return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
		}
		t, terr := linkTarget(name, n.target)
		if terr != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: terr}
		}
		name = t
		n, err = f.walk(name)
	}
	switch {
	case err == nil && flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrExist}
	case err == nil:
	case flag&os.O_CREATE != 0 && isNotExist(err):
		p, base, perr := f.parent(name)
		if perr != nil {
			return nil, perr
		}
		n = f.newNode(perm & fs.ModePerm)
		p.children[base] = n
		p.mtime = f.now()
	default:
		return nil, err
	}
	if n.mode&fs.ModeSymlink != 0 {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	write := flag&(os.O_WRONLY|os.O_RDWR) != 0
	if n.mode.IsDir() && write {
		return nil, &fs.PathError{Op: "open", Path: name, Err: vfs.ErrIsDir}
	}
	if write && n.mode&0o200 == 0 {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	if flag&os.O_TRUNC != 0 && write {
		f.used -= int64(len(n.data))
		n.data, n.holes = nil, nil
		n.mtime = f.now()
	}
	return &file{fs: f, n: n, name: name, data: &n.data, write: write}, nil
}

func isNotExist(err error) bool {
	pe, ok := err.(*fs.PathError)
	return ok && pe.Err == fs.ErrNotExist
}

func (fl *file) ReadAt(p []byte, off int64) (int, error) {
	fl.fs.mu.Lock()
	defer fl.fs.mu.Unlock()
	return fl.readAt(p, off)
}

func (fl *file) readAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, &fs.PathError{Op: "read", Path: fl.name, Err: fs.ErrInvalid}
	}
	if fl.closed {
		return 0, fs.ErrClosed
	}
	if fl.n.mode.IsDir() {
		return 0, vfs.ErrIsDir
	}
	d := *fl.data
	if off >= int64(len(d)) {
		return 0, io.EOF
	}
	n := copy(p, d[off:])
	fl.n.atime = fl.fs.now()
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (fl *file) WriteAt(p []byte, off int64) (int, error) {
	fl.fs.mu.Lock()
	defer fl.fs.mu.Unlock()
	return fl.writeAt(p, off)
}

func (fl *file) writeAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, &fs.PathError{Op: "write", Path: fl.name, Err: fs.ErrInvalid}
	}
	if fl.closed {
		return 0, fs.ErrClosed
	}
	if !fl.write {
		return 0, fs.ErrPermission
	}
	if off > fl.fs.Capacity {
		return 0, vfs.ErrNoSpace
	}
	d := *fl.data
	if end := off + int64(len(p)); end > int64(len(d)) {
		grow := end - int64(len(d))
		if fl.fs.used+grow > fl.fs.Capacity {
			return 0, vfs.ErrNoSpace
		}
		fl.fs.used += grow
		fl.setHoles(int64(len(d)), off, true)
		d = append(d, make([]byte, grow)...)
	}
	fl.setHoles(off, off+int64(len(p)), false)
	copy(d[off:], p)
	*fl.data = d
	fl.n.mtime = fl.fs.now()
	fl.n.ctime = fl.n.mtime
	return len(p), nil
}

func (fl *file) Stat() (*vfs.Info, error) {
	fl.fs.mu.Lock()
	defer fl.fs.mu.Unlock()
	i := fl.n.info(fl.name)
	i.Size = int64(len(*fl.data))
	return i, nil
}

func (fl *file) Truncate(size int64) error {
	fl.fs.mu.Lock()
	defer fl.fs.mu.Unlock()
	return fl.truncate(size)
}

func (fl *file) truncate(size int64) error {
	if size < 0 {
		return &fs.PathError{Op: "truncate", Path: fl.name, Err: fs.ErrInvalid}
	}
	if !fl.write {
		return fs.ErrPermission
	}
	d := *fl.data
	if size < int64(len(d)) {
		fl.fs.used -= int64(len(d)) - size
		fl.setHoles(size, int64(len(d)), false)
		d = d[:size]
	} else {
		if fl.fs.used+size-int64(len(d)) > fl.fs.Capacity {
			return vfs.ErrNoSpace
		}
		fl.fs.used += size - int64(len(d))
		fl.setHoles(int64(len(d)), size, true)
		d = append(d, make([]byte, size-int64(len(d)))...)
	}
	*fl.data = d
	fl.n.mtime = fl.fs.now()
	return nil
}

func (fl *file) Sync() error { return nil }

// setHoles marks off..end of the file's data as a hole or as data;
// streams keep no holes.
func (fl *file) setHoles(off, end int64, hole bool) {
	if fl.data != &fl.n.data || end <= off {
		return
	}
	var out []vfs.Range
	for _, r := range fl.n.holes {
		rend := r.Offset + r.Length
		if rend <= off || r.Offset >= end {
			out = append(out, r)
			continue
		}
		if r.Offset < off {
			out = append(out, vfs.Range{Offset: r.Offset, Length: off - r.Offset})
		}
		if rend > end {
			out = append(out, vfs.Range{Offset: end, Length: rend - end})
		}
	}
	if hole {
		out = append(out, vfs.Range{Offset: off, Length: end - off})
	}
	slices.SortFunc(out, func(a, b vfs.Range) int { return cmp.Compare(a.Offset, b.Offset) })
	fl.n.holes = out
}

// PunchHole implements vfs.SparseFile.
func (fl *file) PunchHole(off, length int64) error {
	fl.fs.mu.Lock()
	defer fl.fs.mu.Unlock()
	switch {
	case off < 0 || length < 0:
		return &fs.PathError{Op: "punch", Path: fl.name, Err: fs.ErrInvalid}
	case fl.closed:
		return fs.ErrClosed
	case !fl.write:
		return fs.ErrPermission
	case fl.data != &fl.n.data:
		return vfs.ErrNotSupported
	}
	d := fl.n.data
	end := int64(len(d))
	if length < end-off {
		end = off + length
	}
	if off < end {
		clear(d[off:end])
		fl.setHoles(off, end, true)
		fl.n.mtime = fl.fs.now()
	}
	return nil
}

// AllocatedRanges implements vfs.SparseFile.
func (fl *file) AllocatedRanges(off, length int64) ([]vfs.Range, error) {
	fl.fs.mu.Lock()
	defer fl.fs.mu.Unlock()
	switch {
	case off < 0 || length < 0:
		return nil, &fs.PathError{Op: "ranges", Path: fl.name, Err: fs.ErrInvalid}
	case fl.closed:
		return nil, fs.ErrClosed
	case fl.data != &fl.n.data:
		return nil, vfs.ErrNotSupported
	}
	end := int64(len(fl.n.data))
	if length < end-off {
		end = off + length
	}
	var out []vfs.Range
	pos := off
	for _, h := range fl.n.holes {
		if h.Offset >= end {
			break
		}
		if h.Offset > pos {
			out = append(out, vfs.Range{Offset: pos, Length: h.Offset - pos})
		}
		pos = max(pos, h.Offset+h.Length)
	}
	if pos < end {
		out = append(out, vfs.Range{Offset: pos, Length: end - pos})
	}
	return out, nil
}

func (fl *file) Close() error {
	fl.fs.mu.Lock()
	defer fl.fs.mu.Unlock()
	if fl.closed {
		return fs.ErrClosed
	}
	fl.closed = true
	return nil
}

// ReadDir implements vfs.FS.
func (f *FS) ReadDir(name string) ([]*vfs.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(name)
	if err != nil {
		return nil, err
	}
	if !n.mode.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: vfs.ErrNotDir}
	}
	names := make([]string, 0, len(n.children))
	for k := range n.children {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([]*vfs.Info, len(names))
	for i, k := range names {
		out[i] = n.children[k].info(k)
	}
	return out, nil
}

// CaseSensitive implements vfs.CaseFS: names are kept as given.
func (f *FS) CaseSensitive() bool { return true }

// LookupFold implements vfs.FoldFS. Of names differing only in case, the
// first in sort order wins, as in ReadDir.
func (f *FS) LookupFold(dir, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(dir)
	if err != nil {
		return "", err
	}
	if !n.mode.IsDir() {
		return "", &fs.PathError{Op: "lookup", Path: dir, Err: vfs.ErrNotDir}
	}
	best := ""
	for k := range n.children {
		if strings.EqualFold(k, name) && (best == "" || k < best) {
			best = k
		}
	}
	if best == "" {
		return "", &fs.PathError{Op: "lookup", Path: path.Join(dir, name), Err: fs.ErrNotExist}
	}
	return best, nil
}

// Mkdir implements vfs.FS.
func (f *FS) Mkdir(name string, perm fs.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.walk(name); err == nil {
		return &fs.PathError{Op: "mkdir", Path: name, Err: fs.ErrExist}
	}
	p, base, err := f.parent(name)
	if err != nil {
		return err
	}
	p.children[base] = f.newNode(fs.ModeDir | perm&fs.ModePerm)
	p.mtime = f.now()
	return nil
}

// Remove implements vfs.FS.
func (f *FS) Remove(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name == "." {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrPermission}
	}
	p, base, err := f.parent(name)
	if err != nil {
		return err
	}
	n, ok := p.children[base]
	if !ok {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrNotExist}
	}
	if n.mode.IsDir() && len(n.children) > 0 {
		return &fs.PathError{Op: "remove", Path: name, Err: vfs.ErrNotEmpty}
	}
	delete(p.children, base)
	f.unlink(n)
	p.mtime = f.now()
	return nil
}

// unlink drops a name of n and gives its space back with the last one.
func (f *FS) unlink(n *node) {
	n.nlink--
	if n.nlink > 0 {
		return
	}
	f.used -= int64(len(n.data))
	for _, v := range n.streams {
		f.used -= int64(len(v))
	}
}

// Rename implements vfs.FS.
func (f *FS) Rename(oldname, newname string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op, ob, err := f.parent(oldname)
	if err != nil {
		return err
	}
	n, ok := op.children[ob]
	if !ok {
		return &fs.PathError{Op: "rename", Path: oldname, Err: fs.ErrNotExist}
	}
	np, nb, err := f.parent(newname)
	if err != nil {
		return err
	}
	if n.mode.IsDir() && (newname == oldname || strings.HasPrefix(newname, oldname+"/")) {
		return &fs.PathError{Op: "rename", Path: newname, Err: fs.ErrInvalid}
	}
	old, ok := np.children[nb]
	if ok && old == n {
		return nil // two links to one file: POSIX leaves both
	}
	if ok {
		if old.mode.IsDir() && len(old.children) > 0 {
			return &fs.PathError{Op: "rename", Path: newname, Err: vfs.ErrNotEmpty}
		}
		if old.mode.IsDir() != n.mode.IsDir() {
			return &fs.PathError{Op: "rename", Path: newname, Err: fs.ErrExist}
		}
		f.unlink(old)
	}
	delete(op.children, ob)
	np.children[nb] = n
	t := f.now()
	op.mtime, np.mtime, n.ctime = t, t, t
	return nil
}

// Chtimes implements vfs.FS.
func (f *FS) Chtimes(name string, atime, mtime time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(name)
	if err != nil {
		return err
	}
	if !atime.IsZero() {
		n.atime = atime
	}
	if !mtime.IsZero() {
		n.mtime = mtime
	}
	n.ctime = f.now()
	return nil
}

// Chmod implements vfs.FS.
func (f *FS) Chmod(name string, mode fs.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(name)
	if err != nil {
		return err
	}
	const bits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky // as os.Chmod
	n.mode = n.mode&^bits | mode&bits
	n.ctime = f.now()
	return nil
}

// Mknod implements vfs.MknodFS.
func (f *FS) Mknod(name string, mode fs.FileMode) error {
	if t := mode.Type(); t != fs.ModeNamedPipe && t != fs.ModeSocket {
		return &fs.PathError{Op: "mknod", Path: name, Err: fs.ErrInvalid}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.walk(name); err == nil {
		return &fs.PathError{Op: "mknod", Path: name, Err: fs.ErrExist}
	}
	p, base, err := f.parent(name)
	if err != nil {
		return err
	}
	p.children[base] = f.newNode(mode.Type() | mode.Perm())
	return nil
}

// Symlink implements vfs.SymlinkFS.
func (f *FS) Symlink(target, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.walk(name); err == nil {
		return &fs.PathError{Op: "symlink", Path: name, Err: fs.ErrExist}
	}
	p, base, err := f.parent(name)
	if err != nil {
		return err
	}
	n := f.newNode(fs.ModeSymlink | 0o777)
	n.target = target
	p.children[base] = n
	return nil
}

// Readlink implements vfs.SymlinkFS.
func (f *FS) Readlink(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(name)
	if err != nil {
		return "", err
	}
	if n.mode&fs.ModeSymlink == 0 {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return n.target, nil
}

// Link implements vfs.LinkFS.
func (f *FS) Link(oldname, newname string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(oldname)
	if err != nil {
		return err
	}
	if n.mode.IsDir() {
		return &fs.PathError{Op: "link", Path: oldname, Err: vfs.ErrIsDir}
	}
	if _, err := f.walk(newname); err == nil {
		return &fs.PathError{Op: "link", Path: newname, Err: fs.ErrExist}
	}
	p, base, err := f.parent(newname)
	if err != nil {
		return err
	}
	p.children[base] = n
	n.nlink++
	return nil
}

func (f *FS) withNode(name string, fn func(n *node) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(name)
	if err != nil {
		return err
	}
	return fn(n)
}

// ListXattr implements vfs.XattrFS.
func (f *FS) ListXattr(name string) ([]string, error) {
	var out []string
	err := f.withNode(name, func(n *node) error {
		for k := range n.xattrs {
			out = append(out, k)
		}
		slices.Sort(out)
		return nil
	})
	return out, err
}

// GetXattr implements vfs.XattrFS.
func (f *FS) GetXattr(name, attr string) ([]byte, error) {
	var out []byte
	err := f.withNode(name, func(n *node) error {
		v, ok := n.xattrs[attr]
		if !ok {
			return &fs.PathError{Op: "getxattr", Path: name, Err: fs.ErrNotExist}
		}
		out = slices.Clone(v)
		return nil
	})
	return out, err
}

// SetXattr implements vfs.XattrFS.
func (f *FS) SetXattr(name, attr string, value []byte) error {
	return f.withNode(name, func(n *node) error {
		if n.xattrs == nil {
			n.xattrs = map[string][]byte{}
		}
		n.xattrs[attr] = slices.Clone(value)
		return nil
	})
}

// RemoveXattr implements vfs.XattrFS.
func (f *FS) RemoveXattr(name, attr string) error {
	return f.withNode(name, func(n *node) error {
		delete(n.xattrs, attr)
		return nil
	})
}

// ListStreams implements vfs.StreamFS.
func (f *FS) ListStreams(name string) ([]*vfs.Info, error) {
	var out []*vfs.Info
	err := f.withNode(name, func(n *node) error {
		for k, v := range n.streams {
			out = append(out, &vfs.Info{Name: k, Size: int64(len(v))})
		}
		slices.SortFunc(out, func(a, b *vfs.Info) int { return strings.Compare(a.Name, b.Name) })
		return nil
	})
	return out, err
}

// OpenStream implements vfs.StreamFS.
func (f *FS) OpenStream(name, stream string, flag int) (vfs.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.walk(name)
	if err != nil {
		return nil, err
	}
	if n.streams == nil {
		n.streams = map[string][]byte{}
	}
	if _, ok := n.streams[stream]; !ok {
		if flag&os.O_CREATE == 0 {
			return nil, &fs.PathError{Op: "open", Path: name + ":" + stream, Err: fs.ErrNotExist}
		}
		n.streams[stream] = nil
	} else if flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0 {
		return nil, &fs.PathError{Op: "open", Path: name + ":" + stream, Err: fs.ErrExist}
	}
	write := flag&(os.O_WRONLY|os.O_RDWR) != 0
	if flag&os.O_TRUNC != 0 && write {
		f.used -= int64(len(n.streams[stream]))
		n.streams[stream] = nil
	}
	fl := &file{fs: f, n: n, name: stream, data: new([]byte), write: write}
	return &streamFile{file: fl, key: stream}, nil
}

// streamFile works on the node's stream map, whose values are not
// addressable: each call loads the current value and stores it back, so
// handles never write stale copies over each other.
type streamFile struct {
	*file
	key string
}

// with runs fn on the stream's current data, under the filesystem lock.
func (s *streamFile) with(fn func() error) error {
	s.fs.mu.Lock()
	defer s.fs.mu.Unlock()
	v, ok := s.n.streams[s.key]
	if !ok {
		// Removed under the handle: it keeps a private copy, which
		// takes no space on the volume.
		used := s.fs.used
		err := fn()
		s.fs.used = used
		return err
	}
	*s.data = v
	err := fn()
	if err == nil {
		s.n.streams[s.key] = *s.data
	}
	return err
}

func (s *streamFile) WriteAt(p []byte, off int64) (n int, err error) {
	err = s.with(func() error { n, err = s.writeAt(p, off); return err })
	return n, err
}

func (s *streamFile) Truncate(size int64) error {
	return s.with(func() error { return s.truncate(size) })
}

func (s *streamFile) ReadAt(p []byte, off int64) (n int, err error) {
	_ = s.with(func() error { n, err = s.readAt(p, off); return nil }) // fails only when fn does
	return n, err
}

func (s *streamFile) Stat() (*vfs.Info, error) {
	var i *vfs.Info
	_ = s.with(func() error { // fails only when fn does
		i = s.n.info(s.name)
		i.Size = int64(len(*s.data))
		return nil
	})
	return i, nil
}

// RemoveStream implements vfs.StreamFS.
func (f *FS) RemoveStream(name, stream string) error {
	return f.withNode(name, func(n *node) error {
		if _, ok := n.streams[stream]; !ok {
			return &fs.PathError{Op: "remove", Path: name + ":" + stream, Err: fs.ErrNotExist}
		}
		f.used -= int64(len(n.streams[stream]))
		delete(n.streams, stream)
		return nil
	})
}

// SetAttributes implements vfs.AttrFS.
func (f *FS) SetAttributes(name string, attrs uint32) error {
	return f.withNode(name, func(n *node) error {
		n.attrs = attrs
		return nil
	})
}

// Statfs implements vfs.StatFS.
func (f *FS) Statfs() (*vfs.FsInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	free := uint64(f.Capacity - f.used)
	return &vfs.FsInfo{TotalBytes: uint64(f.Capacity), FreeBytes: free, AvailableBytes: free, BlockSize: 4096}, nil
}

// GetSecurity implements vfs.SecurityFS.
func (f *FS) GetSecurity(name string) ([]byte, error) {
	var sd []byte
	err := f.withNode(name, func(n *node) error {
		sd = slices.Clone(n.sd)
		return nil
	})
	return sd, err
}

// SetSecurity implements vfs.SecurityFS.
func (f *FS) SetSecurity(name string, sd []byte) error {
	return f.withNode(name, func(n *node) error {
		n.sd = slices.Clone(sd)
		return nil
	})
}

// Snapshot records the current state as a previous version at t.
func (f *FS) Snapshot(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &FS{nextID: f.nextID, now: f.now, Capacity: f.Capacity, used: f.used}
	seen := map[*node]*node{}
	c.root = clone(f.root, seen)
	if f.snapshots == nil {
		f.snapshots = map[time.Time]*FS{}
	}
	f.snapshots[t.UTC().Truncate(time.Second)] = c
}

func clone(n *node, seen map[*node]*node) *node {
	if c, ok := seen[n]; ok {
		return c
	}
	c := *n
	seen[n] = &c
	c.data = slices.Clone(n.data)
	c.holes = slices.Clone(n.holes)
	c.xattrs = cloneMap(n.xattrs)
	c.streams = cloneMap(n.streams)
	if n.children != nil {
		c.children = make(map[string]*node, len(n.children))
		for k, v := range n.children {
			c.children[k] = clone(v, seen)
		}
	}
	return &c
}

func cloneMap(m map[string][]byte) map[string][]byte {
	if m == nil {
		return nil
	}
	c := make(map[string][]byte, len(m))
	for k, v := range m {
		c[k] = slices.Clone(v)
	}
	return c
}

// Snapshots implements vfs.SnapshotFS.
func (f *FS) Snapshots() ([]time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []time.Time
	for t := range f.snapshots {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b time.Time) int { return b.Compare(a) })
	return out, nil
}

// At implements vfs.SnapshotFS.
func (f *FS) At(t time.Time) (vfs.FS, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.snapshots[t.UTC().Truncate(time.Second)]
	if !ok {
		return nil, &fs.PathError{Op: "snapshot", Path: t.String(), Err: fs.ErrNotExist}
	}
	return s, nil
}
