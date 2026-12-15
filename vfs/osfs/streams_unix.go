//go:build linux || darwin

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
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/vfs"
)

// Streams are xattrs named like Samba's vfs_streams_xattr stores them, so a
// directory served by both sees the same streams.
const (
	streamPrefix = "DosStream."
	streamSuffix = ":$DATA"
)

func streamAttr(stream string) string { return streamPrefix + stream + streamSuffix }

// ListStreams implements vfs.StreamFS.
func (f *FS) ListStreams(name string) ([]*vfs.Info, error) {
	raw, err := f.listRaw(name)
	if err != nil {
		return nil, err
	}
	var out []*vfs.Info
	for _, a := range raw {
		s, ok := strings.CutPrefix(a, streamPrefix)
		if !ok {
			continue
		}
		s = strings.TrimSuffix(s, streamSuffix)
		v, err := f.GetXattr(name, a)
		if err != nil {
			continue
		}
		out = append(out, &vfs.Info{Name: s, Size: int64(len(v))})
	}
	return out, nil
}

// listRaw lists every xattr name, stream ones included.
func (f *FS) listRaw(name string) ([]string, error) {
	var names []string
	err := f.withFd(name, func(fd int) error {
		var err error
		names, err = listFd(fd)
		return err
	})
	return names, err
}

// OpenStream implements vfs.StreamFS. The stream is held in memory and
// written back on Sync and Close.
func (f *FS) OpenStream(name, stream string, flag int) (vfs.File, error) {
	v, err := f.GetXattr(name, streamAttr(stream))
	switch {
	case errors.Is(err, fs.ErrNotExist) && flag&os.O_CREATE != 0:
		v = nil
	case err != nil:
		return nil, err
	case flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		return nil, fs.ErrExist
	}
	write := flag&(os.O_WRONLY|os.O_RDWR) != 0
	trunc := flag&os.O_TRUNC != 0 && write
	if trunc {
		v = nil
	}
	s := &streamFile{fs: f, name: name, stream: stream, data: v, write: write, dirty: flag&os.O_CREATE != 0 || trunc}
	if s.dirty {
		if err := s.Sync(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// RemoveStream implements vfs.StreamFS.
func (f *FS) RemoveStream(name, stream string) error {
	return f.RemoveXattr(name, streamAttr(stream))
}

type streamFile struct {
	mu     sync.Mutex
	fs     *FS
	name   string
	stream string
	data   []byte
	write  bool
	dirty  bool
}

// maxStream bounds the memory a client can make a stream hold; xattrs are
// smaller still on most filesystems.
const maxStream = 16 << 20

// check vets an access at off..end.
func (s *streamFile) check(op string, off, end int64, write bool) error {
	switch {
	case off < 0:
		return &fs.PathError{Op: op, Path: s.name + ":" + s.stream, Err: fs.ErrInvalid}
	case write && !s.write:
		return &fs.PathError{Op: op, Path: s.name + ":" + s.stream, Err: fs.ErrPermission}
	case write && end > maxStream:
		return vfs.ErrNoSpace
	}
	return nil
}

func (s *streamFile) ReadAt(p []byte, off int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check("read", off, 0, false); err != nil {
		return 0, err
	}
	if off >= int64(len(s.data)) {
		return 0, io.EOF
	}
	n := copy(p, s.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (s *streamFile) WriteAt(p []byte, off int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check("write", off, off+int64(len(p)), true); err != nil {
		return 0, err
	}
	if end := int(off) + len(p); end > len(s.data) {
		s.data = append(s.data, make([]byte, end-len(s.data))...)
	}
	copy(s.data[off:], p)
	s.dirty = true
	return len(p), nil
}

func (s *streamFile) Stat() (*vfs.Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &vfs.Info{Name: s.stream, Size: int64(len(s.data)), Mode: 0o644, ModTime: time.Now(), Nlink: 1}, nil
}

func (s *streamFile) Truncate(size int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check("truncate", size, size, true); err != nil {
		return err
	}
	if size < int64(len(s.data)) {
		s.data = s.data[:size]
	} else {
		s.data = append(s.data, make([]byte, int(size)-len(s.data))...)
	}
	s.dirty = true
	return nil
}

func (s *streamFile) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	if err := s.fs.SetXattr(s.name, streamAttr(s.stream), s.data); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

func (s *streamFile) Close() error { return s.Sync() }
