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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
)

// state is what outlives a connection: sessions (for binding and durable
// reconnects), open files, leases and byte-range locks.
type state struct {
	mu       sync.Mutex
	nextID   uint64
	sessions map[uint64]*session
	opens    map[uint64]*open
	files    map[fileKey]*file
	leases   map[leaseKey]*lease
	timers   map[*open]*time.Timer
	watching map[*open]struct{}
	// replays maps durable v2 create GUIDs to their opens, nil while the
	// create runs, for replay detection.
	replays map[replayKey]*open
}

// replayKey names a durable v2 create: the client and its create GUID.
type replayKey struct {
	client smb2.GUID
	create smb2.GUID
}

// fileKey names a file across opens: the share and its resolved path.
type fileKey struct {
	share *Share
	path  string
}

type leaseKey struct {
	client smb2.GUID
	key    smb2.GUID
}

// file is the shared state of every open on one path.
type file struct {
	key           fileKey
	opens         []*open
	locks         []*byteLock
	deletePending bool
	waiters       []chan struct{}
	// unlinked is set once the name was removed or replaced while opens
	// remained, by POSIX semantics: none of them deletes by name.
	unlinked bool
	// base is the file a stream's entry belongs to; streams are the
	// entries of a file's open streams, which keep it alive.
	base    *file
	streams []*file
	// purge deletes the file once its last stream closes: its delete
	// came while streams were open, as NTFS defers it.
	purge func() error
}

func (st *state) init() {
	st.sessions = map[uint64]*session{}
	st.opens = map[uint64]*open{}
	st.files = map[fileKey]*file{}
	st.leases = map[leaseKey]*lease{}
	st.timers = map[*open]*time.Timer{}
	st.watching = map[*open]struct{}{}
	st.replays = map[replayKey]*open{}
}

func (st *state) id() uint64 {
	st.nextID++
	return st.nextID
}

func (st *state) newID() uint64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.id()
}

// fileLocked returns the shared state of k, creating it.
func (st *state) fileLocked(k fileKey) *file {
	f := st.files[k]
	if f == nil {
		f = &file{key: k}
		st.files[k] = f
		if i := strings.IndexByte(k.path, ':'); i >= 0 {
			b := st.fileLocked(fileKey{share: k.share, path: k.path[:i]})
			f.base, b.streams = b, append(b.streams, f)
		}
	}
	return f
}

// dropLocked forgets f once nothing is open on it or on its streams, and
// returns its base's deferred delete if f was the base's last stream.
func (st *state) dropLocked(f *file) func() error {
	if len(f.opens) > 0 || len(f.streams) > 0 || st.files[f.key] != f {
		return nil
	}
	delete(st.files, f.key)
	b := f.base
	if b == nil {
		return nil
	}
	b.streams = slices.DeleteFunc(b.streams, func(x *file) bool { return x == f })
	purge := b.purge
	if len(b.streams) > 0 || len(b.opens) > 0 {
		return nil
	}
	b.purge = nil
	st.dropLocked(b)
	return purge
}

// wake releases everyone waiting on f's locks.
func (f *file) wake() {
	for _, w := range f.waiters {
		close(w)
	}
	f.waiters = nil
}

func (st *state) closeAll() {
	st.mu.Lock()
	opens := make([]*open, 0, len(st.opens))
	for _, o := range st.opens {
		opens = append(opens, o)
	}
	for o, t := range st.timers {
		t.Stop()
		delete(st.timers, o)
	}
	st.mu.Unlock()
	for _, o := range opens {
		_ = o.closeFinal() // shutting down: nobody to tell
	}
}
