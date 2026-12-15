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
	"context"
	"path"
	"strings"
	"sync"

	"github.com/PlakarKorp/go-smb/smb2"
)

// Change notification reports changes made through this server; changes
// made to a backend behind its back are not seen.

const maxBufferedEvents = 256

// notifyWait is a pending CHANGE_NOTIFY.
type notifyWait struct {
	once   sync.Once
	done   chan struct{}
	status smb2.Status
	events []smb2.NotifyEvent
}

func (n *notifyWait) finish(st smb2.Status, events []smb2.NotifyEvent) {
	n.once.Do(func() {
		n.status, n.events = st, events
		close(n.done)
	})
}

// watch is the notification state of a directory open.
type watch struct {
	filter   uint32
	tree     bool
	max      uint32 // the first request's buffer: Windows sizes the watch by it
	buf      []smb2.NotifyEvent
	overflow bool
}

func (c *conn) changeNotify(r *request) reply {
	req, err := smb2.DecodeChangeNotifyRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	if !o.isDir {
		return fail(smb2.StatusInvalidParameter)
	}
	if o.access&smb2.FileListDirectory == 0 {
		return fail(smb2.StatusAccessDenied)
	}
	if req.OutputBufferLength > maxIO {
		return fail(smb2.StatusInvalidParameter)
	}
	if c.srv.deletePending(o) {
		return fail(smb2.StatusDeletePending)
	}
	n := &notifyWait{done: make(chan struct{})}
	o.mu.Lock()
	if o.watch == nil {
		o.watch = &watch{max: req.OutputBufferLength}
	}
	w := o.watch
	w.filter, w.tree = req.CompletionFilter, req.Flags&smb2.WatchTree != 0
	limit := min(req.OutputBufferLength, w.max)
	if w.overflow || len(w.buf) > 0 {
		events, overflow := w.buf, w.overflow
		w.buf, w.overflow = nil, false
		o.mu.Unlock()
		return notifyReply(events, overflow, limit)
	}
	o.notifies = append(o.notifies, n)
	o.mu.Unlock()
	srv := c.srv
	srv.state.mu.Lock()
	srv.state.watching[o] = struct{}{}
	srv.state.mu.Unlock()
	return r.goAsync(func(ctx context.Context) reply {
		select {
		case <-n.done:
		case <-ctx.Done():
			o.mu.Lock()
			for i, x := range o.notifies {
				if x == n {
					o.notifies = append(o.notifies[:i], o.notifies[i+1:]...)
					break
				}
			}
			o.mu.Unlock()
			n.finish(smb2.StatusCancelled, nil)
		}
		if n.status != 0 {
			if n.status == smb2.StatusNotifyCleanup {
				return reply{status: n.status, body: (&smb2.BufferResponse{}).Encode()}
			}
			return fail(n.status)
		}
		return notifyReply(n.events, false, limit)
	})
}

func (s *Server) deletePending(o *open) bool {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	return o.file != nil && o.file.deletePending
}

// deletePendingNotify completes the notifies on a directory whose delete
// became pending, as Windows does.
func (s *Server) deletePendingNotify(f *file) {
	st := &s.state
	st.mu.Lock()
	var waits []*notifyWait
	if f.deletePending {
		for _, o := range f.opens {
			o.mu.Lock()
			waits = append(waits, o.notifies...)
			o.notifies = nil
			o.mu.Unlock()
		}
	}
	st.mu.Unlock()
	for _, n := range waits {
		n.finish(smb2.StatusDeletePending, nil)
	}
}

func notifyReply(events []smb2.NotifyEvent, overflow bool, max uint32) reply {
	b := smb2.EncodeNotify(events)
	if overflow || uint32(len(b)) > max {
		return reply{status: smb2.StatusNotifyEnumDir, body: (&smb2.BufferResponse{}).Encode()}
	}
	return ok((&smb2.BufferResponse{Buffer: b}).Encode())
}

// filterFor returns the completion filter bits an action matches.
func filterFor(action uint32, isDir bool) uint32 {
	switch action {
	case smb2.FileActionAdded, smb2.FileActionRemoved, smb2.FileActionRenamedOldName, smb2.FileActionRenamedNewName:
		if isDir {
			return smb2.FileNotifyChangeDirName
		}
		return smb2.FileNotifyChangeFileName
	case smb2.FileActionAddedStream, smb2.FileActionRemovedStream:
		return smb2.FileNotifyChangeStreamName
	case smb2.FileActionModifiedStream:
		return smb2.FileNotifyChangeStreamSize | smb2.FileNotifyChangeStreamWrite
	}
	return smb2.FileNotifyChangeLastWrite | smb2.FileNotifyChangeSize | smb2.FileNotifyChangeAttributes |
		smb2.FileNotifyChangeLastAccess | smb2.FileNotifyChangeCreation | smb2.FileNotifyChangeEA | smb2.FileNotifyChangeSecurity
}

type change struct {
	path   string
	action uint32
	isDir  bool
}

func (s *Server) changed(sh *Share, p string, action uint32, isDir bool) {
	s.changes(sh, []change{{p, action, isDir}})
}

// changes delivers events to the directory opens watching them.
func (s *Server) changes(sh *Share, chs []change) {
	st := &s.state
	st.mu.Lock()
	var opens []*open
	for o := range st.watching {
		if o.tree != nil && o.tree.share == sh {
			opens = append(opens, o)
		}
	}
	st.mu.Unlock()
	for _, o := range opens {
		o.mu.Lock()
		w := o.watch
		if w == nil || o.closed {
			o.mu.Unlock()
			continue
		}
		dir := strings.ToLower(o.name)
		var events []smb2.NotifyEvent
		for _, ch := range chs {
			if w.filter&filterFor(ch.action, ch.isDir) == 0 {
				continue
			}
			lp := strings.ToLower(ch.path)
			parent := strings.ToLower(path.Dir(ch.path))
			var rel string
			switch {
			case parent == dir:
				rel = path.Base(ch.path)
			case w.tree && (dir == "." || strings.HasPrefix(lp, dir+"/")):
				rel = ch.path
				if dir != "." {
					rel = ch.path[len(dir)+1:]
				}
			default:
				continue
			}
			events = append(events, smb2.NotifyEvent{Action: ch.action, Name: strings.ReplaceAll(rel, "/", `\`)})
		}
		if len(events) == 0 {
			o.mu.Unlock()
			continue
		}
		if len(o.notifies) > 0 {
			n := o.notifies[0]
			o.notifies = o.notifies[1:]
			o.mu.Unlock()
			n.finish(0, events)
			continue
		}
		if len(w.buf)+len(events) > maxBufferedEvents {
			w.buf, w.overflow = nil, true
		} else {
			w.buf = append(w.buf, events...)
		}
		o.mu.Unlock()
	}
}
