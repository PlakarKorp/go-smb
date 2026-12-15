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

package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
)

// ErrPoolClosed is returned by a Pool after Close.
var ErrPoolClosed = errors.New("smb: pool closed")

const (
	defaultMaxReferrals = 8
	// maxCachedReferrals bounds the referral cache; a full cache starts over.
	maxCachedReferrals = 1024
	logoffTimeout      = 10 * time.Second
)

// PoolOptions configure a Pool.
type PoolOptions struct {
	// Dialer is the template of every connection. The pool sets its
	// ServerName to the server's name and its Auth to what Credentials
	// returns.
	Dialer Dialer
	// Credentials returns how to authenticate to a server, asked each time
	// the pool dials one; nil uses Dialer.Auth everywhere.
	Credentials func(ctx context.Context, server string) (Authenticator, error)
	// Addr maps a server, as named in a path or a DFS referral, to the
	// address to dial; nil dials the name on port 445.
	Addr func(server string) string
	// IdleTimeout logs off sessions unused that long with no file open
	// through the pool; 0 keeps them until Close.
	IdleTimeout time.Duration
	// MaxReferrals bounds the DFS referrals followed for one path; 0
	// means 8.
	MaxReferrals int
	// DC names a domain controller of the client's domain. When set, the
	// pool asks it for the trusted domains and their DCs, and resolves
	// \\domain\namespace through a root referral from one of those DCs,
	// MS-DFSC 3.1.4.1; every path then needs the domain list. Empty dials
	// a domain name as a server.
	DC string
}

// Pool opens UNC paths, \\server\share\path or //server/share/path, on any
// number of servers. It dials and authenticates on first use, keeps one
// session per server and one tree per share, and follows DFS referrals,
// caching them for their TTL. Use one Pool per identity. A Pool is safe
// for concurrent use.
type Pool struct {
	opts PoolOptions
	now  func() time.Time

	mu       sync.Mutex
	sessions map[string]*pooled
	refs     map[string]*referral
	lists    map[string]*nameList // "" the trusted domains, \\domain its DCs
	closed   bool
	stop     chan struct{}
	done     chan struct{}
}

// pooled is the session to one server.
type pooled struct {
	key   string
	ready chan struct{} // closed once dialing is over
	s     *Session
	err   error

	mountMu sync.Mutex
	shares  map[string]*Share

	// Guarded by Pool.mu.
	busy  int
	files []*File
	last  time.Time
}

// NewPool returns a pool; Close it to log off its sessions.
func NewPool(o PoolOptions) *Pool {
	if o.IdleTimeout <= 0 {
		return newPool(o, time.Now, nil, nil)
	}
	t := time.NewTicker(max(o.IdleTimeout/2, time.Second))
	return newPool(o, time.Now, t.C, t.Stop)
}

func newPool(o PoolOptions, now func() time.Time, tick <-chan time.Time, stopTick func()) *Pool {
	p := &Pool{opts: o, now: now, sessions: map[string]*pooled{}, refs: map[string]*referral{},
		lists: map[string]*nameList{}}
	if tick != nil {
		p.stop, p.done = make(chan struct{}), make(chan struct{})
		go p.reaper(tick, stopTick)
	}
	return p
}

func (p *Pool) reaper(tick <-chan time.Time, stopTick func()) {
	defer close(p.done)
	defer stopTick()
	for {
		select {
		case <-p.stop:
			return
		case <-tick:
			p.reap()
		}
	}
}

// reap logs off idle sessions and forgets expired referrals.
func (p *Pool) reap() {
	now := p.now()
	var idle []*Session
	p.mu.Lock()
	for k, e := range p.sessions {
		if e.s == nil {
			continue
		}
		e.files = slices.DeleteFunc(e.files, (*File).isClosed)
		if e.busy == 0 && len(e.files) == 0 && now.Sub(e.last) >= p.opts.IdleTimeout {
			delete(p.sessions, k)
			idle = append(idle, e.s)
		}
	}
	for k, r := range p.refs {
		if !now.Before(r.expires) {
			delete(p.refs, k)
		}
	}
	for k, l := range p.lists {
		if !now.Before(l.expires) {
			delete(p.lists, k)
		}
	}
	p.mu.Unlock()
	for _, s := range idle {
		_ = logoff(s) // the session is unused: nobody to tell
	}
}

func logoff(s *Session) error {
	ctx, cancel := context.WithTimeout(context.Background(), logoffTimeout)
	defer cancel()
	if err := s.Logoff(ctx); err != nil && !errors.Is(err, ErrClosed) {
		return err
	}
	return nil
}

// Close logs off every session and stops the idle reaper.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	var all []*Session
	for _, e := range p.sessions {
		if e.s != nil {
			all = append(all, e.s)
		}
	}
	clear(p.sessions)
	clear(p.refs)
	clear(p.lists)
	p.mu.Unlock()
	if p.stop != nil {
		close(p.stop)
		<-p.done
	}
	var errs []error
	for _, s := range all {
		errs = append(errs, logoff(s))
	}
	return errors.Join(errs...)
}

// acquire returns the session to server, dialing it if needed, and marks
// it busy until release.
func (p *Pool) acquire(ctx context.Context, server string) (*pooled, error) {
	key := strings.ToLower(server)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrPoolClosed
	}
	e, ok := p.sessions[key]
	if !ok {
		e = &pooled{key: key, ready: make(chan struct{}), shares: map[string]*Share{}}
		p.sessions[key] = e
	}
	e.busy++
	p.mu.Unlock()
	if !ok {
		p.dial(ctx, server, e)
	}
	select {
	case <-e.ready:
	case <-ctx.Done():
		p.release(e, nil)
		return nil, ctx.Err()
	}
	if e.err != nil {
		p.release(e, nil)
		return nil, e.err
	}
	return e, nil
}

func (p *Pool) dial(ctx context.Context, server string, e *pooled) {
	s, err := p.connect(ctx, server)
	p.mu.Lock()
	late := err == nil && p.closed
	if late {
		err = ErrPoolClosed
	}
	if err != nil {
		if p.sessions[e.key] == e {
			delete(p.sessions, e.key)
		}
		e.err = fmt.Errorf("%s: %w", server, err)
	} else {
		e.s, e.last = s, p.now()
	}
	close(e.ready)
	p.mu.Unlock()
	if late {
		_ = logoff(s) // closed while dialing: nobody uses it
	}
}

func (p *Pool) connect(ctx context.Context, server string) (*Session, error) {
	d := p.opts.Dialer
	name, _, err := net.SplitHostPort(server)
	if err != nil {
		name = server
	}
	d.ServerName = name
	if p.opts.Credentials != nil {
		auth, err := p.opts.Credentials(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("credentials: %w", err)
		}
		d.Auth = auth
	}
	addr := server
	if p.opts.Addr != nil {
		addr = p.opts.Addr(server)
	}
	return d.Dial(ctx, addr)
}

// release ends a use of e; a connection found dead drops the session.
func (p *Pool) release(e *pooled, err error) {
	dead := errors.Is(err, ErrClosed)
	p.mu.Lock()
	e.busy--
	e.last = p.now()
	if dead && p.sessions[e.key] == e {
		delete(p.sessions, e.key)
	}
	p.mu.Unlock()
	if dead {
		_ = e.s.Close() // the connection is already gone
	}
}

func (p *Pool) mount(ctx context.Context, e *pooled, share string) (*Share, error) {
	key := strings.ToLower(share)
	e.mountMu.Lock()
	defer e.mountMu.Unlock()
	if sh := e.shares[key]; sh != nil {
		return sh, nil
	}
	sh, err := e.s.Mount(ctx, share)
	if err != nil {
		return nil, err
	}
	e.shares[key] = sh
	return sh, nil
}

func (p *Pool) maxReferrals() int {
	if p.opts.MaxReferrals > 0 {
		return p.opts.MaxReferrals
	}
	return defaultMaxReferrals
}

// cached rewrites path with the longest live referral covering it.
func (p *Pool) cached(path string) (string, *referral) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, k := range cacheKeys(path) {
		if r := p.refs[k]; r != nil && now.Before(r.expires) {
			return r.rewrite(path), r
		}
	}
	return "", nil
}

// refer asks s for the referral of path, caches it and returns the path
// rewritten with its first target.
func (p *Pool) refer(ctx context.Context, s *Session, path string) (string, *referral, error) {
	consumed, refs, err := s.referral(ctx, path[1:])
	if err != nil {
		return "", nil, fmt.Errorf("referral for %s: %w", path, err)
	}
	r, err := newReferral(path, consumed, refs, p.now())
	if err != nil {
		return "", nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.refs) >= maxCachedReferrals {
		clear(p.refs)
	}
	p.refs[strings.ToLower(r.prefix)] = r
	return r.rewrite(path), r, nil
}

// failover moves r to its next target, unless every target was tried.
func (p *Pool) failover(r *referral, tried int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r == nil || tried >= len(r.targets)-1 {
		return false
	}
	r.pick = (r.pick + 1) % len(r.targets)
	return true
}

// do runs fn on the tree holding path, following DFS referrals.
func (p *Pool) do(ctx context.Context, path string, fn func(e *pooled, sh *Share, name string) error) error {
	server, share, rest, err := splitUNC(path)
	if err != nil {
		return err
	}
	cur, prev := joinUNC(server, share, rest), ""
	var from *referral
	tried := 0
	follow := func(next string, r *referral) {
		prev, cur = cur, next
		if r != from {
			from, tried = r, 0
		}
	}
	for hops := 0; ; hops++ {
		if hops > p.maxReferrals() {
			return fmt.Errorf("%s: %w", path, ErrDFSLoop)
		}
		if next, r := p.cached(cur); r != nil {
			follow(next, r)
			continue
		}
		server, share, rest, _ = splitUNC(cur) // cur is built from valid parts
		domain, err := p.domainRoot(ctx, server, share)
		if err != nil {
			return err
		}
		if domain {
			continue
		}
		e, err := p.acquire(ctx, server)
		if err != nil {
			if p.failover(from, tried) {
				tried++
				cur = prev
				continue
			}
			return err
		}
		sh, err := p.mount(ctx, e, share)
		if err == nil {
			err = fn(e, sh, strings.ReplaceAll(rest, `\`, "/"))
		}
		var next string
		var r *referral
		switch {
		case errors.Is(err, smb2.StatusPathNotCovered):
			next, r, err = p.refer(ctx, e.s, cur)
		case errors.Is(err, smb2.StatusBadNetworkName):
			// A domain-based namespace or a root this server does not
			// hold: its referral names the servers that do.
			if n, rr, rerr := p.refer(ctx, e.s, cur); rerr == nil {
				next, r, err = n, rr, nil
			}
		}
		p.release(e, err)
		if err != nil {
			return err
		}
		if r == nil {
			return nil
		}
		if strings.EqualFold(next, cur) {
			return fmt.Errorf("%s: %w", path, ErrDFSLoop)
		}
		follow(next, r)
	}
}

// Do runs fn with the tree holding path and the path's name relative to
// it, slash-separated. When fn fails with STATUS_PATH_NOT_COVERED the path
// crosses a DFS link: fn runs again on the link's target. sh is only
// guaranteed to stay connected while fn runs.
func (p *Pool) Do(ctx context.Context, path string, fn func(sh *Share, name string) error) error {
	return p.do(ctx, path, func(_ *pooled, sh *Share, name string) error { return fn(sh, name) })
}

// Resolve follows the DFS referrals of path and returns the tree and the
// name, relative to it, that path leads to. The tree stays connected
// until Close, or until its session is idle for IdleTimeout.
func (p *Pool) Resolve(ctx context.Context, path string) (*Share, string, error) {
	var tree *Share
	var rel string
	err := p.Do(ctx, path, func(sh *Share, name string) error {
		tree, rel = sh, name
		if !sh.isDFS() {
			return nil
		}
		if _, err := sh.Stat(ctx, name); errors.Is(err, smb2.StatusPathNotCovered) {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return tree, rel, nil
}

func (p *Pool) open(ctx context.Context, path string, open func(sh *Share, name string) (*File, error)) (*File, error) {
	var f *File
	err := p.do(ctx, path, func(e *pooled, sh *Share, name string) error {
		var err error
		if f, err = open(sh, name); err != nil {
			return err
		}
		p.mu.Lock()
		e.files = append(slices.DeleteFunc(e.files, (*File).isClosed), f)
		p.mu.Unlock()
		return nil
	})
	return f, err
}

// Open opens path for reading.
func (p *Pool) Open(ctx context.Context, path string) (*File, error) {
	return p.open(ctx, path, func(sh *Share, name string) (*File, error) { return sh.Open(ctx, name) })
}

// OpenFile opens path like os.OpenFile.
func (p *Pool) OpenFile(ctx context.Context, path string, flag int, perm fs.FileMode) (*File, error) {
	return p.open(ctx, path, func(sh *Share, name string) (*File, error) { return sh.OpenFile(ctx, name, flag, perm) })
}

// Create opens or creates path with the full CREATE parameters.
func (p *Pool) Create(ctx context.Context, path string, o *OpenOptions) (*File, error) {
	return p.open(ctx, path, func(sh *Share, name string) (*File, error) { return sh.Create(ctx, name, o) })
}

// Stat returns the file information of path.
func (p *Pool) Stat(ctx context.Context, path string) (fs.FileInfo, error) {
	var fi fs.FileInfo
	err := p.Do(ctx, path, func(sh *Share, name string) error {
		var err error
		fi, err = sh.Stat(ctx, name)
		return err
	})
	return fi, err
}

// ReadDir lists the directory path.
func (p *Pool) ReadDir(ctx context.Context, path string) ([]fs.DirEntry, error) {
	var ents []fs.DirEntry
	err := p.Do(ctx, path, func(sh *Share, name string) error {
		var err error
		ents, err = sh.ReadDir(ctx, name)
		return err
	})
	return ents, err
}

// ReadFile returns the contents of path.
func (p *Pool) ReadFile(ctx context.Context, path string) ([]byte, error) {
	var data []byte
	err := p.Do(ctx, path, func(sh *Share, name string) error {
		var err error
		data, err = sh.ReadFile(ctx, name)
		return err
	})
	return data, err
}

// WriteFile writes data to path, creating or truncating it.
func (p *Pool) WriteFile(ctx context.Context, path string, data []byte, perm fs.FileMode) error {
	return p.Do(ctx, path, func(sh *Share, name string) error { return sh.WriteFile(ctx, name, data, perm) })
}

// Mkdir creates the directory path.
func (p *Pool) Mkdir(ctx context.Context, path string, perm fs.FileMode) error {
	return p.Do(ctx, path, func(sh *Share, name string) error { return sh.Mkdir(ctx, name, perm) })
}

// Remove removes the file or empty directory path.
func (p *Pool) Remove(ctx context.Context, path string) error {
	return p.Do(ctx, path, func(sh *Share, name string) error { return sh.Remove(ctx, name) })
}

func (f *File) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}
