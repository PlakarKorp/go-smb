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
	"io/fs"
	"maps"
	"net"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

const (
	poolUser = "alice"
	poolPass = "secret"
)

func serveShares(t *testing.T, shares ...*server.Share) string {
	t.Helper()
	return serveServer(t, &server.Server{Shares: shares})
}

func serveServer(t *testing.T, srv *server.Server) string {
	t.Helper()
	srv.Logf = func(string, ...any) {}
	srv.Accounts = func(u, _ string) ([]byte, bool) { return ntlm.NTHash(poolPass), u == poolUser }
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		_ = srv.Close() // Serve reports the shutdown
		<-done
	})
	return l.Addr().String()
}

func memShare(t *testing.T, name string, files map[string]string, dfs map[string][]string) *server.Share {
	t.Helper()
	m := memfs.New()
	for p, data := range files {
		if dir := path.Dir(p); dir != "." {
			_ = m.Mkdir(dir, 0o755) // several files may share it
		}
		f, err := m.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o666)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte(data), 0); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return &server.Share{Name: name, FS: m, DFS: dfs}
}

// world is two servers, srva with a DFS root and srvb, plus any fake
// servers a test adds; names nobody serves dial a closed port.
type world struct {
	mu    sync.Mutex
	addrs map[string]string
	dials map[string]int
	// creds, when set, is consulted by Credentials before anything else.
	creds func(ctx context.Context, server string) (Authenticator, error)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	a := serveShares(t,
		memShare(t, "data", map[string]string{"f": "on a"}, nil),
		memShare(t, "dfs", map[string]string{"top": "root file"}, map[string][]string{
			"link":  {`\\srvb\data\sub`},
			"multi": {`\\down\data`, `\\srvb\data`},
			"dead":  {`\\down\data`},
			"self":  {`\\srva\dfs\self`},
			"ping":  {`\\srva\dfs\pong`},
			"pong":  {`\\srva\dfs\ping`},
			"chain": {`\\srva\dfs\link`},
		}))
	b := serveShares(t, memShare(t, "data", map[string]string{"sub/file": "on b", "g": "b root"}, nil))
	return &world{addrs: map[string]string{"srva": a, "srvb": b}, dials: map[string]int{}}
}

func (w *world) add(name, addr string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.addrs[name] = addr
}

func (w *world) dialed() map[string]int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.dials)
}

func (w *world) opts() PoolOptions {
	return PoolOptions{
		Credentials: func(ctx context.Context, server string) (Authenticator, error) {
			w.mu.Lock()
			w.dials[server]++
			creds := w.creds
			w.mu.Unlock()
			if creds != nil {
				return creds(ctx, server)
			}
			if strings.HasPrefix(server, "fake") {
				return keyed, nil
			}
			return &NTLM{User: poolUser, Password: poolPass}, nil
		},
		Addr: func(server string) string {
			w.mu.Lock()
			defer w.mu.Unlock()
			if a, ok := w.addrs[strings.ToLower(server)]; ok {
				return a
			}
			return "127.0.0.1:1"
		},
	}
}

func (w *world) pool(t *testing.T, mod func(*PoolOptions)) *Pool {
	t.Helper()
	o := w.opts()
	if mod != nil {
		mod(&o)
	}
	p := NewPool(o)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// treeByShare answers TREE_CONNECT by the share name ending the path.
func treeByShare(m map[string]responder) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		req, err := smb2.DecodeTreeConnectRequest(msg)
		if err != nil {
			f.reply(h, smb2.StatusInvalidParameter, nil)
			return
		}
		share := strings.ToLower(req.Path[strings.LastIndexByte(req.Path, '\\')+1:])
		if r := m[share]; r != nil {
			r(f, h, msg)
			return
		}
		f.reply(h, smb2.StatusSuccess, treeResp(smb2.ShareTypeDisk, 0))
	}
}

func referralOut(consumed int, refs ...smb2.DFSReferral) responder {
	return ok(ioctlOut(smb2.EncodeDFSReferralResponse(consumed, refs)))
}

func TestPoolPaths(t *testing.T) {
	w := newWorld(t)
	tests := []struct {
		name string
		path string
		want string
		err  error
	}{
		{name: "plain", path: `\\srva\data\f`, want: "on a"},
		{name: "slashes", path: `//srvb/data/g`, want: "b root"},
		{name: "mixed separators", path: `\\srvb/data\\sub/file`, want: "on b"},
		{name: "dfs root file", path: `\\srva\dfs\top`, want: "root file"},
		{name: "link", path: `\\srva\dfs\link\file`, want: "on b"},
		{name: "link in another case", path: `\\SRVA\DFS\LINK\file`, want: "on b"},
		{name: "chained links", path: `\\srva\dfs\chain\file`, want: "on b"},
		{name: "failover", path: `\\srva\dfs\multi\g`, want: "b root"},
		{name: "every target down", path: `\\srva\dfs\dead\g`, err: errMsg("down")},
		{name: "link to itself", path: `\\srva\dfs\self\x`, err: ErrDFSLoop},
		{name: "links in a cycle", path: `\\srva\dfs\ping\x`, err: ErrDFSLoop},
		{name: "server only", path: `\\srva`, err: ErrBadPath},
		{name: "not unc", path: `srva\data\f`, err: ErrBadPath},
		{name: "unknown share", path: `\\srva\nope\f`, err: fs.ErrNotExist},
		{name: "unknown server", path: `\\down\data\f`, err: errMsg("down")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := w.pool(t, nil).ReadFile(ctxT(t), tc.path)
			checkErr(t, err, tc.err)
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPoolReuse(t *testing.T) {
	w := newWorld(t)
	clock := &fakeClock{t: time.Unix(1e9, 0)}
	p := newPool(w.opts(), clock.now, nil, nil)
	defer func() { _ = p.Close() }()
	ctx := ctxT(t)
	read := func(path string) {
		t.Helper()
		if _, err := p.ReadFile(ctx, path); err != nil {
			t.Fatal(err)
		}
	}
	read(`\\srva\data\f`)
	read(`\\srva\dfs\top`)
	read(`\\srvb\data\g`)
	read(`\\srva\dfs\link\file`)
	if got, want := w.dialed(), map[string]int{"srva": 1, "srvb": 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("dials %v, want %v", got, want)
	}
	first := p.refs[`\\srva\dfs\link`]
	if first == nil || len(p.refs) != 1 {
		t.Fatalf("referral cache %v", p.refs)
	}
	read(`\\srva\dfs\link\file`)
	if p.refs[`\\srva\dfs\link`] != first {
		t.Fatal("cached referral asked again")
	}
	clock.add(301 * time.Second)
	read(`\\srva\dfs\link\file`)
	if p.refs[`\\srva\dfs\link`] == first {
		t.Fatal("expired referral used")
	}
}

func TestPoolOps(t *testing.T) {
	w := newWorld(t)
	p := w.pool(t, nil)
	ctx := ctxT(t)
	const dir = `\\srva\dfs\link\d`
	steps := []struct {
		name string
		run  func() error
	}{
		{"mkdir", func() error { return p.Mkdir(ctx, dir, 0o755) }},
		{"write", func() error { return p.WriteFile(ctx, dir+`\a`, []byte("hello"), 0o644) }},
		{"stat", func() error {
			fi, err := p.Stat(ctx, dir+`\a`)
			if err == nil && fi.Size() != 5 {
				return errors.New("wrong size")
			}
			return err
		}},
		{"readdir", func() error {
			ents, err := p.ReadDir(ctx, `//srvb/data/sub/d`)
			if err == nil && (len(ents) != 1 || ents[0].Name() != "a") {
				return errors.New("wrong listing")
			}
			return err
		}},
		{"open", func() error {
			f, err := p.Open(ctx, dir+`\a`)
			if err != nil {
				return err
			}
			return f.Close()
		}},
		{"openfile", func() error {
			f, err := p.OpenFile(ctx, dir+`\b`, os.O_RDWR|os.O_CREATE, 0o644)
			if err != nil {
				return err
			}
			return f.Close()
		}},
		{"create", func() error {
			f, err := p.Create(ctx, dir+`\c`, osOptions(os.O_RDWR|os.O_CREATE, 0o644))
			if err != nil {
				return err
			}
			return f.Close()
		}},
		{"open missing", func() error {
			if _, err := p.Open(ctx, dir+`\nope`); !errors.Is(err, fs.ErrNotExist) {
				return errors.New("missing file opened")
			}
			return nil
		}},
		{"remove", func() error {
			for _, n := range []string{"a", "b", "c"} {
				if err := p.Remove(ctx, dir+`\`+n); err != nil {
					return err
				}
			}
			return p.Remove(ctx, dir)
		}},
		{"do", func() error {
			return p.Do(ctx, `\\srva\dfs\link\file`, func(sh *Share, name string) error {
				if sh.Name() != `\\srvb\data` || name != "sub/file" {
					return errors.New(sh.Name() + " " + name)
				}
				return nil
			})
		}},
	}
	for _, s := range steps {
		if err := s.run(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
	}
}

func TestPoolResolve(t *testing.T) {
	w := newWorld(t)
	p := w.pool(t, nil)
	tests := []struct {
		path, share, name string
		err               error
	}{
		{path: `\\srvb\data\g`, share: `\\srvb\data`, name: "g"},
		{path: `\\srva\dfs\top`, share: `\\srva\dfs`, name: "top"},
		{path: `\\srva\dfs`, share: `\\srva\dfs`, name: ""},
		{path: `\\srva\dfs\link\file`, share: `\\srvb\data`, name: "sub/file"},
		{path: `\\srva\dfs\link\new`, share: `\\srvb\data`, name: "sub/new"},
		{path: `\\srva`, err: ErrBadPath},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			sh, name, err := p.Resolve(ctxT(t), tc.path)
			checkErr(t, err, tc.err)
			if err == nil && (sh.Name() != tc.share || name != tc.name) {
				t.Fatalf("got %s %q, want %s %q", sh.Name(), name, tc.share, tc.name)
			}
		})
	}
}

func TestPoolIdle(t *testing.T) {
	w := newWorld(t)
	clock := &fakeClock{t: time.Unix(1e9, 0)}
	tick := make(chan time.Time)
	stopped := make(chan struct{})
	o := w.opts()
	o.IdleTimeout = time.Minute
	p := newPool(o, clock.now, tick, func() { close(stopped) })
	ctx := ctxT(t)
	// The reaper takes ticks one at a time: once the second is taken the
	// first reap is over.
	reap := func() {
		tick <- time.Time{}
		tick <- time.Time{}
	}
	live := func() []string {
		p.mu.Lock()
		defer p.mu.Unlock()
		var ks []string
		for k := range p.sessions {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		return ks
	}

	f, err := p.Open(ctx, `\\srva\data\f`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ReadFile(ctx, `\\srva\dfs\link\file`); err != nil {
		t.Fatal(err)
	}
	clock.add(30 * time.Second)
	reap()
	if got := live(); !slices.Equal(got, []string{"srva", "srvb"}) {
		t.Fatalf("live %v after 30s", got)
	}

	// srvc blocks in Credentials: a session still dialing is left alone.
	entered, release := make(chan struct{}), make(chan struct{})
	w.mu.Lock()
	w.creds = func(_ context.Context, server string) (Authenticator, error) {
		if server == "srvc" {
			close(entered)
			<-release
		}
		return &NTLM{User: poolUser, Password: poolPass}, nil
	}
	w.addrs["srvc"] = w.addrs["srvb"]
	w.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := p.Stat(ctx, `\\srvc\data\g`)
		done <- err
	}()
	<-entered

	clock.add(5 * time.Minute)
	reap()
	if got := live(); !slices.Equal(got, []string{"srva", "srvc"}) {
		t.Fatalf("live %v, want the session with an open file and the one dialing", got)
	}
	if len(p.refs) != 0 {
		t.Fatalf("expired referrals kept: %v", p.refs)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	clock.add(time.Minute)
	reap()
	if got := live(); len(got) != 0 {
		t.Fatalf("live %v once idle", got)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	<-stopped
}

func TestNewPoolReaper(t *testing.T) {
	for _, idle := range []time.Duration{0, time.Hour} {
		p := NewPool(PoolOptions{IdleTimeout: idle})
		if (p.stop != nil) != (idle > 0) {
			t.Fatalf("idle %v: reaper running %v", idle, p.stop != nil)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Stat(ctxT(t), `\\srv\data\f`); !errors.Is(err, ErrPoolClosed) {
			t.Fatalf("stat after close: %v", err)
		}
	}
}

func TestPoolDialing(t *testing.T) {
	w := newWorld(t)
	entered, release := make(chan struct{}), make(chan struct{})
	w.creds = func(_ context.Context, server string) (Authenticator, error) {
		close(entered)
		<-release
		return &NTLM{User: poolUser, Password: poolPass}, nil
	}

	t.Run("waiters share the dial", func(t *testing.T) {
		p := w.pool(t, nil)
		first := make(chan error, 1)
		go func() {
			_, err := p.ReadFile(ctxT(t), `\\srvb\data\g`)
			first <- err
		}()
		<-entered
		// A waiter whose context ends gives up; a patient one shares the
		// session being dialed.
		cancelled, cancel := context.WithCancel(ctxT(t))
		cancel()
		if _, err := p.ReadFile(cancelled, `\\srvb\data\g`); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter: %v", err)
		}
		second := make(chan error, 1)
		go func() {
			_, err := p.ReadFile(ctxT(t), `\\srvb\data\g`)
			second <- err
		}()
		close(release)
		for _, ch := range []chan error{first, second} {
			if err := <-ch; err != nil {
				t.Fatal(err)
			}
		}
		if got := w.dialed()["srvb"]; got != 1 {
			t.Fatalf("%d dials", got)
		}
	})

	t.Run("closed while dialing", func(t *testing.T) {
		entered, release = make(chan struct{}), make(chan struct{})
		p := w.pool(t, nil)
		done := make(chan error, 1)
		go func() {
			_, err := p.ReadFile(ctxT(t), `\\srva\data\f`)
			done <- err
		}()
		<-entered
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		close(release)
		if err := <-done; !errors.Is(err, ErrPoolClosed) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestPoolFake(t *testing.T) {
	notCovered := script{smb2.Create: fail(smb2.StatusPathNotCovered)}
	tests := []struct {
		name string
		sc   script
		path string
		mod  func(*PoolOptions)
		want string
		err  error
	}{
		{name: "root referral for a share the server lacks", path: `\\fake\ns\g`, want: "b root", sc: script{
			smb2.TreeConnect: treeByShare(map[string]responder{"ns": fail(smb2.StatusBadNetworkName)}),
			smb2.Ioctl: ioctls(map[uint32]responder{smb2.FSCTLDfsGetReferrals: referralOut(8,
				smb2.DFSReferral{ServerType: 1, TTL: 300, Path: `\fake\ns`, Target: `\srvb\data`})}),
		}},
		{name: "share refused", path: `\\fake\data\g`, err: fs.ErrPermission,
			sc: script{smb2.TreeConnect: treeByShare(map[string]responder{"data": fail(smb2.StatusAccessDenied)})}},
		{name: "referral refused", path: `\\fake\data\g`, sc: notCovered, err: errMsg("referral for")},
		{name: "unusable referral", path: `\\fake\data\g`, err: ErrNoReferral, sc: with(script{
			smb2.Create: fail(smb2.StatusPathNotCovered),
			smb2.Ioctl:  ioctls(map[uint32]responder{smb2.FSCTLDfsGetReferrals: referralOut(0, smb2.DFSReferral{Target: `\srvb\data`})}),
		})},
		{name: "too many referrals", path: `\\srva\dfs\chain\file`, err: ErrDFSLoop,
			mod: func(o *PoolOptions) { o.MaxReferrals = 1 }},
		{name: "credentials fail", path: `\\fake\data\g`, err: errBoom, mod: func(o *PoolOptions) {
			o.Credentials = func(context.Context, string) (Authenticator, error) { return nil, errBoom }
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.add("fake", listenFake(t, with(tc.sc)))
			got, err := w.pool(t, tc.mod).ReadFile(ctxT(t), tc.path)
			checkErr(t, err, tc.err)
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPoolDeadConnection(t *testing.T) {
	w := newWorld(t)
	w.add("fake", listenFake(t, with(script{smb2.Create: hangup})))
	p := w.pool(t, nil)
	if _, err := p.Stat(ctxT(t), `\\fake\data\f`); !errors.Is(err, ErrClosed) {
		t.Fatalf("got %v", err)
	}
	if len(p.sessions) != 0 {
		t.Fatal("dead session kept")
	}
}

func TestPoolCloseLogoffFails(t *testing.T) {
	w := newWorld(t)
	w.add("fake", listenFake(t, with(script{smb2.Logoff: fail(smb2.StatusAccessDenied)})))
	p := NewPool(w.opts())
	if err := p.Do(ctxT(t), `\\fake\data`, func(*Share, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); !errors.Is(err, smb2.StatusAccessDenied) {
		t.Fatalf("close: %v", err)
	}
}

func TestPoolReferralCacheBound(t *testing.T) {
	w := newWorld(t)
	p := w.pool(t, nil)
	for i := range maxCachedReferrals {
		p.refs[string(rune(i))] = &referral{}
	}
	if _, err := p.ReadFile(ctxT(t), `\\srva\dfs\link\file`); err != nil {
		t.Fatal(err)
	}
	if len(p.refs) != 1 {
		t.Fatalf("%d cached referrals", len(p.refs))
	}
}

func TestPoolHostPort(t *testing.T) {
	w := newWorld(t)
	p := w.pool(t, func(o *PoolOptions) { o.Addr = nil })
	got, err := p.ReadFile(ctxT(t), `\\`+w.addrs["srvb"]+`\data\g`)
	if err != nil || string(got) != "b root" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, ok := w.dialed()["127.0.0.1"]; !ok {
		t.Fatalf("credentials asked for %v, want the host without its port", w.dialed())
	}
}
