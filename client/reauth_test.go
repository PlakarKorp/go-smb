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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/smb2"
)

// expiring is a server whose session can expire: every request but a session
// setup is then refused, until a setup on that session succeeds.
type expiring struct {
	expired atomic.Bool
	setups  atomic.Int32
	// again answers session setups on the existing session.
	again responder
}

func (e *expiring) script() script {
	sc := defaults()
	for cmd, r := range sc {
		if cmd == smb2.Negotiate || cmd == smb2.SessionSetup {
			continue
		}
		sc[cmd] = func(f *fake, h *smb2.Header, msg []byte) {
			if e.expired.Load() {
				f.reply(h, smb2.StatusNetworkSessionExpired, nil)
				return
			}
			r(f, h, msg)
		}
	}
	first := sc[smb2.SessionSetup]
	sc[smb2.SessionSetup] = func(f *fake, h *smb2.Header, msg []byte) {
		if h.SessionID == 0 {
			first(f, h, msg)
			return
		}
		e.setups.Add(1)
		if e.again != nil {
			e.again(f, h, msg)
			return
		}
		e.expired.Store(false)
		first(f, h, msg)
	}
	return sc
}

func noReauthDelay(t *testing.T) {
	old := reauthDelays
	reauthDelays = make([]time.Duration, len(old))
	t.Cleanup(func() { reauthDelays = old })
}

func TestReauthKeepsOpenFile(t *testing.T) {
	e := &expiring{}
	sh := fakeShare(t, e.script())
	f, err := sh.Create(ctxT(t), "f", statOptions(0))
	if err != nil {
		t.Fatal(err)
	}
	e.expired.Store(true)
	if _, err := f.Write([]byte("data")); err != nil {
		t.Fatalf("write after expiry: %v", err)
	}
	if n := e.setups.Load(); n != 1 {
		t.Fatalf("%d reauthentications, want 1", n)
	}
}

func TestReauthResendsCompound(t *testing.T) {
	e := &expiring{}
	sh := fakeShare(t, e.script())
	e.expired.Store(true)
	if err := sh.Mkdir(ctxT(t), "d", 0o755); err != nil {
		t.Fatalf("mkdir after expiry: %v", err)
	}
}

func TestReauthOnceForConcurrentRequests(t *testing.T) {
	const n = 8
	e := &expiring{}
	// The setup is answered once every request was refused.
	var refused sync.WaitGroup
	refused.Add(n)
	sc := e.script()
	echo := sc[smb2.Echo]
	sc[smb2.Echo] = func(f *fake, h *smb2.Header, msg []byte) {
		wasExpired := e.expired.Load()
		echo(f, h, msg)
		if wasExpired {
			refused.Done()
		}
	}
	held := make(chan struct{})
	e.again = func(f *fake, h *smb2.Header, msg []byte) {
		go func() {
			<-held
			e.expired.Store(false)
			setup(0)(f, h, msg)
		}()
	}
	s := dialFake(t, &Dialer{Auth: keyed}, sc)
	e.expired.Store(true)
	errs := make(chan error, n)
	for range n {
		go func() { errs <- s.Echo(ctxT(t)) }()
	}
	refused.Wait()
	close(held)
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if got := e.setups.Load(); got != 1 {
		t.Fatalf("%d reauthentications, want 1", got)
	}
}

// With our clock behind the server's, the first setup reuses the ticket that
// expired there and the session stays expired.
func TestReauthAgainWhileStillExpired(t *testing.T) {
	noReauthDelay(t)
	e := &expiring{}
	e.again = func(f *fake, h *smb2.Header, msg []byte) {
		if e.setups.Load() == 3 {
			e.expired.Store(false)
		}
		setup(0)(f, h, msg)
	}
	s := dialFake(t, &Dialer{Auth: keyed}, e.script())
	e.expired.Store(true)
	if err := s.Echo(ctxT(t)); err != nil {
		t.Fatal(err)
	}
}

func TestReauthGivesUp(t *testing.T) {
	noReauthDelay(t)
	e := &expiring{again: setup(0)}
	s := dialFake(t, &Dialer{Auth: keyed}, e.script())
	e.expired.Store(true)
	checkErr(t, s.Echo(ctxT(t)), smb2.StatusNetworkSessionExpired)
}

// A refused logon is not repeated: it could lock the account.
func TestReauthRefusedIsNotRepeated(t *testing.T) {
	e := &expiring{again: fail(smb2.StatusLogonFailure)}
	s := dialFake(t, &Dialer{Auth: keyed}, e.script())
	e.expired.Store(true)
	checkErr(t, s.Echo(ctxT(t)), smb2.StatusLogonFailure)
	if n := e.setups.Load(); n != 1 {
		t.Fatalf("%d reauthentications, want 1", n)
	}
}

func TestReauthWithoutCredentials(t *testing.T) {
	e := &expiring{}
	auth := &switchAuth{Authenticator: keyed}
	s := dialFake(t, &Dialer{Auth: auth}, e.script())
	auth.Authenticator = testAuth{err: errBoom}
	e.expired.Store(true)
	checkErr(t, s.Echo(ctxT(t)), errBoom)
}

// A server may refuse an expired session without signing, but has to sign the
// end of the reauthentication.
func TestReauthChecksSignature(t *testing.T) {
	for _, tt := range []struct {
		name string
		key  []byte
		err  error
	}{
		{name: "signed", key: testKey},
		{name: "unsigned", err: errMsg("not signed")},
		{name: "wrong key", key: []byte("fedcba9876543210"), err: channel.ErrBadSignature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sign := func(f *fake, h *smb2.Header, body, key []byte) {
				m := f.response(h, smb2.StatusSuccess, body)
				if key != nil {
					_ = (&channel.Signer{Algorithm: smb2.HMACSHA256, Key: key}).Sign(m)
				}
				f.send(m)
			}
			e := &expiring{}
			e.again = func(f *fake, h *smb2.Header, _ []byte) {
				e.expired.Store(false)
				sign(f, h, (&smb2.SessionSetupResponse{}).Encode(), tt.key)
			}
			sc := e.script()
			sc[smb2.Echo] = func(f *fake, h *smb2.Header, _ []byte) {
				if e.expired.Load() {
					f.reply(h, smb2.StatusNetworkSessionExpired, nil)
					return
				}
				sign(f, h, smb2.EncodeEmpty(), testKey)
			}
			s := dialFake(t, &Dialer{Auth: keyed, RequireSigning: true}, sc)
			e.expired.Store(true)
			checkErr(t, s.Echo(ctxT(t)), tt.err)
		})
	}
}

type switchAuth struct{ Authenticator }
