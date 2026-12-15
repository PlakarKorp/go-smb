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

// Package server is an SMB 2 and 3 file server over pluggable vfs backends.
package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
	"github.com/PlakarKorp/go-smb/vfs"
)

// ErrServerClosed is returned by Serve after Shutdown or Close.
var ErrServerClosed = errors.New("smb: server closed")

// Share is one exported tree.
type Share struct {
	Name     string
	FS       vfs.FS
	Comment  string
	ReadOnly bool
	// Encrypt requires encryption on this share (SMB 3.x only).
	Encrypt bool
	// Guest lets guest and anonymous sessions connect.
	Guest bool
	// Users, when set, restricts the share to these user names.
	Users []string
	// NoACL skips NT ACL checks: every user gets what the share allows.
	// Descriptors are still stored and returned as set.
	NoACL bool
	// DFS makes the share a DFS namespace root. Each key is a link, a path
	// relative to the share; each value lists the link's targets as
	// \\server\share[\path], in the order clients should try them.
	DFS map[string][]string

	tunnel tunnel
}

// Identity is implemented by authentication mechanisms other than NTLM
// (Kerberos) to name the authenticated principal.
type Identity interface {
	Principal() (user, domain string)
}

// Server serves SMB over the listeners given to Serve.
type Server struct {
	// Name and Domain are the NetBIOS computer and domain names. Built-in
	// user SIDs derive from Name: renaming the server orphans the ACLs
	// that name its users.
	Name, Domain string
	GUID         smb2.GUID
	Shares       []*Share
	// Accounts returns the NT hash of a user's password.
	Accounts ntlm.Lookup
	// Mechs are extra SPNEGO mechanisms, preferred over NTLM. A mechanism
	// must implement Identity.
	Mechs []func() spnego.Mech
	// Guest maps unknown users to a guest session.
	Guest bool
	// Anonymous accepts null sessions.
	Anonymous bool
	// Token, if set, gives the SIDs of an authenticated user, its own
	// first, as strings like "S-1-5-21-1-2-3-1104", so that ACLs naming
	// domain users apply; returning none keeps the built-in SID. An
	// unparsable SID fails the session setup.
	Token func(user, domain string) []string

	Dialects          []smb2.Dialect
	Ciphers           []uint16
	SigningAlgorithms []uint16
	Compression       []uint16
	RequireSigning    bool
	// EncryptData requires encryption on every share for 3.x sessions;
	// RejectUnencrypted then refuses clients that cannot encrypt.
	EncryptData       bool
	RejectUnencrypted bool
	// Multichannel advertises multichannel and accepts session binding.
	Multichannel bool
	// POSIX offers the SMB3 POSIX extensions to 3.1.1 clients asking for
	// them: opens carrying the POSIX create context then get POSIX names
	// and semantics, modes and owners.
	POSIX bool
	// DurableTimeout is how long a durable handle survives its connection
	// and caps the timeout a durable v2 request may ask for; 0 means 60
	// seconds by default and a 300 second cap.
	DurableTimeout time.Duration
	// BreakTimeout bounds the wait for an oplock or lease break
	// acknowledgement; 0 means 35 seconds.
	BreakTimeout time.Duration
	// DFSDomain, if set, answers the domain and DC referrals of a
	// domain-based DFS namespace, as a domain controller would.
	DFSDomain *DFSDomain
	// Interfaces are reported to FSCTL_QUERY_NETWORK_INTERFACE_INFO; when
	// empty the connection's local address is.
	Interfaces []smb2.NetworkInterface
	// Logf, if set, receives connection-level errors.
	Logf func(format string, args ...any)

	once      sync.Once
	mu        sync.Mutex
	listeners map[net.Listener]struct{}
	conns     map[*conn]struct{}
	wg        sync.WaitGroup
	closed    bool
	done      chan struct{}
	start     time.Time

	state state
}

func (s *Server) init() {
	s.once.Do(func() {
		s.listeners = map[net.Listener]struct{}{}
		s.conns = map[*conn]struct{}{}
		s.done = make(chan struct{})
		s.start = time.Now()
		if s.GUID == (smb2.GUID{}) {
			_, _ = rand.Read(s.GUID[:])
		}
		if s.Name == "" {
			s.Name = "GOSMB"
		}
		if s.Domain == "" {
			s.Domain = "WORKGROUP"
		}
		s.state.init()
	})
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s *Server) durableTimeout() time.Duration {
	if s.DurableTimeout > 0 {
		return s.DurableTimeout
	}
	return 60 * time.Second
}

func (s *Server) breakTimeout() time.Duration {
	if s.BreakTimeout > 0 {
		return s.BreakTimeout
	}
	return 35 * time.Second
}

func (s *Server) share(name string) *Share {
	for _, sh := range s.Shares {
		if strings.EqualFold(sh.Name, name) {
			return sh
		}
	}
	return nil
}

// ListenAndServe listens on addr (":445" if empty) and serves.
func (s *Server) ListenAndServe(addr string) error {
	if addr == "" {
		addr = ":445"
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(l)
}

// Serve accepts connections on l until it fails or the server is closed.
// It closes l.
func (s *Server) Serve(l net.Listener) error {
	s.init()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close() // nothing was served on it
		return ErrServerClosed
	}
	s.listeners[l] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.listeners, l)
		s.mu.Unlock()
		_ = l.Close() // may already be closed by Close
	}()
	for {
		nc, err := l.Accept()
		if err != nil {
			select {
			case <-s.done:
				return ErrServerClosed
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("accept: %w", err)
		}
		c := newConn(s, nc)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = nc.Close() // shutting down
			return ErrServerClosed
		}
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			c.serve()
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

// Close stops the listeners and drops every connection.
func (s *Server) Close() error {
	s.init()
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.done)
	}
	for l := range s.listeners {
		_ = l.Close() // Serve reports the shutdown
	}
	for c := range s.conns {
		c.close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	s.state.closeAll()
	return nil
}

// Shutdown stops accepting connections and waits for the existing ones to
// end, or for ctx, then closes them.
func (s *Server) Shutdown(ctx context.Context) error {
	s.init()
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.done)
	}
	for l := range s.listeners {
		_ = l.Close() // Serve reports the shutdown
	}
	s.mu.Unlock()
	idle := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(idle)
	}()
	select {
	case <-idle:
		s.state.closeAll()
		return nil
	case <-ctx.Done():
		_ = s.Close() // ctx's error is the one to report
		<-idle
		return ctx.Err()
	}
}
