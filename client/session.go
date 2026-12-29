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

// Package client is an SMB2/3 client.
package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
)

var le = binary.LittleEndian

// Authenticator supplies the GSS mechanisms for one session setup, in
// preference order. NTLM and Kerberos implement it.
type Authenticator interface {
	Mechs(serverName string) ([]spnego.Mech, error)
}

// NTLM authenticates with a password or NT hash.
type NTLM struct {
	User, Password, Domain, Workstation string
	Hash                                []byte
}

// Mechs implements Authenticator.
func (n *NTLM) Mechs(serverName string) ([]spnego.Mech, error) {
	return []spnego.Mech{spnego.NTLMInitiator{Client: &ntlm.Client{
		User: n.User, Password: n.Password, Hash: n.Hash, Domain: n.Domain,
		Workstation: n.Workstation, TargetSPN: "cifs/" + serverName,
	}}}, nil
}

// Anonymous authenticates as the null session.
type Anonymous struct{}

// Mechs implements Authenticator.
func (Anonymous) Mechs(string) ([]spnego.Mech, error) {
	return []spnego.Mech{spnego.NTLMInitiator{Client: &ntlm.Client{Anonymous: true}}}, nil
}

// Dialer holds connection options. The zero value negotiates every dialect
// with the strongest options the server accepts.
type Dialer struct {
	Auth Authenticator
	// Dialects to offer; all of 2.0.2 to 3.1.1 by default.
	Dialects []smb2.Dialect
	// Ciphers and SigningAlgorithms in preference order, 3.1.1 only.
	Ciphers           []uint16
	SigningAlgorithms []uint16
	// Compression algorithms to offer, 3.1.1 only; none by default.
	Compression []uint16
	// RequireSigning refuses unsigned sessions.
	RequireSigning bool
	// RequireEncryption encrypts every session, refusing servers that cannot.
	RequireEncryption bool
	// ServerName overrides the name used for the SPN and tree paths.
	ServerName string
	ClientGUID smb2.GUID
	// PreviousSessionID names the session this one replaces after a
	// reconnect, so the server ends it and frees its durable opens.
	PreviousSessionID uint64
	// Breaks receives oplock and lease break notifications.
	Breaks func(any)
	// POSIX asks for the SMB3 POSIX extensions, 3.1.1 only. Once the
	// server agrees (Session.POSIX), every open carries the POSIX create
	// context: names are case-sensitive POSIX paths, Stat and ReadDir
	// report modes and owners, and Chmod sets the mode.
	POSIX bool
}

// Errors.
var (
	ErrDialect      = errors.New("smb: server chose a dialect we did not offer")
	ErrNoEncryption = errors.New("smb: server does not support encryption")
	ErrNoSigning    = errors.New("smb: session is not signed")
	ErrValidateNeg  = errors.New("smb: negotiate validation failed")
	ErrGuestRefused = errors.New("smb: server mapped us to guest")
	// ErrNoMultichannel is returned by Bind when the session or the new
	// connection cannot carry another channel.
	ErrNoMultichannel = errors.New("smb: session cannot be bound to another channel")
)

var allDialects = []smb2.Dialect{smb2.SMB202, smb2.SMB210, smb2.SMB300, smb2.SMB302, smb2.SMB311}

// Dial connects to addr (host or host:port) and sets up a session.
func (d *Dialer) Dial(ctx context.Context, addr string) (*Session, error) {
	nc, name, err := d.dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	s, err := d.DialConn(ctx, nc, name)
	if err != nil {
		return nil, err // DialConn owns nc
	}
	return s, nil
}

func (d *Dialer) dial(ctx context.Context, addr string) (net.Conn, string, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "445")
	}
	var nd net.Dialer
	nc, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", err
	}
	name := d.ServerName
	if name == "" {
		name, _, _ = net.SplitHostPort(addr)
	}
	return nc, name, nil
}

// Bind opens another channel of the session to addr, for multichannel
// (SMB 3.x). d must authenticate the same user; its dialect, cipher,
// signing and GUID options are taken from s. The channel shares the
// session's trees and opens, but a Share is tied to the channel that
// mounted it. Close the channel with Close: Logoff ends the session on
// every channel.
func (s *Session) Bind(ctx context.Context, d *Dialer, addr string) (*Session, error) {
	if s.c.dialect < smb2.SMB300 || len(s.sessionKey) == 0 {
		return nil, ErrNoMultichannel
	}
	bd := *d
	bd.Dialects = []smb2.Dialect{s.c.dialect}
	bd.ClientGUID = s.c.clientGUID
	bd.SigningAlgorithms = []uint16{s.c.signingAlg}
	if s.c.cipherID != 0 {
		bd.Ciphers = []uint16{s.c.cipherID}
	}
	nc, name, err := bd.dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	c := newConn(nc, name)
	c.breaks = d.Breaks
	if err := bd.negotiate(ctx, c); err != nil {
		_ = c.close() // the error that got us here is reported
		return nil, fmt.Errorf("negotiate: %w", err)
	}
	if c.signingAlg != s.c.signingAlg || c.cipherID != s.c.cipherID {
		_ = c.close() // the error that got us here is reported
		return nil, ErrNoMultichannel
	}
	ch, err := bd.setup(ctx, c, s)
	if err != nil {
		_ = c.close() // the error that got us here is reported
		return nil, err
	}
	ch.ownsConn = true
	return ch, nil
}

// DialConn negotiates over an established connection and sets up a session.
// The session owns nc from then on, even on error.
func (d *Dialer) DialConn(ctx context.Context, nc net.Conn, serverName string) (*Session, error) {
	c := newConn(nc, serverName)
	c.breaks = d.Breaks
	if err := d.negotiate(ctx, c); err != nil {
		_ = c.close() // the error that got us here is reported
		return nil, fmt.Errorf("negotiate: %w", err)
	}
	s, err := d.NewSession(ctx, c)
	if err != nil {
		_ = c.close() // the error that got us here is reported
		return nil, err
	}
	s.ownsConn = true
	return s, nil
}

func (d *Dialer) negotiate(ctx context.Context, c *conn) error {
	dialects := d.Dialects
	if len(dialects) == 0 {
		dialects = allDialects
	}
	c.offered = dialects
	c.clientGUID = d.ClientGUID
	if c.clientGUID == (smb2.GUID{}) {
		_, _ = rand.Read(c.clientGUID[:])
	}
	c.securityMode = smb2.SigningEnabled
	if d.RequireSigning {
		c.securityMode |= smb2.SigningRequired
	}
	req := &smb2.NegotiateRequest{
		SecurityMode: c.securityMode,
		ClientGUID:   c.clientGUID,
		Dialects:     dialects,
	}
	has3 := slices.ContainsFunc(dialects, func(d smb2.Dialect) bool { return d >= smb2.SMB300 })
	if has3 {
		req.Capabilities = smb2.CapDFS | smb2.CapLeasing | smb2.CapLargeMTU | smb2.CapEncryption |
			smb2.CapMultiChannel | smb2.CapPersistentHandles | smb2.CapDirectoryLeasing
	} else if slices.Contains(dialects, smb2.SMB210) {
		req.Capabilities = smb2.CapDFS | smb2.CapLeasing | smb2.CapLargeMTU
	}
	ciphers := d.Ciphers
	if len(ciphers) == 0 {
		ciphers = []uint16{smb2.AES128GCM, smb2.AES128CCM, smb2.AES256GCM, smb2.AES256CCM}
	}
	signing := d.SigningAlgorithms
	if len(signing) == 0 {
		signing = []uint16{smb2.AESGMAC, smb2.AESCMAC, smb2.HMACSHA256}
	}
	if slices.Contains(dialects, smb2.SMB311) {
		salt := make([]byte, 32)
		_, _ = rand.Read(salt)
		req.Contexts = []smb2.NegotiateContext{
			{Type: smb2.PreauthIntegrityCapabilities, Data: (&smb2.PreauthIntegrity{HashAlgorithms: []uint16{smb2.HashSHA512}, Salt: salt}).Encode()},
			{Type: smb2.EncryptionCapabilities, Data: smb2.EncodeIDList(ciphers)},
			{Type: smb2.SigningCapabilities, Data: smb2.EncodeIDList(signing)},
			{Type: smb2.NetnameNegotiateContextID, Data: smb2.EncodeUTF16(c.serverName)},
		}
		if len(d.Compression) > 0 {
			req.Contexts = append(req.Contexts, smb2.NegotiateContext{Type: smb2.CompressionCapabilities,
				Data: (&smb2.CompressionCaps{Flags: smb2.CompressionFlagChained, Algorithms: d.Compression}).Encode()})
		}
		if d.POSIX {
			req.Contexts = append(req.Contexts, smb2.NegotiateContext{Type: smb2.PosixExtensionsAvailable, Data: []byte(smb2.PosixTag)})
		}
	}

	body := req.Encode()
	ids, calls, sent, err := c.send(ctx, []*request{{cmd: smb2.Negotiate, body: body}})
	if err != nil {
		return err
	}
	r, err := c.wait(ctx, ids[0], calls[0], nil)
	if err != nil {
		return err
	}
	if err := statusError(r, smb2.Negotiate, nil); err != nil {
		return err
	}
	resp, err := smb2.DecodeNegotiateResponse(r.msg)
	if err != nil {
		return err
	}
	if !slices.Contains(dialects, resp.DialectRevision) {
		return ErrDialect
	}
	c.dialect = resp.DialectRevision
	c.serverGUID = resp.ServerGUID
	c.serverMode = resp.SecurityMode
	c.capabilities = resp.Capabilities
	c.maxTransact = min(resp.MaxTransactSize, 8<<20)
	c.maxRead = min(resp.MaxReadSize, 8<<20)
	c.maxWrite = min(resp.MaxWriteSize, 8<<20)
	c.offeredCaps = req.Capabilities
	c.securityBlob = resp.SecurityBuffer
	if c.dialect == smb2.SMB202 || c.capabilities&smb2.CapLargeMTU == 0 {
		c.maxRead, c.maxWrite, c.maxTransact = min(c.maxRead, 65536), min(c.maxWrite, 65536), min(c.maxTransact, 65536)
	}
	switch {
	case c.dialect >= smb2.SMB311:
		c.signingAlg = smb2.AESCMAC
		if err := c.processContexts(resp.Contexts); err != nil {
			return err
		}
		c.posix = c.posix && d.POSIX
		c.preauth.Update(sent[0])
		c.preauth.Update(r.msg)
	case c.dialect >= smb2.SMB300:
		c.signingAlg = smb2.AESCMAC
		if c.capabilities&smb2.CapEncryption != 0 {
			c.cipherID = smb2.AES128CCM
		}
	default:
		c.signingAlg = smb2.HMACSHA256
	}
	if d.RequireEncryption && c.cipherID == 0 {
		return ErrNoEncryption
	}
	return nil
}

func (c *conn) processContexts(ctxs []smb2.NegotiateContext) error {
	sawPreauth := false
	for _, ctx := range ctxs {
		switch ctx.Type {
		case smb2.PreauthIntegrityCapabilities:
			p, err := smb2.DecodePreauthIntegrity(ctx.Data)
			if err != nil || len(p.HashAlgorithms) != 1 || p.HashAlgorithms[0] != smb2.HashSHA512 {
				return fmt.Errorf("smb: bad preauth integrity context")
			}
			sawPreauth = true
		case smb2.EncryptionCapabilities:
			ids, err := smb2.DecodeIDList(ctx.Data)
			if err != nil || len(ids) != 1 {
				return fmt.Errorf("smb: bad encryption context")
			}
			c.cipherID = ids[0]
		case smb2.SigningCapabilities:
			ids, err := smb2.DecodeIDList(ctx.Data)
			if err != nil || len(ids) != 1 {
				return fmt.Errorf("smb: bad signing context")
			}
			c.signingAlg = ids[0]
		case smb2.CompressionCapabilities:
			cc, err := smb2.DecodeCompressionCaps(ctx.Data)
			if err != nil {
				return fmt.Errorf("smb: bad compression context")
			}
			c.compression = cc.Algorithms
			c.compChained = cc.Flags&smb2.CompressionFlagChained != 0
		case smb2.PosixExtensionsAvailable:
			c.posix = string(ctx.Data) == smb2.PosixTag
		}
	}
	if !sawPreauth {
		return fmt.Errorf("smb: server sent no preauth integrity context")
	}
	return nil
}

// Session is an authenticated SMB session.
type Session struct {
	c        *conn
	auth     Authenticator
	id       uint64
	flags    uint16
	ownsConn bool
	keys     channel.Keys

	signer       *channel.Signer
	signOutgoing bool
	signRequired bool
	encrypt      *channel.Cipher
	decrypt      *channel.Cipher
	encryptAll   bool
	preauth      channel.Preauth
	sessionKey   []byte
	validated    bool

	reauthMu sync.Mutex
	reauths  atomic.Uint64 // completed reauthentications
}

// NewSession sets up another session on the connection of an existing one.
func (d *Dialer) NewSession(ctx context.Context, c *conn) (*Session, error) {
	return d.setup(ctx, c, nil)
}

// setup runs the session setup exchange, binding c to orig when set.
func (d *Dialer) setup(ctx context.Context, c *conn, orig *Session) (*Session, error) {
	auth := d.Auth
	if auth == nil {
		auth = Anonymous{}
	}
	mechs, err := auth.Mechs(c.serverName)
	if err != nil {
		return nil, err
	}
	ini := &spnego.Initiator{Mechs: mechs}
	token, _, err := ini.Step(c.securityBlob)
	if err != nil {
		return nil, fmt.Errorf("session setup: %w", err)
	}
	s := &Session{c: c, auth: auth, preauth: c.preauth}
	var flags uint8
	if orig != nil {
		// The binding request is signed with the session's key, MS-SMB2
		// 3.2.4.1.7; its responses are signed only once bound.
		flags = smb2.SessionFlagBinding
		s.id = orig.id
		s.signer = &channel.Signer{Algorithm: c.signingAlg, Key: orig.keys.Signing}
		s.signOutgoing = true
		c.mu.Lock()
		c.sessions[s.id] = s
		c.mu.Unlock()
	}
	for {
		req := &smb2.SessionSetupRequest{Flags: flags, SecurityMode: uint8(c.securityMode), SecurityBuffer: token}
		if orig == nil {
			req.PreviousSessionID = d.PreviousSessionID
		}
		if c.dialect >= smb2.SMB300 {
			req.Capabilities = smb2.CapDFS
		}
		body := req.Encode()
		ids, calls, sent, err := c.send(ctx, []*request{{cmd: smb2.SessionSetup, body: body, sess: s}})
		if err != nil {
			return nil, err
		}
		reqMsg := sent[0]
		r, err := c.wait(ctx, ids[0], calls[0], s)
		if err != nil {
			return nil, err
		}
		if s.id == 0 {
			s.id = r.hdr.SessionID
			c.mu.Lock()
			c.sessions[s.id] = s
			c.mu.Unlock()
		}
		if c.dialect >= smb2.SMB311 {
			s.preauth.Update(reqMsg)
		}
		st := r.hdr.Status
		if st != smb2.StatusSuccess && st != smb2.StatusMoreProcessingRequired {
			s.forget()
			return nil, fmt.Errorf("session setup: %w", &Error{Command: smb2.SessionSetup, Status: st})
		}
		resp, err := smb2.DecodeSessionSetupResponse(r.msg)
		if err != nil {
			s.forget()
			return nil, err
		}
		if st == smb2.StatusMoreProcessingRequired {
			if c.dialect >= smb2.SMB311 {
				s.preauth.Update(r.msg)
			}
			if token, _, err = ini.Step(resp.SecurityBuffer); err != nil {
				s.forget()
				return nil, fmt.Errorf("session setup: %w", err)
			}
			continue
		}
		s.flags = resp.SessionFlags
		if len(resp.SecurityBuffer) > 0 {
			if _, _, err := ini.Step(resp.SecurityBuffer); err != nil {
				s.forget()
				return nil, fmt.Errorf("session setup: %w", err)
			}
		}
		finish := s.finish
		if orig != nil {
			finish = func(_ *Dialer, full []byte, r *response) error { return s.finishBind(orig, full, r) }
		}
		if err := finish(d, ini.SessionKey(), r); err != nil {
			s.forget()
			return nil, err
		}
		return s, nil
	}
}

func (s *Session) forget() {
	s.c.mu.Lock()
	delete(s.c.sessions, s.id)
	s.c.mu.Unlock()
}

// finish derives the keys once the session is established and checks the
// final response's signature.
func (s *Session) finish(d *Dialer, full []byte, r *response) error {
	c := s.c
	anonymous := s.flags&(smb2.SessionFlagIsGuest|smb2.SessionFlagIsNull) != 0 || len(full) == 0
	if anonymous {
		if d.RequireSigning || d.RequireEncryption {
			return ErrNoSigning
		}
		return nil
	}
	s.sessionKey = channel.SessionKey(full)
	s.keys = channel.DeriveKeys(c.dialect, full, c.cipherID, s.preauth[:])
	signer := &channel.Signer{Algorithm: c.signingAlg, Key: s.keys.Signing}
	if r.hdr.Flags&smb2.FlagSigned != 0 {
		if err := signer.Verify(r.msg); err != nil {
			return fmt.Errorf("session setup: %w", err)
		}
	} else if c.dialect >= smb2.SMB311 {
		return fmt.Errorf("session setup: final response is not signed")
	}
	if c.cipherID != 0 && c.dialect >= smb2.SMB300 {
		var err error
		if s.encrypt, err = channel.NewCipher(c.cipherID, s.keys.Encryption); err != nil {
			return err
		}
		s.decrypt, _ = channel.NewCipher(c.cipherID, s.keys.Decryption) // same cipher and key size as above
	}
	s.encryptAll = s.flags&smb2.SessionFlagEncryptData != 0 || d.RequireEncryption
	if s.encryptAll && s.encrypt == nil {
		return ErrNoEncryption
	}
	required := c.securityMode&smb2.SigningRequired != 0 || c.serverMode&smb2.SigningRequired != 0
	c.mu.Lock()
	s.signer = signer
	s.signOutgoing = required || c.dialect >= smb2.SMB311
	s.signRequired = required
	c.mu.Unlock()
	return nil
}

// finishBind checks the final binding response with the channel's signing
// key and takes the session's other keys.
func (s *Session) finishBind(orig *Session, full []byte, r *response) error {
	key := orig.keys.Signing
	if s.c.dialect >= smb2.SMB311 {
		key = channel.ChannelSigningKey(s.c.dialect, full, s.preauth[:])
	}
	signer := &channel.Signer{Algorithm: s.c.signingAlg, Key: key}
	if r.hdr.Flags&smb2.FlagSigned == 0 {
		return fmt.Errorf("session setup: final binding response is not signed")
	}
	if err := signer.Verify(r.msg); err != nil {
		return fmt.Errorf("session setup: %w", err)
	}
	s.flags, s.keys, s.sessionKey = orig.flags, orig.keys, orig.sessionKey
	s.encrypt, s.decrypt, s.encryptAll = orig.encrypt, orig.decrypt, orig.encryptAll
	s.c.mu.Lock()
	s.signer = signer
	s.signRequired = true
	s.c.mu.Unlock()
	return nil
}

// ID returns the session ID, for Dialer.PreviousSessionID.
func (s *Session) ID() uint64 { return s.id }

// Dialect returns the negotiated dialect.
func (s *Session) Dialect() smb2.Dialect { return s.c.dialect }

// Cipher returns the negotiated cipher, 0 when encryption is unavailable.
func (s *Session) Cipher() uint16 { return s.c.cipherID }

// SigningAlgorithm returns the negotiated signing algorithm.
func (s *Session) SigningAlgorithm() uint16 { return s.c.signingAlg }

// POSIX reports whether the server agreed to the SMB3 POSIX extensions.
func (s *Session) POSIX() bool { return s.c.posix }

// IsGuest reports whether the server mapped the session to guest.
func (s *Session) IsGuest() bool { return s.flags&smb2.SessionFlagIsGuest != 0 }

// IsAnonymous reports whether the session is the null session.
func (s *Session) IsAnonymous() bool { return s.flags&smb2.SessionFlagIsNull != 0 }

// Encrypted reports whether every message of the session is encrypted.
func (s *Session) Encrypted() bool { return s.encryptAll }

// Signed reports whether the session signs its messages.
func (s *Session) Signed() bool { return s.signOutgoing }

// SessionKey returns the 16-byte session key, nil for guest and null sessions.
func (s *Session) SessionKey() []byte { return s.sessionKey }

// ApplicationKey returns the application key of SMB 3.x sessions.
func (s *Session) ApplicationKey() []byte { return s.keys.Application }

// NewSession sets up another session on the same connection.
func (s *Session) NewSession(ctx context.Context, d *Dialer) (*Session, error) {
	return d.NewSession(ctx, s.c)
}

// Echo checks the connection is alive.
func (s *Session) Echo(ctx context.Context) error {
	_, err := s.c.roundTrip(ctx, &request{cmd: smb2.Echo, body: smb2.EncodeEmpty(), sess: s})
	return err
}

// Logoff ends the session, and closes the connection if the session made it.
func (s *Session) Logoff(ctx context.Context) error {
	_, err := s.c.roundTrip(ctx, &request{cmd: smb2.Logoff, body: smb2.EncodeEmpty(), sess: s})
	s.forget()
	if s.ownsConn {
		if cerr := s.c.close(); err == nil && !errors.Is(cerr, net.ErrClosed) {
			err = cerr
		}
	}
	return err
}

// Close closes the underlying connection without logging off.
func (s *Session) Close() error { return s.c.close() }

// SetDeadline sets the deadline of the underlying connection.
func (s *Session) SetDeadline(t time.Time) error { return s.c.nc.SetDeadline(t) }
