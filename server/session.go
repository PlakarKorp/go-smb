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
	"bytes"
	"encoding/asn1"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
)

var defaultDialects = []smb2.Dialect{smb2.SMB311, smb2.SMB302, smb2.SMB300, smb2.SMB210, smb2.SMB202}

func (s *Server) dialects() []smb2.Dialect {
	if len(s.Dialects) > 0 {
		return s.Dialects
	}
	return defaultDialects
}

func (s *Server) offers(d smb2.Dialect) bool { return slices.Contains(s.dialects(), d) }

func (s *Server) ciphers() []uint16 {
	if len(s.Ciphers) > 0 {
		return s.Ciphers
	}
	return []uint16{smb2.AES128GCM, smb2.AES128CCM, smb2.AES256GCM, smb2.AES256CCM}
}

func (s *Server) signingAlgorithms() []uint16 {
	if len(s.SigningAlgorithms) > 0 {
		return s.SigningAlgorithms
	}
	return []uint16{smb2.AESGMAC, smb2.AESCMAC, smb2.HMACSHA256}
}

// pick returns the first of ours the client offers.
func pick(ours, theirs []uint16) (uint16, bool) {
	for _, id := range ours {
		if slices.Contains(theirs, id) {
			return id, true
		}
	}
	return 0, false
}

func (c *conn) negotiate(r *request) reply {
	req, err := smb2.DecodeNegotiateRequest(r.msg)
	if err != nil || len(req.Dialects) == 0 {
		return fail(smb2.StatusInvalidParameter)
	}
	var dialect smb2.Dialect
	for _, d := range c.srv.dialects() {
		if slices.Contains(req.Dialects, d) && d > dialect {
			dialect = d
		}
	}
	if dialect == 0 {
		return fail(smb2.StatusNotSupported)
	}
	c.mu.Lock()
	c.clientGUID = req.ClientGUID
	c.clientCaps = req.Capabilities
	c.clientMode = req.SecurityMode
	c.clientDialects = req.Dialects
	c.dialect = dialect
	c.mu.Unlock()

	var ctxs []smb2.NegotiateContext
	if dialect == smb2.SMB311 {
		var st smb2.Status
		if ctxs, st = c.negotiateContexts(req); st != 0 {
			return fail(st)
		}
		c.preauth.Update(r.msg)
	} else if dialect >= smb2.SMB300 {
		c.signingAlg = smb2.AESCMAC
		if req.Capabilities&smb2.CapEncryption != 0 {
			c.cipherID = smb2.AES128CCM
		}
	} else {
		c.signingAlg = smb2.HMACSHA256
	}
	if c.srv.RejectUnencrypted && c.srv.EncryptData && c.cipherID == 0 {
		return fail(smb2.StatusAccessDenied)
	}
	body := c.negotiateResponse(dialect, ctxs)
	c.mu.Lock()
	c.negotiated = true
	c.mu.Unlock()
	return reply{body: body, preauthed: dialect == smb2.SMB311}
}

func (c *conn) negotiateContexts(req *smb2.NegotiateRequest) ([]smb2.NegotiateContext, smb2.Status) {
	salt := make([]byte, 32)
	_, _ = randRead(salt)
	ctxs := []smb2.NegotiateContext{}
	sawPreauth := false
	c.signingAlg = smb2.AESCMAC
	for _, nc := range req.Contexts {
		switch nc.Type {
		case smb2.PreauthIntegrityCapabilities:
			p, err := smb2.DecodePreauthIntegrity(nc.Data)
			if err != nil || !slices.Contains(p.HashAlgorithms, smb2.HashSHA512) {
				return nil, smb2.StatusSMBNoPreauthIntegrityHash
			}
			sawPreauth = true
		case smb2.EncryptionCapabilities:
			ids, err := smb2.DecodeIDList(nc.Data)
			if err != nil {
				return nil, smb2.StatusInvalidParameter
			}
			c.cipherID, _ = pick(c.srv.ciphers(), ids)
		case smb2.SigningCapabilities:
			ids, err := smb2.DecodeIDList(nc.Data)
			if err != nil {
				return nil, smb2.StatusInvalidParameter
			}
			if alg, ok := pick(c.srv.signingAlgorithms(), ids); ok {
				c.signingAlg = alg
			}
		case smb2.CompressionCapabilities:
			cc, err := smb2.DecodeCompressionCaps(nc.Data)
			if err != nil {
				return nil, smb2.StatusInvalidParameter
			}
			for _, a := range c.srv.Compression {
				if slices.Contains(cc.Algorithms, a) {
					c.compression = append(c.compression, a)
				}
			}
			c.compChained = cc.Flags&smb2.CompressionFlagChained != 0
		case smb2.PosixExtensionsAvailable:
			if !c.srv.POSIX {
				continue
			}
			// A list of 16-byte version tags, as Samba reads it.
			if len(nc.Data)%16 != 0 {
				return nil, smb2.StatusInvalidParameter
			}
			for i := 0; i < len(nc.Data); i += 16 {
				c.posix = c.posix || string(nc.Data[i:i+16]) == smb2.PosixTag
			}
		}
	}
	if !sawPreauth {
		return nil, smb2.StatusInvalidParameter
	}
	ctxs = append(ctxs, smb2.NegotiateContext{Type: smb2.PreauthIntegrityCapabilities,
		Data: (&smb2.PreauthIntegrity{HashAlgorithms: []uint16{smb2.HashSHA512}, Salt: salt}).Encode()})
	if c.cipherID != 0 {
		ctxs = append(ctxs, smb2.NegotiateContext{Type: smb2.EncryptionCapabilities, Data: smb2.EncodeIDList([]uint16{c.cipherID})})
	}
	if hasContext(req.Contexts, smb2.SigningCapabilities) {
		ctxs = append(ctxs, smb2.NegotiateContext{Type: smb2.SigningCapabilities, Data: smb2.EncodeIDList([]uint16{c.signingAlg})})
	}
	if len(c.compression) > 0 {
		flags := uint32(0)
		if c.compChained {
			flags = smb2.CompressionFlagChained
		}
		ctxs = append(ctxs, smb2.NegotiateContext{Type: smb2.CompressionCapabilities,
			Data: (&smb2.CompressionCaps{Flags: flags, Algorithms: c.compression}).Encode()})
	}
	if c.posix {
		ctxs = append(ctxs, smb2.NegotiateContext{Type: smb2.PosixExtensionsAvailable, Data: []byte(smb2.PosixTag)})
	}
	return ctxs, 0
}

func hasContext(ctxs []smb2.NegotiateContext, t uint16) bool {
	return slices.ContainsFunc(ctxs, func(c smb2.NegotiateContext) bool { return c.Type == t })
}

func (c *conn) negotiateResponse(dialect smb2.Dialect, ctxs []smb2.NegotiateContext) []byte {
	s := c.srv
	mode := smb2.SigningEnabled
	if s.RequireSigning {
		mode |= smb2.SigningRequired
	}
	var caps uint32
	if dialect != smb2.SMB202 {
		caps = smb2.CapLeasing | smb2.CapLargeMTU
	}
	if s.hasDFS() {
		caps |= smb2.CapDFS
	}
	if dialect >= smb2.SMB300 {
		if s.Multichannel {
			caps |= smb2.CapMultiChannel
		}
		if dialect < smb2.SMB311 && c.cipherID != 0 {
			caps |= smb2.CapEncryption
		}
	}
	size := uint32(maxIO)
	if caps&smb2.CapLargeMTU == 0 {
		size = 65536
	}
	c.mu.Lock()
	c.serverMode = mode
	c.capabilities = caps
	c.mu.Unlock()
	resp := &smb2.NegotiateResponse{
		SecurityMode:    mode,
		DialectRevision: dialect,
		ServerGUID:      s.GUID,
		Capabilities:    caps,
		MaxTransactSize: size,
		MaxReadSize:     size,
		MaxWriteSize:    size,
		SystemTime:      uint64(smb2.NewFiletime(time.Now())),
		ServerStartTime: 0,
		SecurityBuffer:  s.acceptor().InitToken(),
		Contexts:        ctxs,
	}
	return resp.Encode()
}

// session is an authenticated user on one or more connections.
type session struct {
	srv *Server
	id  uint64

	mu           sync.Mutex
	state        int
	user, domain string
	guest, anon  bool
	token        [][]byte
	dialect      smb2.Dialect
	cipherID     uint16
	signingAlg   uint16
	fullKey      []byte
	keys         channel.Keys
	enc, dec     *channel.Cipher
	encryptData  bool
	signRequired bool
	trees        map[uint32]*tree
	nextTree     uint32
	conns        map[*conn]*binding
}

const (
	sessionInProgress = iota
	sessionValid
	sessionExpired
)

func (s *session) valid() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == sessionValid
}

func (s *session) expired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == sessionExpired
}

func (s *session) encrypt() *channel.Cipher {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enc
}

func (s *session) decrypt() *channel.Cipher {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dec
}

// signer signs with the session's own key, not a channel's.
func (s *session) signer() *channel.Signer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &channel.Signer{Algorithm: s.signingAlg, Key: s.keys.Signing}
}

// signRefusal signs the refusal of a request for another connection's
// session when the request carries that session's signature: clients
// expect it signed, as Samba does.
func (c *conn) signRefusal(r *request) {
	if s := c.srv.liveSession(r.hdr.SessionID); s != nil && r.hdr.Flags&smb2.FlagSigned != 0 {
		if sg := s.signer(); sg.Verify(r.msg) == nil {
			r.b, r.sess = &binding{s: s, signer: sg}, s
		}
	}
}

// liveSession returns the established session id, on any connection.
func (srv *Server) liveSession(id uint64) *session {
	st := &srv.state
	st.mu.Lock()
	s := st.sessions[id]
	st.mu.Unlock()
	if s == nil || !s.valid() {
		return nil
	}
	return s
}

func (s *session) tree(id uint32) *tree {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.trees[id]
}

// anyConn returns a connection the session is on, for breaks.
func (s *session) anyConn() *conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		return c
	}
	return nil
}

// dropConn detaches c; the session ends with its last connection, keeping
// its durable opens for a reconnect.
func (s *session) dropConn(c *conn) {
	s.mu.Lock()
	delete(s.conns, c)
	last := len(s.conns) == 0
	s.mu.Unlock()
	if last {
		s.end(true)
	}
}

// end closes the session's trees; durable opens survive when keepDurable.
func (s *session) end(keepDurable bool) {
	s.mu.Lock()
	s.state = sessionExpired
	trees := make([]*tree, 0, len(s.trees))
	for _, t := range s.trees {
		trees = append(trees, t)
	}
	s.trees = map[uint32]*tree{}
	s.mu.Unlock()
	for _, t := range trees {
		t.disconnect(keepDurable)
	}
	st := &s.srv.state
	st.mu.Lock()
	delete(st.sessions, s.id)
	st.mu.Unlock()
}

// dropPrevious ends the session a reconnecting client names, MS-SMB2
// 3.3.5.5.3, if the same user owns it; its durable opens survive to be
// reclaimed.
func (srv *Server) dropPrevious(id uint64, by *session) {
	st := &srv.state
	st.mu.Lock()
	old := st.sessions[id]
	st.mu.Unlock()
	if old == nil || old == by || by.guest || by.anon {
		return
	}
	old.mu.Lock()
	same := strings.EqualFold(old.user, by.user) && strings.EqualFold(old.domain, by.domain)
	conns := make([]*conn, 0, len(old.conns))
	for c := range old.conns {
		conns = append(conns, c)
	}
	old.mu.Unlock()
	if !same {
		return
	}
	old.end(true)
	// Unlike a logoff, the old session is gone, not expired, on every
	// connection it was on.
	for _, c := range conns {
		c.mu.Lock()
		delete(c.sessions, old.id)
		c.mu.Unlock()
	}
}

// authenticator runs SPNEGO, or bare NTLMSSP for clients that skip it.
type authenticator struct {
	srv  *Server
	sp   *spnego.Acceptor
	raw  *ntlmMech
	mech spnego.Mech
}

func (s *Server) newNTLM() *ntlmMech {
	m := &ntlmMech{guestOK: s.Guest}
	lookup := func(user, domain string) ([]byte, bool) {
		if s.Accounts != nil {
			if h, ok := s.Accounts(user, domain); ok {
				return h, true
			}
		}
		m.unknown = true
		return nil, false
	}
	m.NTLMAcceptor = &spnego.NTLMAcceptor{Server: &ntlm.Server{
		NbComputer: strings.ToUpper(s.Name), NbDomain: strings.ToUpper(s.Domain),
		DNSComputer: strings.ToLower(s.Name), DNSDomain: strings.ToLower(s.Domain),
		Lookup: lookup, AllowAnonymous: s.Anonymous,
	}}
	return m
}

func (s *Server) acceptor() *spnego.Acceptor {
	mechs := append([]func() spnego.Mech(nil), s.Mechs...)
	mechs = append(mechs, func() spnego.Mech { return s.newNTLM() })
	return &spnego.Acceptor{Mechs: mechs}
}

func (a *authenticator) step(in []byte) ([]byte, bool, error) {
	if a.sp == nil && a.raw == nil {
		if bytes.HasPrefix(in, []byte("NTLMSSP\x00")) {
			a.raw = a.srv.newNTLM()
			a.mech = a.raw
		} else {
			a.sp = a.srv.acceptor()
		}
	}
	if a.raw != nil {
		return a.raw.Step(in)
	}
	out, done, err := a.sp.Step(in)
	a.mech = a.sp.Mech()
	return out, done, err
}

// identity describes the authenticated principal.
type identity struct {
	user, domain string
	guest, anon  bool
	key          []byte
}

func (a *authenticator) identity() (*identity, error) {
	switch m := a.mech.(type) {
	case *ntlmMech:
		if m.guest {
			return &identity{user: "guest", guest: true}, nil
		}
		res := m.Result
		if res == nil {
			return nil, errors.New("ntlm: no result")
		}
		return &identity{user: res.User, domain: res.Domain, anon: res.Anonymous, key: m.SessionKey()}, nil
	case Identity:
		u, d := m.Principal()
		return &identity{user: u, domain: d, key: a.mech.SessionKey()}, nil
	}
	return nil, errors.New("mechanism names no principal")
}

// ntlmMech maps unknown users to guest when the server allows it.
type ntlmMech struct {
	*spnego.NTLMAcceptor
	guestOK bool
	unknown bool
	guest   bool
}

func (m *ntlmMech) Step(in []byte) ([]byte, bool, error) {
	out, done, err := m.NTLMAcceptor.Step(in)
	if err != nil && m.unknown && m.guestOK {
		m.guest = true
		return nil, true, nil
	}
	return out, done, err
}

func (m *ntlmMech) OID() asn1.ObjectIdentifier { return spnego.OIDNTLMSSP }

func (m *ntlmMech) MIC(mechTypes []byte) []byte {
	if m.guest {
		return nil
	}
	return m.NTLMAcceptor.MIC(mechTypes)
}

func (m *ntlmMech) VerifyMIC(mechTypes, mic []byte) bool {
	return m.guest || m.NTLMAcceptor.VerifyMIC(mechTypes, mic)
}

func (m *ntlmMech) SessionKey() []byte {
	if m.guest {
		return nil
	}
	return m.NTLMAcceptor.SessionKey()
}

func (c *conn) sessionSetup(r *request) reply {
	req, err := smb2.DecodeSessionSetupRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	st := &c.srv.state
	h := r.hdr
	var b *binding
	switch {
	case h.SessionID == 0:
		s := &session{srv: c.srv, id: st.newID(), trees: map[uint32]*tree{}, conns: map[*conn]*binding{}}
		c.mu.Lock()
		s.dialect, s.cipherID, s.signingAlg = c.dialect, c.cipherID, c.signingAlg
		b = &binding{s: s, preauth: c.preauth, auth: &authenticator{srv: c.srv}}
		c.sessions[s.id] = b
		c.mu.Unlock()
		s.conns[c] = b
		st.mu.Lock()
		st.sessions[s.id] = s
		st.mu.Unlock()
		h.SessionID = s.id
	case req.Flags&smb2.SessionFlagBinding != 0:
		if b = c.binding(h.SessionID); b == nil {
			var rep reply
			if b, rep = c.bind(r); b == nil {
				return rep
			}
		} else if !b.binding {
			// The channel exists already, MS-SMB2 3.3.5.5.2.
			r.b, r.sess = b, b.s
			if st := c.verify(r); st != 0 {
				return fail(st)
			}
			return fail(smb2.StatusRequestNotAccepted)
		}
	default:
		b = c.binding(h.SessionID)
		if b == nil {
			c.signRefusal(r)
			return fail(smb2.StatusUserSessionDeleted)
		}
		if b.signer != nil {
			r.b, r.sess = b, b.s
			if st := c.verify(r); st != 0 {
				return fail(st)
			}
		}
		if b.auth == nil {
			b.auth = &authenticator{srv: c.srv}
			b.preauth = c.preauth
		}
	}
	r.b, r.sess = b, b.s
	s := b.s
	if s.dialect == smb2.SMB311 {
		b.preauth.Update(r.msg)
	}
	out, done, err := b.auth.step(req.SecurityBuffer)
	if err != nil {
		c.authFailed(b)
		if errors.Is(err, ntlm.ErrMalformed) {
			return fail(smb2.StatusInvalidParameter)
		}
		return fail(smb2.StatusLogonFailure)
	}
	if !done {
		body := (&smb2.SessionSetupResponse{SecurityBuffer: out}).Encode()
		return reply{status: smb2.StatusMoreProcessingRequired, body: body, preauthed: s.dialect == smb2.SMB311}
	}
	id, err := b.auth.identity()
	if err != nil {
		c.authFailed(b)
		return fail(smb2.StatusLogonFailure)
	}
	b.auth = nil
	fresh := !b.binding && !s.valid()
	flags, st2 := c.establish(r, b, id, req)
	if st2 != 0 {
		c.authFailed(b)
		return fail(st2)
	}
	if fresh && req.PreviousSessionID != 0 {
		c.srv.dropPrevious(req.PreviousSessionID, s)
	}
	if id.guest || id.anon {
		if fresh && id.anon {
			r.b = nil // its key is optional: Samba does not sign with it here
		}
	} else {
		c.mu.Lock()
		c.authenticated = true
		c.mu.Unlock()
	}
	return ok((&smb2.SessionSetupResponse{SessionFlags: flags, SecurityBuffer: out}).Encode())
}

// bind starts binding this connection to an existing session, checking in
// Samba's order so clients see the same errors. Responses are signed with
// the session's key until the channel has its own.
func (c *conn) bind(r *request) (*binding, reply) {
	s := c.srv.liveSession(r.hdr.SessionID)
	if s == nil {
		return nil, fail(smb2.StatusUserSessionDeleted)
	}
	c.mu.Lock()
	dialect, cipherID, alg := c.dialect, c.cipherID, c.signingAlg
	c.mu.Unlock()
	b := &binding{s: s, preauth: c.preauth, auth: &authenticator{srv: c.srv}, binding: true, signer: s.signer()}
	s.mu.Lock()
	unbindable := s.guest || s.anon
	s.mu.Unlock()
	r.b, r.sess = b, s
	var status smb2.Status
	switch {
	case s.signingAlg >= smb2.AESGMAC && alg != s.signingAlg:
		status = smb2.StatusRequestOutOfSequence
	case alg >= smb2.AESGMAC && alg != s.signingAlg:
		status = smb2.StatusNotSupported
	case unbindable:
		r.b, r.sess = nil, nil
		status = smb2.StatusNotSupported
	case dialect < smb2.SMB300 || !c.srv.Multichannel:
		status = smb2.StatusRequestNotAccepted
	case r.hdr.Flags&smb2.FlagSigned == 0:
		status = smb2.StatusInvalidParameter
	case b.signer.Verify(r.msg) != nil:
		status = smb2.StatusAccessDenied
	case s.dialect != dialect || s.cipherID != cipherID:
		status = smb2.StatusInvalidParameter
	}
	if status != 0 {
		return nil, fail(status)
	}
	c.mu.Lock()
	c.sessions[s.id] = b
	c.mu.Unlock()
	return b, reply{}
}

// authFailed drops a failed channel, or the whole session when its own
// setup or a reauthentication fails, as Windows and Samba do.
func (c *conn) authFailed(b *binding) {
	c.mu.Lock()
	delete(c.sessions, b.s.id)
	c.mu.Unlock()
	if !b.binding {
		b.s.mu.Lock()
		delete(b.s.conns, c)
		b.s.mu.Unlock()
		b.s.end(false)
	}
	b.auth = nil
}

// establish derives keys and marks the session (or channel) valid.
func (c *conn) establish(r *request, b *binding, id *identity, req *smb2.SessionSetupRequest) (uint16, smb2.Status) {
	s := b.s
	srv := c.srv
	if b.binding {
		c.mu.Lock()
		alg := c.signingAlg
		c.mu.Unlock()
		s.mu.Lock()
		defer s.mu.Unlock()
		if !strings.EqualFold(id.user, s.user) || !strings.EqualFold(id.domain, s.domain) {
			return 0, smb2.StatusAccessDenied
		}
		key := s.keys.Signing
		if s.dialect == smb2.SMB311 {
			key = channel.ChannelSigningKey(s.dialect, id.key, b.preauth[:])
		}
		b.signer = &channel.Signer{Algorithm: alg, Key: key}
		b.binding = false
		s.conns[c] = b
		return 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == sessionValid {
		// Reauthentication keeps the keys, MS-SMB2 3.3.5.5.3.
		if !strings.EqualFold(id.user, s.user) {
			return 0, smb2.StatusAccessDenied
		}
		return sessionFlags(s), 0
	}
	s.user, s.domain, s.guest, s.anon = id.user, id.domain, id.guest, id.anon
	if srv.Token != nil && !s.guest && !s.anon {
		var err error
		if s.token, err = tokenOf(srv.Token(s.user, s.domain)); err != nil {
			srv.logf("session setup %s\\%s: %v", s.domain, s.user, err)
			return 0, smb2.StatusAccessDenied
		}
	}
	// Anonymous sessions may sign and encrypt with the anonymous key, as
	// Windows and Samba allow; nothing requires them to.
	if s.anon && srv.EncryptData && srv.RejectUnencrypted {
		return 0, smb2.StatusAccessDenied
	}
	if !s.guest && len(id.key) > 0 {
		s.fullKey = id.key
		s.keys = channel.DeriveKeys(s.dialect, id.key, s.cipherID, b.preauth[:])
		b.signer = &channel.Signer{Algorithm: s.signingAlg, Key: s.keys.Signing}
		s.signRequired = !s.anon && (srv.RequireSigning || req.SecurityMode&uint8(smb2.SigningRequired) != 0)
		if s.dialect >= smb2.SMB300 && s.cipherID != 0 {
			var err error
			if s.enc, err = channel.NewCipher(s.cipherID, s.keys.Decryption); err != nil {
				return 0, smb2.StatusInternalError
			}
			s.dec, _ = channel.NewCipher(s.cipherID, s.keys.Encryption) // same cipher and key size as above
			s.encryptData = srv.EncryptData
		}
	} else if srv.RequireSigning && !s.anon && !s.guest {
		return 0, smb2.StatusAccessDenied
	}
	if srv.EncryptData && srv.RejectUnencrypted && s.enc == nil {
		return 0, smb2.StatusAccessDenied
	}
	s.state = sessionValid
	return sessionFlags(s), 0
}

func sessionFlags(s *session) uint16 {
	var f uint16
	switch {
	case s.anon:
		f = smb2.SessionFlagIsNull
	case s.guest:
		f = smb2.SessionFlagIsGuest
	}
	if s.encryptData {
		f |= smb2.SessionFlagEncryptData
	}
	return f
}

func (c *conn) logoff(r *request) reply {
	s := r.sess
	c.mu.Lock()
	delete(c.sessions, s.id)
	c.mu.Unlock()
	s.end(true) // durable opens survive a logoff, as with Samba
	return ok(echoBody)
}

// tree is a connected share.
type tree struct {
	id    uint32
	share *Share
	sess  *session
	ipc   bool
	ro    bool
}

func (c *conn) treeConnect(r *request) reply {
	req, err := smb2.DecodeTreeConnectRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	path := strings.TrimLeft(req.Path, `\`)
	name := path
	if i := strings.IndexByte(path, '\\'); i >= 0 {
		name = path[i+1:]
	}
	s := r.sess
	t := &tree{sess: s}
	resp := &smb2.TreeConnectResponse{}
	if strings.EqualFold(name, "IPC$") {
		t.ipc = true
		resp.ShareType = smb2.ShareTypePipe
		resp.MaximalAccess = 0x001f01ff
	} else {
		sh := c.srv.share(name)
		if sh == nil {
			return fail(smb2.StatusBadNetworkName)
		}
		if (s.guest || s.anon) && !sh.Guest {
			return fail(smb2.StatusAccessDenied)
		}
		if len(sh.Users) > 0 && !slices.ContainsFunc(sh.Users, func(u string) bool { return strings.EqualFold(u, s.user) }) {
			return fail(smb2.StatusAccessDenied)
		}
		if sh.Encrypt && s.encrypt() == nil {
			return fail(smb2.StatusAccessDenied)
		}
		t.share = sh
		t.ro = sh.ReadOnly
		resp.ShareType = smb2.ShareTypeDisk
		resp.MaximalAccess = 0x001f01ff
		if t.ro {
			resp.MaximalAccess = 0x001200a9
		}
		if sh.Encrypt {
			resp.ShareFlags |= smb2.ShareFlagEncryptData
		}
		if len(sh.DFS) > 0 {
			resp.ShareFlags |= smb2.ShareFlagDFS | smb2.ShareFlagDFSRoot
			resp.Capabilities |= smb2.ShareCapDFS
		}
	}
	s.mu.Lock()
	s.nextTree++
	t.id = s.nextTree
	s.trees[t.id] = t
	s.mu.Unlock()
	r.hdr.TreeID = t.id
	return ok(resp.Encode())
}

func (c *conn) treeDisconnect(r *request) reply {
	s := r.sess
	s.mu.Lock()
	delete(s.trees, r.tree.id)
	s.mu.Unlock()
	r.tree.disconnect(false)
	return ok(echoBody)
}

// disconnect closes the tree's opens, keeping durable ones when asked.
func (t *tree) disconnect(keepDurable bool) {
	st := &t.sess.srv.state
	st.mu.Lock()
	var mine []*open
	for _, o := range st.opens {
		if o.tree == t {
			mine = append(mine, o)
		}
	}
	st.mu.Unlock()
	for _, o := range mine {
		if keepDurable && o.durable {
			o.disconnect()
		} else {
			_ = o.closeFinal() // the session is gone: nobody to tell
		}
	}
}
