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
	"crypto/sha256"
	"slices"
	"strings"
	"sync"

	"github.com/PlakarKorp/go-smb/dcerpc"
)

const (
	maxPolicyHandles = 64
	maxLearnedNames  = 4096
	errorInvalidParm = 87
)

// account is what a name or a SID resolves to.
type account struct {
	name, domain string
	sid          []byte
	typ          uint16
}

// domainSID is the SID of the domain a lookup names for a: a domain is
// its own, anything else drops its last sub-authority.
func (a account) domainSID() []byte {
	if a.typ == dcerpc.SidTypeDomain || a.sid[1] == 0 {
		return a.sid
	}
	d := append([]byte(nil), a.sid[:len(a.sid)-4]...)
	d[1]--
	return d
}

// wellKnown are the accounts every Windows machine knows, MS-DTYP 2.4.2.4.
var wellKnown = []account{
	{"Everyone", "", sidEveryone, dcerpc.SidTypeWellKnownGroup},
	{"CREATOR OWNER", "", sidCreatorOwner, dcerpc.SidTypeWellKnownGroup},
	{"CREATOR GROUP", "", sidCreatorGroup, dcerpc.SidTypeWellKnownGroup},
	{"NT AUTHORITY", "NT AUTHORITY", makeSID(5), dcerpc.SidTypeDomain},
	{"NETWORK", "NT AUTHORITY", makeSID(5, 2), dcerpc.SidTypeWellKnownGroup},
	{"INTERACTIVE", "NT AUTHORITY", makeSID(5, 4), dcerpc.SidTypeWellKnownGroup},
	{"ANONYMOUS LOGON", "NT AUTHORITY", sidAnonymous, dcerpc.SidTypeWellKnownGroup},
	{"Authenticated Users", "NT AUTHORITY", sidAuthenticated, dcerpc.SidTypeWellKnownGroup},
	{"SYSTEM", "NT AUTHORITY", makeSID(5, 18), dcerpc.SidTypeWellKnownGroup},
	{"BUILTIN", "BUILTIN", makeSID(5, 32), dcerpc.SidTypeDomain},
	{"Administrators", "BUILTIN", makeSID(5, 32, 544), dcerpc.SidTypeAlias},
	{"Users", "BUILTIN", sidUsers, dcerpc.SidTypeAlias},
	{"Guests", "BUILTIN", sidGuests, dcerpc.SidTypeAlias},
}

// learned maps the RIDs handed out to the names they were made from, so
// that a lookup can name them back: a hash does not reverse. userRID
// depends on the name alone, so one table serves every Server.
var learned = struct {
	sync.Mutex
	names map[uint32]string
}{names: map[uint32]string{}}

// learn returns the RID of name and remembers it, forgetting an
// arbitrary name when the table is full.
func learn(name string) uint32 {
	rid := userRID(name)
	learned.Lock()
	defer learned.Unlock()
	if _, ok := learned.names[rid]; !ok && len(learned.names) >= maxLearnedNames {
		for k := range learned.names {
			delete(learned.names, k)
			break
		}
	}
	learned.names[rid] = name
	return rid
}

// netbios is the machine name lookups give as the local users' domain.
func (s *Server) netbios() string { return strings.ToUpper(s.Name) }

// machine is the server's account domain. Its SID is derived from the
// server name, so renaming the server changes every built-in user SID.
func (s *Server) machine() account {
	h := sha256.Sum256([]byte("machine\x00" + strings.ToLower(s.Name)))
	sid := makeSID(5, 21, le.Uint32(h[0:]), le.Uint32(h[4:]), le.Uint32(h[8:]))
	return account{s.netbios(), s.netbios(), sid, dcerpc.SidTypeDomain}
}

// named are the accounts known without asking anyone: the well-known
// ones and the server's domain.
func (s *Server) named() []account { return slices.Concat(wellKnown, []account{s.machine()}) }

func (s *Server) local(name string) account {
	return account{name, s.netbios(), withRID(s.machine().sid, learn(name)), dcerpc.SidTypeUser}
}

// lookupName resolves "name", "DOMAIN\name" or "DOMAIN\": a well-known
// account or domain first, then a user; the empty name is the account
// domain, as in Samba. Accounts cannot be enumerated, so any user name
// resolves, to the SID Token gives or the built-in one, except in the
// well-known domains.
func (s *Server) lookupName(full string) (account, bool) {
	domain, name, qualified := strings.Cut(full, `\`)
	if !qualified || name == "" {
		domain, name = "", domain
	}
	if name == "" {
		return s.machine(), true
	}
	for _, a := range s.named() {
		if strings.EqualFold(a.name, name) && (domain == "" || strings.EqualFold(a.domain, domain)) {
			return a, true
		}
	}
	for _, a := range wellKnown {
		if a.typ == dcerpc.SidTypeDomain && strings.EqualFold(a.name, domain) {
			return account{}, false
		}
	}
	if s.Token != nil {
		d := domain
		if d == "" {
			d = s.Domain
		}
		if strs := s.Token(name, d); len(strs) > 0 {
			sid, err := parseSID(strs[0])
			return account{name, d, sid, dcerpc.SidTypeUser}, err == nil
		}
	}
	if domain != "" && !strings.EqualFold(domain, s.Name) && !strings.EqualFold(domain, s.Domain) {
		return account{}, false
	}
	return s.local(name), true
}

// sidIndex maps the SIDs the server can name to their accounts: the
// well-known ones, its own domain, the users of live sessions and of
// share lists, and the names learned since it started.
func (s *Server) sidIndex() map[string]account {
	idx := map[string]account{}
	machine := s.machine().sid
	learned.Lock()
	for rid, name := range learned.names {
		sid := withRID(machine, rid)
		idx[string(sid)] = account{name, s.netbios(), sid, dcerpc.SidTypeUser}
	}
	learned.Unlock()
	for _, sh := range s.Shares {
		for _, u := range sh.Users {
			a := s.local(u)
			idx[string(a.sid)] = a
		}
	}
	st := &s.state
	st.mu.Lock()
	sessions := make([]*session, 0, len(st.sessions))
	for _, ss := range st.sessions {
		sessions = append(sessions, ss)
	}
	st.mu.Unlock()
	for _, ss := range sessions {
		if a, ok := s.sessionAccount(ss); ok {
			idx[string(a.sid)] = a
		}
	}
	for _, a := range s.named() {
		idx[string(a.sid)] = a
	}
	return idx
}

// sessionAccount is the account ss runs as, none for a null session or
// one not yet authenticated.
func (s *Server) sessionAccount(ss *session) (account, bool) {
	ss.mu.Lock()
	user, domain, anon, token := ss.user, ss.domain, ss.anon, ss.token
	ss.mu.Unlock()
	switch {
	case anon:
		return account{"ANONYMOUS LOGON", "NT AUTHORITY", sidAnonymous, dcerpc.SidTypeWellKnownGroup}, true
	case user == "":
		return account{}, false
	case token != nil:
		if domain == "" {
			domain = s.Domain
		}
		return account{user, domain, token[0], dcerpc.SidTypeUser}, true
	}
	return s.local(user), true
}

// domains collects the domains a lookup's answer refers to.
type domains struct {
	list  []dcerpc.TrustInfo
	index map[string]int32
}

func (d *domains) add(a account) int32 {
	sid := a.domainSID()
	if i, ok := d.index[string(sid)]; ok {
		return i
	}
	if d.index == nil {
		d.index = map[string]int32{}
	}
	i := int32(len(d.list))
	d.list = append(d.list, dcerpc.TrustInfo{Name: a.domain, SID: sid})
	d.index[string(sid)] = i
	return i
}

func (s *Server) lookupNames(names []string) ([]dcerpc.TrustInfo, []dcerpc.Translation) {
	var ds domains
	items := make([]dcerpc.Translation, len(names))
	for i, n := range names {
		a, ok := s.lookupName(n)
		if !ok {
			items[i] = dcerpc.Translation{Type: dcerpc.SidTypeUnknown, DomainIndex: -1}
			continue
		}
		items[i] = dcerpc.Translation{Type: a.typ, Name: a.name, SID: a.sid, DomainIndex: ds.add(a)}
	}
	return ds.list, items
}

// lookupSids names sids; one it cannot name keeps its string form, as
// Windows does.
func (s *Server) lookupSids(sids [][]byte) ([]dcerpc.TrustInfo, []dcerpc.Translation) {
	var ds domains
	idx := s.sidIndex()
	items := make([]dcerpc.Translation, len(sids))
	for i, sid := range sids {
		a, ok := idx[string(sid)]
		if !ok {
			items[i] = dcerpc.Translation{Type: dcerpc.SidTypeUnknown, Name: dcerpc.SIDString(sid), SID: sid, DomainIndex: -1}
			continue
		}
		items[i] = dcerpc.Translation{Type: a.typ, Name: a.name, SID: sid, DomainIndex: ds.add(a)}
	}
	return ds.list, items
}

// policyInfo answers the domain classes of LsarQueryInformationPolicy for
// a standalone server: a workgroup as primary domain, without SID, and
// the machine as account domain.
func (s *Server) policyInfo(class uint16) *dcerpc.PolicyInfo {
	switch class {
	case dcerpc.PolicyPrimaryDomainInformation, dcerpc.PolicyDNSDomainInformation, dcerpc.PolicyDNSDomainInformationInt:
		return &dcerpc.PolicyInfo{Class: class, Name: strings.ToUpper(s.Domain)}
	case dcerpc.PolicyAccountDomainInformation:
		m := s.machine()
		return &dcerpc.PolicyInfo{Class: class, Name: m.name, SID: m.sid}
	}
	return nil
}

// openHandle opens a handle on the pipe for obj, which object gives
// back.
func (p *pipe) openHandle(obj any) (dcerpc.PolicyHandle, uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var h dcerpc.PolicyHandle
	if len(p.handles) >= maxPolicyHandles {
		return h, dcerpc.StatusInsufficientResources
	}
	p.lastHandle++
	le.PutUint32(h[4:], p.lastHandle)
	p.handles[h] = obj
	return h, 0
}

// handle checks that h is open on the pipe, closing it if asked.
func (p *pipe) handle(h dcerpc.PolicyHandle, close bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.handles[h]
	if close {
		delete(p.handles, h)
	}
	return ok
}

// lsarpc answers an lsarpc call, or names the fault to answer it with. An
// unknown policy handle faults as Windows' RPC runtime does.
func (p *pipe) lsarpc(opnum uint16, stub []byte) ([]byte, uint32) {
	switch opnum {
	case dcerpc.OpLsarOpenPolicy, dcerpc.OpLsarOpenPolicy2:
		if dcerpc.ParseOpenPolicyRequest(opnum, stub) != nil {
			return nil, dcerpc.FaultProtoError
		}
		return dcerpc.EncodeHandleResponse(p.openHandle(nil)), 0
	case dcerpc.OpLsarOpenPolicy3:
		if dcerpc.ParseOpenPolicyRequest(opnum, stub) != nil {
			return nil, dcerpc.FaultProtoError
		}
		return dcerpc.EncodeOpenPolicy3Response(p.openHandle(nil)), 0
	case dcerpc.OpLsarClose:
		h, err := dcerpc.ParseCloseRequest(stub)
		switch {
		case err != nil:
			return nil, dcerpc.FaultProtoError
		case !p.handle(h, true):
			return nil, dcerpc.FaultContextMismatch
		}
		return dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, 0), 0
	case dcerpc.OpLsarQueryInformationPolicy, dcerpc.OpLsarQueryInformationPolicy2:
		h, class, err := dcerpc.ParseQueryInfoPolicyRequest(stub)
		switch {
		case err != nil:
			return nil, dcerpc.FaultProtoError
		case !p.handle(h, false):
			return nil, dcerpc.FaultContextMismatch
		}
		if info := p.srv.policyInfo(class); info != nil {
			return dcerpc.EncodeQueryInfoPolicyResponse(info, 0), 0
		}
		return dcerpc.EncodeQueryInfoPolicyResponse(nil, dcerpc.StatusInvalidInfoClass), 0
	case dcerpc.OpLsarLookupNames, dcerpc.OpLsarLookupNames2, dcerpc.OpLsarLookupNames3, dcerpc.OpLsarLookupNames4:
		h, names, err := dcerpc.ParseLookupNamesRequest(opnum, stub)
		switch {
		case err != nil:
			return nil, dcerpc.FaultProtoError
		case opnum != dcerpc.OpLsarLookupNames4 && !p.handle(h, false):
			return nil, dcerpc.FaultContextMismatch
		}
		ds, items := p.srv.lookupNames(names)
		return dcerpc.EncodeLookupNamesResponse(opnum, ds, items), 0
	case dcerpc.OpLsarLookupSids, dcerpc.OpLsarLookupSids2, dcerpc.OpLsarLookupSids3:
		h, sids, err := dcerpc.ParseLookupSidsRequest(opnum, stub)
		switch {
		case err != nil:
			return nil, dcerpc.FaultProtoError
		case opnum != dcerpc.OpLsarLookupSids3 && !p.handle(h, false):
			return nil, dcerpc.FaultContextMismatch
		}
		ds, items := p.srv.lookupSids(sids)
		return dcerpc.EncodeLookupSidsResponse(opnum, ds, items), 0
	case dcerpc.OpLsarGetUserName:
		withDomain, err := dcerpc.ParseGetUserNameRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		a, _ := p.srv.sessionAccount(p.sess)
		return dcerpc.EncodeGetUserNameResponse(a.name, a.domain, withDomain), 0
	}
	return nil, dcerpc.FaultOpRangeError
}

// dssetup answers DsRolerGetPrimaryDomainInformation: a standalone server
// in a workgroup, neither upgrading nor changing role.
func (p *pipe) dssetup(opnum uint16, stub []byte) ([]byte, uint32) {
	if opnum != dcerpc.OpDsRolerGetPrimaryDomainInformation {
		return nil, dcerpc.FaultOpRangeError
	}
	level, err := dcerpc.ParseDsRoleRequest(stub)
	switch {
	case err != nil:
		return nil, dcerpc.FaultProtoError
	case level < dcerpc.DsRolePrimaryDomainInfoBasic || level > dcerpc.DsRoleOperationState:
		return dcerpc.EncodeDsRoleResponse(nil, errorInvalidParm), 0
	}
	return dcerpc.EncodeDsRoleResponse(&dcerpc.DsRoleInfo{Level: level, Role: dcerpc.DsRoleStandaloneServer,
		Domain: strings.ToUpper(p.srv.Domain)}, 0), 0
}
