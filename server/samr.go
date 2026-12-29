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
	"slices"
	"strings"

	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/smb2"
)

const (
	ridNone           = 513
	ridAdministrators = 544
	ridUsers          = 545
	ridGuests         = 546

	acbNormal      = 0x00000010
	acbPwNoExpire  = 0x00000200
	groupMandatory = 0x00000007

	samServerEnumerateDomains    = 0x00000010
	samServerLookupDomain        = 0x00000020
	domainReadPasswordParameters = 0x00000001
	domainReadOtherParameters    = 0x00000004
	domainGetAliasMembership     = 0x00000080
	domainListAccounts           = 0x00000100
	domainLookup                 = 0x00000200
	userReadGeneral              = 0x00000001
	userListGroups               = 0x00000100
	groupReadInformation         = 0x00000001
	groupListMembers             = 0x00000010
	aliasListMembers             = 0x00000004
	aliasReadInformation         = 0x00000008

	ntNever    = 0x7fffffffffffffff
	ageNever   = 0x8000000000000000
	lockout30m = ^uint64(18000000000 - 1)
)

type samrKind int

const (
	samrAny samrKind = iota - 1
	samrServer
	samrDomain
	samrUser
	samrGroup
	samrAlias
)

// samrObject is what a samr handle refers to: the server, one of its two
// domains, or an account of a domain, and the access the handle grants.
type samrObject struct {
	kind    samrKind
	builtin bool
	granted uint32
	samAccount
}

const (
	accessSystemSecurity = 0x01000000
	maximumAllowed       = 0x02000000
	genericAll           = 0x10000000
	genericExecute       = 0x20000000
	genericWrite         = 0x40000000
	genericRead          = 0x80000000
	readControl          = 0x00020000
)

// samrRights are, per kind of object, what the generic rights map to,
// MS-SAMR 2.2.1, and what anyone who is not an administrator gets, as the
// default descriptors of Windows grant Everyone: reading and looking up.
var samrRights = map[samrKind]struct{ read, write, execute, all, granted uint32 }{
	samrServer: {0x00020010, 0x0002000e, 0x00020021, 0x000f003f, 0x00020031},
	samrDomain: {0x00020084, 0x0002047a, 0x00020301, 0x000f07ff, 0x00020385},
	samrUser:   {0x0002031a, 0x00020044, 0x00020041, 0x000f07ff, 0x0002031b},
	samrGroup:  {0x00020010, 0x0002000b, 0x00020004, 0x000f001f, 0x00020011},
	samrAlias:  {0x00020004, 0x00020013, 0x00020008, 0x000f001f, 0x0002000c},
}

// samrGrant is the access a handle to an object of kind gets for want, or
// false when want holds a right nobody here has: nobody is an
// administrator, as nothing can be changed.
func samrGrant(kind samrKind, want uint32) (uint32, bool) {
	r := samrRights[kind]
	var granted uint32
	if want&maximumAllowed != 0 {
		granted = r.granted
	}
	for _, g := range []struct{ bit, rights uint32 }{{genericRead, r.read}, {genericWrite, r.write},
		{genericExecute, r.execute}, {genericAll, r.all}} {
		if want&g.bit != 0 {
			want |= g.rights
		}
	}
	want &^= maximumAllowed | genericRead | genericWrite | genericExecute | genericAll
	if want&^r.granted != 0 {
		return 0, false
	}
	return granted | want, true
}

// samrOpenHandle opens a handle to o for want.
func (p *pipe) samrOpenHandle(o *samrObject, want uint32) (dcerpc.PolicyHandle, uint32) {
	granted, ok := samrGrant(o.kind, want)
	if !ok {
		return dcerpc.PolicyHandle{}, dcerpc.StatusAccessDenied
	}
	o.granted = granted
	return p.openHandle(o)
}

// samAccount is an account of a samr domain.
type samAccount struct {
	rid  uint32
	name string
	typ  uint32
}

var sidBuiltin = makeSID(5, 32)

// withRID is the SID of the account rid of domain.
func withRID(domain []byte, rid uint32) []byte {
	sid := le.AppendUint32(append([]byte(nil), domain...), rid)
	sid[1]++
	return sid
}

// ridOf is the last sub-authority of sid.
func ridOf(sid []byte) uint32 { return le.Uint32(sid[len(sid)-4:]) }

func (s *Server) samrDomainSID(builtin bool) []byte {
	if builtin {
		return sidBuiltin
	}
	return s.machine().sid
}

func samrDomainName(s *Server, builtin bool) string {
	if builtin {
		return "Builtin"
	}
	return s.netbios()
}

// localUsers are the users the server knows by name and gives built-in
// SIDs: those of share lists, of live sessions without a Token, and the
// names lookups resolved since it started. Accounts cannot be listed,
// so a user who never connected and is in no list is not there.
func (s *Server) localUsers() map[uint32]string {
	users := map[uint32]string{}
	add := func(name string) {
		rid := userRID(name)
		if old, ok := users[rid]; !ok || name < old {
			users[rid] = name
		}
	}
	learned.Lock()
	for _, name := range learned.names {
		add(name)
	}
	learned.Unlock()
	for _, sh := range s.Shares {
		for _, u := range sh.Users {
			add(u)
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
		ss.mu.Lock()
		user, local := ss.user, !ss.anon && ss.token == nil
		ss.mu.Unlock()
		if local && user != "" {
			add(user)
		}
	}
	return users
}

// samAccounts are the accounts of a domain, by RID: the local users and
// the None group in the machine domain, the three aliases every machine
// has in Builtin.
func (s *Server) samAccounts(builtin bool) []samAccount {
	if builtin {
		return []samAccount{{ridAdministrators, "Administrators", dcerpc.SidTypeAlias},
			{ridUsers, "Users", dcerpc.SidTypeAlias}, {ridGuests, "Guests", dcerpc.SidTypeAlias}}
	}
	list := []samAccount{{ridNone, "None", dcerpc.SidTypeGroup}}
	for rid, name := range s.localUsers() {
		list = append(list, samAccount{rid, name, dcerpc.SidTypeUser})
	}
	slices.SortFunc(list, func(a, b samAccount) int { return int(a.rid) - int(b.rid) })
	return list
}

func (s *Server) samAccount(builtin bool, rid uint32) (samAccount, bool) {
	for _, a := range s.samAccounts(builtin) {
		if a.rid == rid {
			return a, true
		}
	}
	return samAccount{}, false
}

var aliasComments = map[uint32]string{
	ridAdministrators: "Administrators have complete and unrestricted access to the computer",
	ridUsers:          "Users are prevented from making accidental or intentional system-wide changes",
	ridGuests:         "Guests have the same access as members of the Users group by default",
}

// aliasMembers are the members of a Builtin alias: Users holds whoever
// authenticated, as on Windows; nobody is an administrator or a guest.
func aliasMembers(rid uint32) [][]byte {
	if rid == ridUsers {
		return [][]byte{makeSID(5, 4), sidAuthenticated}
	}
	return nil
}

// aliasMembership is what SamrGetAliasMembership answers for sids: Users
// for the members of Users and for the local users.
func (s *Server) aliasMembership(builtin bool, sids [][]byte) []uint32 {
	if !builtin {
		return nil
	}
	users := s.localUsers()
	machine := s.machine().sid
	for _, sid := range sids {
		if hasSID(aliasMembers(ridUsers), sid) {
			return []uint32{ridUsers}
		}
		if len(sid) < 12 {
			continue
		}
		if _, ok := users[ridOf(sid)]; ok && bytes.Equal(sid, withRID(machine, ridOf(sid))) {
			return []uint32{ridUsers}
		}
	}
	return nil
}

// page cuts the part of all a call enumerating from resume returns under
// about max bytes, and where the next one resumes.
func page(all []dcerpc.SamEntry, resume, max uint32) ([]dcerpc.SamEntry, uint32, uint32) {
	start := int(min(resume, uint32(len(all))))
	end, size := start, 0
	for end < len(all) {
		size += 12 + 2*len(all[end].Name)
		if end > start && uint32(size) > max {
			break
		}
		end++
	}
	if end < len(all) {
		return all[start:end], uint32(end), dcerpc.StatusMoreEntries
	}
	return all[start:end], uint32(end), 0
}

func (s *Server) domainInfo(builtin bool, level uint16) *dcerpc.DomainInfo {
	d := &dcerpc.DomainInfo{Level: level, MaxPasswordAge: ageNever, ForceLogoff: ageNever,
		Name: samrDomainName(s, builtin), Primary: s.netbios(), ModifiedCount: 1,
		CreationTime: uint64(smb2.NewFiletime(s.start)), State: 1, Role: 3,
		LockoutDuration: lockout30m, LockoutWindow: lockout30m}
	for _, a := range s.samAccounts(builtin) {
		switch a.typ {
		case dcerpc.SidTypeUser:
			d.Users++
		case dcerpc.SidTypeGroup:
			d.Groups++
		case dcerpc.SidTypeAlias:
			d.Aliases++
		}
	}
	switch level {
	case 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13:
		return d
	}
	return nil
}

func userInfo(a samAccount, level uint16) *dcerpc.UserInfo {
	u := &dcerpc.UserInfo{Level: level, Name: a.name, RID: a.rid, PrimaryGroup: ridNone,
		AccountControl: acbNormal | acbPwNoExpire, PasswordMustChange: ntNever, AccountExpires: ntNever,
		LogonHours: bytes.Repeat([]byte{0xff}, 21)}
	switch level {
	case 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 20:
	case 21:
		u.FieldsPresent = 0x00ffffff
	default:
		return nil
	}
	return u
}

// samrSD is the descriptor of every samr object: Administrators own it
// and may do anything, everyone else may read and look up.
func samrSD() *sd {
	ace := func(mask uint32, sid []byte) []byte {
		b := []byte{aceAllowed, 0, 0, 0}
		b = le.AppendUint32(b, mask)
		b = append(b, sid...)
		le.PutUint16(b[2:], uint16(len(b)))
		return b
	}
	admins := makeSID(5, 32, ridAdministrators)
	return &sd{control: seDACLPresent, owner: admins, group: admins,
		dacl: encodeACL([][]byte{ace(0x00020031, sidEveryone), ace(0x000f003f, admins)})}
}

// samrHandle returns the object of an open handle, faulting when there is
// none and failing with STATUS_INVALID_HANDLE when it is not of kind and
// STATUS_ACCESS_DENIED when it was not opened for need.
func (p *pipe) samrHandle(h dcerpc.PolicyHandle, kind samrKind, need uint32) (*samrObject, uint32, uint32) {
	p.mu.Lock()
	v, ok := p.handles[h]
	p.mu.Unlock()
	if !ok {
		return nil, 0, dcerpc.FaultContextMismatch
	}
	o, _ := v.(*samrObject)
	switch {
	case o == nil || (o.kind != kind && kind != samrAny):
		return nil, dcerpc.StatusInvalidHandle, 0
	case o.granted&need != need:
		return nil, dcerpc.StatusAccessDenied, 0
	}
	return o, 0, 0
}

// samr answers a samr call, or names the fault to answer it with. Nothing
// changes the database: the server has no account store to change, so
// those calls fail with STATUS_ACCESS_DENIED, as they would for a user
// who is not an administrator.
func (p *pipe) samr(opnum uint16, stub []byte) ([]byte, uint32) {
	if write, handle := dcerpc.SamrWrite(opnum); write {
		if handle {
			h, err := dcerpc.ParseCloseRequest(stub)
			if err != nil {
				return nil, dcerpc.FaultProtoError
			}
			if !p.handle(h, false) {
				return nil, dcerpc.FaultContextMismatch
			}
		}
		return dcerpc.EncodeDeniedResponse(opnum, dcerpc.StatusAccessDenied), 0
	}
	switch opnum {
	case dcerpc.OpSamrConnect, dcerpc.OpSamrConnect2, dcerpc.OpSamrConnect3, dcerpc.OpSamrConnect4, dcerpc.OpSamrConnect5:
		return p.samrConnect(opnum, stub)
	case dcerpc.OpSamrCloseHandle:
		h, err := dcerpc.ParseCloseRequest(stub)
		switch {
		case err != nil:
			return nil, dcerpc.FaultProtoError
		case !p.handle(h, true):
			return nil, dcerpc.FaultContextMismatch
		}
		return dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, 0), 0
	case dcerpc.OpSamrQuerySecurityObject:
		h, info, err := dcerpc.ParseQuerySecurityRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		if _, st, fault := p.samrHandle(h, samrAny, readControl); fault != 0 || st != 0 {
			return dcerpc.EncodeSecurityResponse(nil, st), fault
		}
		return dcerpc.EncodeSecurityResponse(samrSD().filter(info).encode(), 0), 0
	case dcerpc.OpSamrLookupDomainInSamServer, dcerpc.OpSamrEnumerateDomainsInSamServer, dcerpc.OpSamrOpenDomain:
		return p.samrServer(opnum, stub)
	case dcerpc.OpSamrRemoveMemberFromForeignDomain:
		// No alias holds a member that could be removed.
		h, err := dcerpc.ParseCloseRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		_, st, fault := p.samrHandle(h, samrDomain, domainLookup)
		return le.AppendUint32(nil, st), fault
	case dcerpc.OpSamrGetDomainPasswordInformation:
		return dcerpc.EncodePasswordInfoResponse(0, 0, 0), 0
	case dcerpc.OpSamrOpenUser, dcerpc.OpSamrOpenGroup, dcerpc.OpSamrOpenAlias, dcerpc.OpSamrRidToSid:
		return p.samrOpen(opnum, stub)
	case dcerpc.OpSamrQueryInformationDomain, dcerpc.OpSamrQueryInformationDomain2,
		dcerpc.OpSamrEnumerateGroupsInDomain, dcerpc.OpSamrEnumerateUsersInDomain, dcerpc.OpSamrEnumerateAliasesInDomain,
		dcerpc.OpSamrGetAliasMembership, dcerpc.OpSamrLookupNamesInDomain, dcerpc.OpSamrLookupIdsInDomain:
		return p.samrDomain(opnum, stub)
	case dcerpc.OpSamrQueryDisplayInformation, dcerpc.OpSamrQueryDisplayInformation2, dcerpc.OpSamrQueryDisplayInformation3:
		return p.samrDisplay(stub)
	case dcerpc.OpSamrGetDisplayEnumerationIndex, dcerpc.OpSamrGetDisplayEnumerationIndex2:
		return p.samrDisplayIndex(stub)
	case dcerpc.OpSamrGetMembersInAlias, dcerpc.OpSamrQueryInformationUser, dcerpc.OpSamrQueryInformationUser2,
		dcerpc.OpSamrGetGroupsForUser, dcerpc.OpSamrGetUserDomainPasswordInformation, dcerpc.OpSamrQueryInformationGroup,
		dcerpc.OpSamrGetMembersInGroup, dcerpc.OpSamrQueryInformationAlias:
		return p.samrAccount(opnum, stub)
	}
	return nil, dcerpc.FaultOpRangeError
}

// samrConnect opens a server handle. Null sessions are refused, as on
// Windows by default: they would list every user name the server knows.
func (p *pipe) samrConnect(opnum uint16, stub []byte) ([]byte, uint32) {
	want, err := dcerpc.ParseSamrConnectRequest(opnum, stub)
	if err != nil {
		return nil, dcerpc.FaultProtoError
	}
	p.sess.mu.Lock()
	anon := p.sess.anon
	p.sess.mu.Unlock()
	h, st := dcerpc.PolicyHandle{}, uint32(dcerpc.StatusAccessDenied)
	if !anon {
		h, st = p.samrOpenHandle(&samrObject{kind: samrServer}, want)
	}
	if opnum == dcerpc.OpSamrConnect5 {
		return dcerpc.EncodeOpenPolicy3Response(h, st), 0
	}
	return dcerpc.EncodeHandleResponse(h, st), 0
}

// samrServer answers the calls made on a server handle.
func (p *pipe) samrServer(opnum uint16, stub []byte) ([]byte, uint32) {
	s := p.srv
	switch opnum {
	case dcerpc.OpSamrLookupDomainInSamServer:
		h, name, err := dcerpc.ParseLookupDomainRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		if _, st, fault := p.samrHandle(h, samrServer, samServerLookupDomain); fault != 0 || st != 0 {
			return dcerpc.EncodeSIDResponse(nil, st), fault
		}
		if name == "" {
			return dcerpc.EncodeSIDResponse(nil, dcerpc.StatusInvalidParam), 0
		}
		for _, builtin := range []bool{false, true} {
			if strings.EqualFold(name, samrDomainName(s, builtin)) {
				return dcerpc.EncodeSIDResponse(s.samrDomainSID(builtin), 0), 0
			}
		}
		return dcerpc.EncodeSIDResponse(nil, dcerpc.StatusNoSuchDomain), 0
	case dcerpc.OpSamrEnumerateDomainsInSamServer:
		h, resume, max, err := dcerpc.ParseEnumRequest(opnum, stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		if _, st, fault := p.samrHandle(h, samrServer, samServerEnumerateDomains); fault != 0 || st != 0 {
			return dcerpc.EncodeEnumResponse(0, nil, st), fault
		}
		entries, next, st := page([]dcerpc.SamEntry{{RID: 0, Name: s.netbios()}, {RID: 1, Name: "Builtin"}}, resume, max)
		return dcerpc.EncodeEnumResponse(next, entries, st), 0
	}
	h, want, sid, err := dcerpc.ParseOpenDomainRequest(stub)
	if err != nil {
		return nil, dcerpc.FaultProtoError
	}
	if _, st, fault := p.samrHandle(h, samrServer, samServerLookupDomain); fault != 0 || st != 0 {
		return dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, st), fault
	}
	for _, builtin := range []bool{false, true} {
		if bytes.Equal(sid, s.samrDomainSID(builtin)) {
			return dcerpc.EncodeHandleResponse(p.samrOpenHandle(&samrObject{kind: samrDomain, builtin: builtin}, want)), 0
		}
	}
	return dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, dcerpc.StatusNoSuchDomain), 0
}

// samrDomain answers the calls made on a domain handle.
func (p *pipe) samrDomain(opnum uint16, stub []byte) ([]byte, uint32) {
	s := p.srv
	switch opnum {
	case dcerpc.OpSamrQueryInformationDomain, dcerpc.OpSamrQueryInformationDomain2:
		h, level, err := dcerpc.ParseQueryInfoPolicyRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		need := uint32(domainReadOtherParameters)
		if level == 1 || level == 12 {
			need = domainReadPasswordParameters
		}
		d, st, fault := p.samrHandle(h, samrDomain, need)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeDomainInfoResponse(nil, st), fault
		}
		if info := s.domainInfo(d.builtin, level); info != nil {
			return dcerpc.EncodeDomainInfoResponse(info, 0), 0
		}
		return dcerpc.EncodeDomainInfoResponse(nil, dcerpc.StatusInvalidInfoClass), 0
	case dcerpc.OpSamrGetAliasMembership:
		h, sids, err := dcerpc.ParseAliasMembershipRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		d, st, fault := p.samrHandle(h, samrDomain, domainGetAliasMembership)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeULongsResponse(nil, st), fault
		}
		return dcerpc.EncodeULongsResponse(s.aliasMembership(d.builtin, sids), 0), 0
	case dcerpc.OpSamrLookupNamesInDomain:
		h, names, err := dcerpc.ParseSamrLookupNamesRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		d, st, fault := p.samrHandle(h, samrDomain, domainLookup)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeSamrLookupNamesResponse(nil, nil, st), fault
		}
		accounts := s.samAccounts(d.builtin)
		rids, types := make([]uint32, len(names)), make([]uint32, len(names))
		for i, n := range names {
			types[i] = dcerpc.SidTypeUnknown
			for _, a := range accounts {
				if strings.EqualFold(a.name, n) {
					rids[i], types[i] = a.rid, a.typ
					break
				}
			}
		}
		return dcerpc.EncodeSamrLookupNamesResponse(rids, types, 0), 0
	case dcerpc.OpSamrLookupIdsInDomain:
		h, rids, err := dcerpc.ParseLookupIdsRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		d, st, fault := p.samrHandle(h, samrDomain, domainLookup)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeLookupIdsResponse(nil, nil, st), fault
		}
		accounts := s.samAccounts(d.builtin)
		names, types := make([]string, len(rids)), make([]uint32, len(rids))
		for i, rid := range rids {
			types[i] = dcerpc.SidTypeUnknown
			for _, a := range accounts {
				if a.rid == rid {
					names[i], types[i] = a.name, a.typ
					break
				}
			}
		}
		return dcerpc.EncodeLookupIdsResponse(names, types, 0), 0
	}
	h, resume, max, err := dcerpc.ParseEnumRequest(opnum, stub)
	if err != nil {
		return nil, dcerpc.FaultProtoError
	}
	d, st, fault := p.samrHandle(h, samrDomain, domainListAccounts)
	if fault != 0 || st != 0 {
		return dcerpc.EncodeEnumResponse(0, nil, st), fault
	}
	typ := map[uint16]uint32{dcerpc.OpSamrEnumerateUsersInDomain: dcerpc.SidTypeUser,
		dcerpc.OpSamrEnumerateGroupsInDomain: dcerpc.SidTypeGroup, dcerpc.OpSamrEnumerateAliasesInDomain: dcerpc.SidTypeAlias}[opnum]
	var all []dcerpc.SamEntry
	for _, a := range s.samAccounts(d.builtin) {
		if a.typ == typ {
			all = append(all, dcerpc.SamEntry{RID: a.rid, Name: a.name})
		}
	}
	entries, next, st := page(all, resume, max)
	return dcerpc.EncodeEnumResponse(next, entries, st), 0
}

// samrOpen opens an account of a domain, or gives its SID.
func (p *pipe) samrOpen(opnum uint16, stub []byte) ([]byte, uint32) {
	h, want, rid, err := dcerpc.ParseSamrOpenRequest(opnum, stub)
	if err != nil {
		return nil, dcerpc.FaultProtoError
	}
	need := uint32(domainLookup)
	if opnum == dcerpc.OpSamrRidToSid {
		need = 0
	}
	d, st, fault := p.samrHandle(h, samrDomain, need)
	if opnum == dcerpc.OpSamrRidToSid {
		if fault != 0 || st != 0 {
			return dcerpc.EncodeSIDResponse(nil, st), fault
		}
		return dcerpc.EncodeSIDResponse(withRID(p.srv.samrDomainSID(d.builtin), rid), 0), 0
	}
	if fault != 0 || st != 0 {
		return dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, st), fault
	}
	kind, typ, missing := samrUser, uint32(dcerpc.SidTypeUser), uint32(dcerpc.StatusNoSuchUser)
	switch opnum {
	case dcerpc.OpSamrOpenGroup:
		kind, typ, missing = samrGroup, dcerpc.SidTypeGroup, dcerpc.StatusNoSuchGroup
	case dcerpc.OpSamrOpenAlias:
		kind, typ, missing = samrAlias, dcerpc.SidTypeAlias, dcerpc.StatusNoSuchAlias
	}
	a, ok := p.srv.samAccount(d.builtin, rid)
	if !ok || a.typ != typ {
		return dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, missing), 0
	}
	return dcerpc.EncodeHandleResponse(p.samrOpenHandle(&samrObject{kind: kind, builtin: d.builtin, samAccount: a}, want)), 0
}

// samrAccount answers the calls made on a user or an alias handle.
func (p *pipe) samrAccount(opnum uint16, stub []byte) ([]byte, uint32) {
	var h dcerpc.PolicyHandle
	var level uint16
	var err error
	switch opnum {
	case dcerpc.OpSamrQueryInformationUser, dcerpc.OpSamrQueryInformationUser2, dcerpc.OpSamrQueryInformationGroup,
		dcerpc.OpSamrQueryInformationAlias:
		h, level, err = dcerpc.ParseQueryInfoPolicyRequest(stub)
	default:
		h, err = dcerpc.ParseCloseRequest(stub)
	}
	if err != nil {
		return nil, dcerpc.FaultProtoError
	}
	switch opnum {
	case dcerpc.OpSamrGetMembersInAlias:
		a, st, fault := p.samrHandle(h, samrAlias, aliasListMembers)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeSIDsResponse(nil, st), fault
		}
		return dcerpc.EncodeSIDsResponse(aliasMembers(a.rid), 0), 0
	case dcerpc.OpSamrGetGroupsForUser:
		_, st, fault := p.samrHandle(h, samrUser, userListGroups)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeGroupsResponse(nil, st), fault
		}
		return dcerpc.EncodeGroupsResponse([]dcerpc.RIDAttr{{RID: ridNone, Attributes: groupMandatory}}, 0), 0
	case dcerpc.OpSamrGetUserDomainPasswordInformation:
		_, st, fault := p.samrHandle(h, samrUser, userReadGeneral)
		return dcerpc.EncodePasswordInfoResponse(0, 0, st), fault
	case dcerpc.OpSamrQueryInformationGroup:
		g, st, fault := p.samrHandle(h, samrGroup, groupReadInformation)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeGroupInfoResponse(nil, st), fault
		}
		info := &dcerpc.GroupInfo{Level: level, Name: g.name, AdminComment: "Ordinary Users", Attributes: groupMandatory,
			MemberCount: uint32(len(p.srv.localUsers()))}
		if level < 1 || level > 5 {
			return dcerpc.EncodeGroupInfoResponse(nil, dcerpc.StatusInvalidInfoClass), 0
		}
		return dcerpc.EncodeGroupInfoResponse(info, 0), 0
	case dcerpc.OpSamrQueryInformationAlias:
		a, st, fault := p.samrHandle(h, samrAlias, aliasReadInformation)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeAliasInfoResponse(nil, st), fault
		}
		if level < 1 || level > 3 {
			return dcerpc.EncodeAliasInfoResponse(nil, dcerpc.StatusInvalidInfoClass), 0
		}
		return dcerpc.EncodeAliasInfoResponse(&dcerpc.GroupInfo{Level: level, Name: a.name, AdminComment: aliasComments[a.rid],
			MemberCount: uint32(len(aliasMembers(a.rid)))}, 0), 0
	case dcerpc.OpSamrGetMembersInGroup:
		_, st, fault := p.samrHandle(h, samrGroup, groupListMembers)
		if fault != 0 || st != 0 {
			return dcerpc.EncodeGroupMembersResponse(nil, st), fault
		}
		var members []dcerpc.RIDAttr
		for _, a := range p.srv.samAccounts(false) {
			if a.typ == dcerpc.SidTypeUser {
				members = append(members, dcerpc.RIDAttr{RID: a.rid, Attributes: groupMandatory})
			}
		}
		return dcerpc.EncodeGroupMembersResponse(members, 0), 0
	}
	u, st, fault := p.samrHandle(h, samrUser, userReadGeneral)
	if fault != 0 || st != 0 {
		return dcerpc.EncodeUserInfoResponse(nil, st), fault
	}
	if info := userInfo(u.samAccount, level); info != nil {
		return dcerpc.EncodeUserInfoResponse(info, 0), 0
	}
	return dcerpc.EncodeUserInfoResponse(nil, dcerpc.StatusInvalidInfoClass), 0
}

// displayed lists the accounts SamrQueryDisplayInformation shows at
// level, by name: users (1, 4), machines (2: none) or groups (3, 5), the
// groups of the machine domain even on Builtin, as Windows does.
func (s *Server) displayed(builtin bool, level uint16) ([]samAccount, bool) {
	var typ uint32
	switch level {
	case 1, 4:
		typ = dcerpc.SidTypeUser
	case 2:
	case 3, 5:
		typ, builtin = dcerpc.SidTypeGroup, false
	default:
		return nil, false
	}
	var list []samAccount
	for _, a := range s.samAccounts(builtin) {
		if a.typ == typ {
			list = append(list, a)
		}
	}
	slices.SortFunc(list, func(a, b samAccount) int { return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)) })
	return list, true
}

// samrDisplay answers SamrQueryDisplayInformation, 2 and 3: count
// accounts at most from index on.
func (p *pipe) samrDisplay(stub []byte) ([]byte, uint32) {
	h, level, index, count, max, err := dcerpc.ParseDisplayRequest(stub)
	if err != nil {
		return nil, dcerpc.FaultProtoError
	}
	d, st, fault := p.samrHandle(h, samrDomain, domainListAccounts)
	if fault != 0 || st != 0 {
		return dcerpc.EncodeDisplayResponse(level, 0, nil, st), fault
	}
	list, ok := p.srv.displayed(d.builtin, level)
	if !ok {
		return dcerpc.EncodeDisplayResponse(level, 0, nil, dcerpc.StatusInvalidInfoClass), 0
	}
	all := make([]dcerpc.SamEntry, len(list))
	for i, a := range list {
		all[i] = dcerpc.SamEntry{RID: a.rid, Name: a.name}
	}
	part, next, st := page(all, index, max)
	if uint32(len(part)) > count {
		part, next, st = part[:count], index+count, dcerpc.StatusMoreEntries
	}
	ctl := uint32(acbNormal | acbPwNoExpire)
	if level == 3 {
		ctl = groupMandatory
	}
	entries := make([]dcerpc.DisplayEntry, len(part))
	for i, e := range part {
		entries[i] = dcerpc.DisplayEntry{Index: next - uint32(len(part)) + uint32(i) + 1, RID: e.RID, Control: ctl, Name: e.Name}
	}
	return dcerpc.EncodeDisplayResponse(level, uint32(len(all)), entries, st), 0
}

// samrDisplayIndex answers SamrGetDisplayEnumerationIndex and 2: where
// the first account whose name is not below prefix stands in the list.
func (p *pipe) samrDisplayIndex(stub []byte) ([]byte, uint32) {
	h, level, prefix, err := dcerpc.ParseDisplayIndexRequest(stub)
	if err != nil {
		return nil, dcerpc.FaultProtoError
	}
	d, st, fault := p.samrHandle(h, samrDomain, domainListAccounts)
	if fault != 0 || st != 0 {
		return dcerpc.EncodeULongResponse(0, st), fault
	}
	list, ok := p.srv.displayed(d.builtin, level)
	if !ok {
		return dcerpc.EncodeULongResponse(0, dcerpc.StatusInvalidInfoClass), 0
	}
	for i, a := range list {
		if strings.ToLower(a.name) >= strings.ToLower(prefix) {
			return dcerpc.EncodeULongResponse(uint32(i), 0), 0
		}
	}
	return dcerpc.EncodeULongResponse(0, dcerpc.StatusNoMoreEntries), 0
}
