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

package server_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	smbclient "github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
)

const maxAllowed = 0x02000000

// machineSID is the SID of the account domain of a server named name.
func machineSID(name string) []byte {
	h := sha256.Sum256([]byte("machine\x00" + strings.ToLower(name)))
	sid, _ := dcerpc.ParseSID(fmt.Sprintf("S-1-5-21-%d-%d-%d", le.Uint32(h[0:]), le.Uint32(h[4:]), le.Uint32(h[8:])))
	return sid
}

// userRID is the relative ID a server gives a user name.
func userRID(name string) uint32 {
	h := sha256.Sum256([]byte(strings.ToLower(name)))
	return 1000 + le.Uint32(h[12:])%0x7fff0000
}

func wantSamrStatus(t *testing.T, err error, st uint32) {
	t.Helper()
	var se *dcerpc.StatusError
	if !errors.As(err, &se) || se.Status != st {
		t.Fatalf("err = %v, want status %#x", err, st)
	}
}

// samrCall is rpcStub for responses of any size: the names other tests
// taught the process make enumerations span several fragments.
func samrCall(t *testing.T, c *client, fid smb2.FileID, pdus ...[]byte) ([]byte, uint32) {
	t.Helper()
	var out []byte
	for _, in := range pdus {
		h, resp := c.ioctl(fid, smb2.FSCTLPipeTransceive, in, 1<<16)
		ir, err := smb2.DecodeIoctlResponse(resp)
		if err != nil {
			t.Fatal(err)
		}
		out = ir.Output
		for st := h.Status; st == smb2.StatusBufferOverflow; {
			h, resp = c.call(smb2.Read, (&smb2.ReadRequest{FileID: fid, Length: 1 << 16}).Encode())
			rr, err := smb2.DecodeReadResponse(resp)
			if err != nil {
				t.Fatal(err)
			}
			out, st = append(out, rr.Data...), h.Status
		}
	}
	var stub []byte
	for len(out) > 0 {
		n := dcerpc.FragLength(out)
		ph, body, err := dcerpc.ParseHeader(out[:n])
		if err != nil {
			t.Fatal(err)
		}
		if ph.Type == dcerpc.PTypeFault {
			return nil, le.Uint32(body[8:])
		}
		part, err := dcerpc.ParseResponse(body)
		if err != nil {
			t.Fatal(err)
		}
		stub, out = append(stub, part...), out[n:]
	}
	return stub, 0
}

func TestSAMR(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) {
		s.Name = "srv"
		s.Anonymous = true
		s.Shares[0].Users = []string{"carol", testUser}
	})
	ctx := t.Context()
	m, err := session(t, addr, &smbclient.NTLM{User: testUser, Password: testPass}).OpenSAMR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	machine := dcerpc.SIDString(machineSID("srv"))

	t.Run("domains", func(t *testing.T) {
		got, err := m.Domains(ctx)
		if err != nil || !reflect.DeepEqual(got, []string{"SRV", "Builtin"}) {
			t.Fatal(got, err)
		}
		for name, want := range map[string]string{"srv": machine, "BUILTIN": "S-1-5-32"} {
			if sid, err := m.LookupDomain(ctx, name); err != nil || sid != want {
				t.Fatal(name, sid, err)
			}
		}
		_, err = m.LookupDomain(ctx, "WORKGROUP")
		wantSamrStatus(t, err, dcerpc.StatusNoSuchDomain)
		_, err = m.LookupDomain(ctx, "")
		wantSamrStatus(t, err, dcerpc.StatusInvalidParam)
		_, err = m.OpenDomain(ctx, "S-1-5-21-1-2-3")
		wantSamrStatus(t, err, dcerpc.StatusNoSuchDomain)
		if _, err := m.OpenDomain(ctx, "nope"); err == nil {
			t.Fatal("bad SID opened")
		}
	})

	d, err := m.OpenDomain(ctx, machine)
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.OpenDomain(ctx, "S-1-5-32")
	if err != nil {
		t.Fatal(err)
	}
	rid := userRID(testUser)

	t.Run("domain info", func(t *testing.T) {
		for _, level := range []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13} {
			info, err := d.Info(ctx, level)
			if err != nil || info.Level != level {
				t.Fatal(level, info, err)
			}
		}
		info, err := d.Info(ctx, 2)
		if err != nil || info.Name != "SRV" || info.Role != 3 || info.Groups != 1 || info.Aliases != 0 || info.Users < 2 {
			t.Fatalf("%+v %v", info, err)
		}
		info, err = b.Info(ctx, 2)
		if err != nil || info.Name != "Builtin" || info.Aliases != 3 || info.Users != 0 {
			t.Fatalf("%+v %v", info, err)
		}
		_, err = d.Info(ctx, 10)
		wantSamrStatus(t, err, dcerpc.StatusInvalidInfoClass)
	})

	t.Run("enumerate", func(t *testing.T) {
		users, err := d.Users(ctx)
		if err != nil || !slices.Contains(users, dcerpc.SamEntry{RID: rid, Name: testUser}) ||
			!slices.Contains(users, dcerpc.SamEntry{RID: userRID("carol"), Name: "carol"}) {
			t.Fatal(users, err)
		}
		if !slices.IsSortedFunc(users, func(a, b dcerpc.SamEntry) int { return int(a.RID) - int(b.RID) }) {
			t.Fatal("not sorted by RID")
		}
		groups, err := d.Groups(ctx)
		if err != nil || !reflect.DeepEqual(groups, []dcerpc.SamEntry{{RID: 513, Name: "None"}}) {
			t.Fatal(groups, err)
		}
		aliases, err := d.Aliases(ctx)
		if err != nil || aliases != nil {
			t.Fatal(aliases, err)
		}
		aliases, err = b.Aliases(ctx)
		want := []dcerpc.SamEntry{{RID: 544, Name: "Administrators"}, {RID: 545, Name: "Users"}, {RID: 546, Name: "Guests"}}
		if err != nil || !reflect.DeepEqual(aliases, want) {
			t.Fatal(aliases, err)
		}
		if users, err := b.Users(ctx); err != nil || users != nil {
			t.Fatal(users, err)
		}
	})

	t.Run("lookup", func(t *testing.T) {
		rids, types, err := d.LookupNames(ctx, []string{strings.ToUpper(testUser), "none", "nobody"})
		if err != nil || !reflect.DeepEqual(rids, []uint32{rid, 513, 0}) ||
			!reflect.DeepEqual(types, []uint32{dcerpc.SidTypeUser, dcerpc.SidTypeGroup, dcerpc.SidTypeUnknown}) {
			t.Fatal(rids, types, err)
		}
		names, types, err := b.LookupRIDs(ctx, []uint32{545, 1000})
		if err != nil || !reflect.DeepEqual(names, []string{"Users", ""}) ||
			!reflect.DeepEqual(types, []uint32{dcerpc.SidTypeAlias, dcerpc.SidTypeUnknown}) {
			t.Fatal(names, types, err)
		}
		names, _, err = d.LookupRIDs(ctx, []uint32{rid})
		if err != nil || names[0] != testUser {
			t.Fatal(names, err)
		}
	})

	t.Run("aliases", func(t *testing.T) {
		withRID := fmt.Sprintf("%s-%d", machine, rid)
		for _, tc := range []struct {
			d    *smbclient.SAMRDomain
			sids []string
			want []uint32
		}{
			{b, []string{"S-1-5-11"}, []uint32{545}},
			{b, []string{withRID}, []uint32{545}},
			{b, []string{"S-1-5-21-1-2-3-4", "S-1-1-0", "S-1-5"}, nil},
			{d, []string{"S-1-5-11"}, nil},
		} {
			got, err := tc.d.AliasMembership(ctx, tc.sids)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatal(tc.sids, got, err)
			}
		}
		if _, err := b.AliasMembership(ctx, []string{"nope"}); err == nil {
			t.Fatal("bad SID sent")
		}
		members, err := b.AliasMembers(ctx, 545)
		if err != nil || !reflect.DeepEqual(members, []string{"S-1-5-4", "S-1-5-11"}) {
			t.Fatal(members, err)
		}
		if members, err := b.AliasMembers(ctx, 544); err != nil || members != nil {
			t.Fatal(members, err)
		}
		_, err = b.AliasMembers(ctx, 513)
		wantSamrStatus(t, err, dcerpc.StatusNoSuchAlias)
	})

	t.Run("users", func(t *testing.T) {
		for _, level := range []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 20, 21} {
			if info, err := d.UserInfo(ctx, rid, level); err != nil || info.Level != level {
				t.Fatal(level, info, err)
			}
		}
		info, err := d.UserInfo(ctx, rid, 21)
		if err != nil || info.Name != testUser || info.RID != rid || info.PrimaryGroup != 513 || info.AccountControl != 0x210 ||
			len(info.LogonHours) != 21 {
			t.Fatalf("%+v %v", info, err)
		}
		_, err = d.UserInfo(ctx, rid, 15)
		wantSamrStatus(t, err, dcerpc.StatusInvalidInfoClass)
		_, err = d.UserInfo(ctx, 1, 1)
		wantSamrStatus(t, err, dcerpc.StatusNoSuchUser)
		groups, err := d.UserGroups(ctx, rid)
		if err != nil || !reflect.DeepEqual(groups, []dcerpc.RIDAttr{{RID: 513, Attributes: 7}}) {
			t.Fatal(groups, err)
		}
	})

	t.Run("anonymous", func(t *testing.T) {
		_, err := session(t, addr, smbclient.Anonymous{}).OpenSAMR(ctx)
		wantSamrStatus(t, err, dcerpc.StatusAccessDenied)
	})

	if err := d.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(ctx); err == nil {
		t.Fatal("closed twice")
	}
	if err := m.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// Enumerations past the client's page size go on from where they stopped.
func TestSAMRPaging(t *testing.T) {
	var users []string
	for i := range 1300 {
		users = append(users, fmt.Sprintf("paging-user-with-a-long-name-%04d", i))
	}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].Users = users })
	ctx := t.Context()
	m, err := session(t, addr, &smbclient.NTLM{User: testUser, Password: testPass}).OpenSAMR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sid, err := m.LookupDomain(ctx, "GOSMB")
	if err != nil {
		t.Fatal(err)
	}
	d, err := m.OpenDomain(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range got {
		if strings.HasPrefix(e.Name, "paging-user") {
			n++
		}
	}
	if n != len(users) {
		t.Fatalf("%d of %d users", n, len(users))
	}
}

func TestSAMRPipe(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].Users = []string{"zed", "amy"} })
	bind := (&dcerpc.Bind{CallID: 1, Abstract: dcerpc.SAMR, Transfer: []dcerpc.SyntaxID{dcerpc.NDR20}}).Encode(dcerpc.PTypeBind)
	req := func(opnum uint16, stub []byte) []byte { return dcerpc.EncodeRequest(2, 0, opnum, stub) }
	machine := machineSID("GOSMB")
	builtin, _ := dcerpc.ParseSID("S-1-5-32")
	hs, hd, hx := dcerpc.PolicyHandle{4: 1}, dcerpc.PolicyHandle{4: 2}, dcerpc.PolicyHandle{4: 3}
	bogus := dcerpc.PolicyHandle{4: 99}
	connectAs := func(access uint32) []byte {
		return req(dcerpc.OpSamrConnect2, dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect2, `\\srv`, access))
	}
	connect := connectAs(maxAllowed)
	openDomain := func(sid []byte, access uint32) []byte {
		return req(dcerpc.OpSamrOpenDomain, dcerpc.EncodeOpenDomainRequest(hs, access, sid))
	}
	machineDom, builtinDom := openDomain(machine, maxAllowed), openDomain(builtin, maxAllowed)
	open := func(opnum uint16, rid, access uint32) []byte {
		return req(opnum, dcerpc.EncodeSamrOpenRequest(opnum, hd, access, rid))
	}
	query := func(opnum uint16, h dcerpc.PolicyHandle, level uint16) []byte {
		return req(opnum, dcerpc.EncodeQueryInfoPolicyRequest(h, level))
	}
	onHandle := func(opnum uint16, h dcerpc.PolicyHandle) []byte { return req(opnum, dcerpc.EncodeCloseRequest(h)) }
	display := func(opnum, level uint16, index, count, max uint32) []byte {
		return req(opnum, dcerpc.EncodeDisplayRequest(hd, level, index, count, max))
	}
	status := func(want uint32, parse func([]byte) error) func(*testing.T, []byte) {
		return func(t *testing.T, stub []byte) {
			t.Helper()
			err := parse(stub)
			if want == 0 && err != nil {
				t.Fatal(err)
			}
			if want != 0 {
				wantSamrStatus(t, err, want)
			}
		}
	}
	handleStatus := func(want uint32) func(*testing.T, []byte) {
		return status(want, func(b []byte) error { _, err := dcerpc.ParseHandleResponse(b); return err })
	}
	domainStatus := func(want uint32) func(*testing.T, []byte) {
		return status(want, func(b []byte) error { _, err := dcerpc.ParseDomainInfoResponse(b); return err })
	}
	userStatus := func(want uint32) func(*testing.T, []byte) {
		return status(want, func(b []byte) error { _, err := dcerpc.ParseUserInfoResponse(b); return err })
	}
	displayed := func(level uint16, names []string, more bool) func(*testing.T, []byte) {
		return func(t *testing.T, stub []byte) {
			gl, entries, gm, err := dcerpc.ParseDisplayResponse(stub)
			var got []string
			for _, e := range entries {
				got = append(got, e.Name)
			}
			if err != nil || gl != level || gm != more || !reflect.DeepEqual(got, names) {
				t.Fatal(gl, entries, gm, err)
			}
		}
	}
	index := func(want uint32, st uint32) func(*testing.T, []byte) {
		return func(t *testing.T, stub []byte) {
			got, err := dcerpc.ParseULongResponse(stub)
			if st != 0 {
				wantSamrStatus(t, err, st)
				return
			}
			if err != nil || got != want {
				t.Fatal(got, err)
			}
		}
	}
	amy := userRID("amy")

	tests := []struct {
		name  string
		in    [][]byte
		fault uint32
		check func(t *testing.T, stub []byte)
	}{
		{name: "connect", in: [][]byte{req(dcerpc.OpSamrConnect, dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect, "", 1))}, check: handleStatus(0)},
		{name: "connect3", in: [][]byte{req(dcerpc.OpSamrConnect3, dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect3, "", 1))}, check: handleStatus(0)},
		{name: "connect4", in: [][]byte{req(dcerpc.OpSamrConnect4, dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect4, "", 1))}, check: handleStatus(0)},
		{name: "connect5", in: [][]byte{req(dcerpc.OpSamrConnect5, dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect5, "", 1))},
			check: func(t *testing.T, stub []byte) {
				if len(stub) != 40 || dcerpc.PolicyHandle(stub[16:36]) != hs {
					t.Fatalf("%x", stub)
				}
			}},
		{name: "connect5 refused", in: [][]byte{req(dcerpc.OpSamrConnect5, dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect5, "", 2))},
			check: func(t *testing.T, stub []byte) {
				if le.Uint32(stub[36:]) != dcerpc.StatusAccessDenied {
					t.Fatalf("%x", stub)
				}
			}},
		{name: "connect generic read", in: [][]byte{connectAs(0x80000000)}, check: handleStatus(0)},
		{name: "connect generic all", in: [][]byte{connectAs(0x10000000)}, check: handleStatus(dcerpc.StatusAccessDenied)},
		{name: "connect bad stub", in: [][]byte{req(dcerpc.OpSamrConnect2, []byte{1})}, fault: dcerpc.FaultProtoError},
		{name: "close", in: [][]byte{connect, onHandle(dcerpc.OpSamrCloseHandle, hs)}, check: handleStatus(0)},
		{name: "close unknown", in: [][]byte{onHandle(dcerpc.OpSamrCloseHandle, hs)}, fault: dcerpc.FaultContextMismatch},
		{name: "close bad stub", in: [][]byte{req(dcerpc.OpSamrCloseHandle, nil)}, fault: dcerpc.FaultProtoError},
		{name: "query security", in: [][]byte{connect, req(dcerpc.OpSamrQuerySecurityObject, dcerpc.EncodeQuerySecurityRequest(hs, 4))},
			check: func(t *testing.T, stub []byte) {
				sd, err := dcerpc.ParseSecurityResponse(stub)
				if err != nil || le.Uint32(sd[4:]) != 0 || le.Uint32(sd[16:]) == 0 {
					t.Fatalf("%x %v", sd, err)
				}
			}},
		{name: "query security without read control", in: [][]byte{connectAs(1),
			req(dcerpc.OpSamrQuerySecurityObject, dcerpc.EncodeQuerySecurityRequest(hs, 4))},
			check: status(dcerpc.StatusAccessDenied, func(b []byte) error { _, err := dcerpc.ParseSecurityResponse(b); return err })},
		{name: "query security unknown handle", in: [][]byte{req(dcerpc.OpSamrQuerySecurityObject, dcerpc.EncodeQuerySecurityRequest(bogus, 4))},
			fault: dcerpc.FaultContextMismatch},
		{name: "query security bad stub", in: [][]byte{req(dcerpc.OpSamrQuerySecurityObject, nil)}, fault: dcerpc.FaultProtoError},
		{name: "lookup domain without right", in: [][]byte{connectAs(1), req(dcerpc.OpSamrLookupDomainInSamServer, dcerpc.EncodeLookupDomainRequest(hs, "GOSMB"))},
			check: status(dcerpc.StatusAccessDenied, func(b []byte) error { _, err := dcerpc.ParseSIDResponse(b); return err })},
		{name: "lookup domain unknown handle", in: [][]byte{req(dcerpc.OpSamrLookupDomainInSamServer, dcerpc.EncodeLookupDomainRequest(bogus, "x"))},
			fault: dcerpc.FaultContextMismatch},
		{name: "lookup domain bad stub", in: [][]byte{req(dcerpc.OpSamrLookupDomainInSamServer, nil)}, fault: dcerpc.FaultProtoError},
		{name: "enum domains paged", in: [][]byte{connect, req(dcerpc.OpSamrEnumerateDomainsInSamServer,
			dcerpc.EncodeEnumRequest(dcerpc.OpSamrEnumerateDomainsInSamServer, hs, 1, 1))}, check: func(t *testing.T, stub []byte) {
			e, resume, more, err := dcerpc.ParseEnumResponse(stub)
			if err != nil || more || resume != 2 || !reflect.DeepEqual(e, []dcerpc.SamEntry{{RID: 1, Name: "Builtin"}}) {
				t.Fatal(e, resume, more, err)
			}
		}},
		{name: "enum domains first page", in: [][]byte{connect, req(dcerpc.OpSamrEnumerateDomainsInSamServer,
			dcerpc.EncodeEnumRequest(dcerpc.OpSamrEnumerateDomainsInSamServer, hs, 0, 1))}, check: func(t *testing.T, stub []byte) {
			e, resume, more, err := dcerpc.ParseEnumResponse(stub)
			if err != nil || !more || resume != 1 || len(e) != 1 {
				t.Fatal(e, resume, more, err)
			}
		}},
		{name: "enum domains past the end", in: [][]byte{connect, req(dcerpc.OpSamrEnumerateDomainsInSamServer,
			dcerpc.EncodeEnumRequest(dcerpc.OpSamrEnumerateDomainsInSamServer, hs, 9, 100))}, check: func(t *testing.T, stub []byte) {
			if e, _, more, err := dcerpc.ParseEnumResponse(stub); err != nil || more || len(e) != 0 {
				t.Fatal(e, more, err)
			}
		}},
		{name: "enum domains on a domain", in: [][]byte{connect, machineDom, req(dcerpc.OpSamrEnumerateDomainsInSamServer,
			dcerpc.EncodeEnumRequest(dcerpc.OpSamrEnumerateDomainsInSamServer, hd, 0, 100))},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, _, _, err := dcerpc.ParseEnumResponse(b); return err })},
		{name: "enum domains bad stub", in: [][]byte{req(dcerpc.OpSamrEnumerateDomainsInSamServer, nil)}, fault: dcerpc.FaultProtoError},
		{name: "open domain denied", in: [][]byte{connect, openDomain(machine, 0x10)}, check: handleStatus(dcerpc.StatusAccessDenied)},
		{name: "open domain on a domain", in: [][]byte{connect, machineDom,
			req(dcerpc.OpSamrOpenDomain, dcerpc.EncodeOpenDomainRequest(hd, maxAllowed, machine))}, check: handleStatus(dcerpc.StatusInvalidHandle)},
		{name: "open domain unknown handle", in: [][]byte{openDomain(machine, 1)}, fault: dcerpc.FaultContextMismatch},
		{name: "open domain bad stub", in: [][]byte{req(dcerpc.OpSamrOpenDomain, nil)}, fault: dcerpc.FaultProtoError},
		{name: "domain info needs password right", in: [][]byte{connect, openDomain(machine, 4), query(dcerpc.OpSamrQueryInformationDomain, hd, 1)},
			check: domainStatus(dcerpc.StatusAccessDenied)},
		{name: "domain info", in: [][]byte{connect, openDomain(machine, 4), query(dcerpc.OpSamrQueryInformationDomain, hd, 2)}, check: domainStatus(0)},
		{name: "domain info on the server", in: [][]byte{connect, query(dcerpc.OpSamrQueryInformationDomain2, hs, 2)},
			check: domainStatus(dcerpc.StatusInvalidHandle)},
		{name: "domain info bad stub", in: [][]byte{req(dcerpc.OpSamrQueryInformationDomain, nil)}, fault: dcerpc.FaultProtoError},
		{name: "alias membership on the server", in: [][]byte{connect, req(dcerpc.OpSamrGetAliasMembership, dcerpc.EncodeAliasMembershipRequest(hs, nil))},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, err := dcerpc.ParseULongsResponse(b); return err })},
		{name: "alias membership bad stub", in: [][]byte{req(dcerpc.OpSamrGetAliasMembership, nil)}, fault: dcerpc.FaultProtoError},
		{name: "lookup names on the server", in: [][]byte{connect, req(dcerpc.OpSamrLookupNamesInDomain, dcerpc.EncodeSamrLookupNamesRequest(hs, nil))},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, _, err := dcerpc.ParseSamrLookupNamesResponse(b); return err })},
		{name: "lookup names bad stub", in: [][]byte{req(dcerpc.OpSamrLookupNamesInDomain, nil)}, fault: dcerpc.FaultProtoError},
		{name: "lookup ids on the server", in: [][]byte{connect, req(dcerpc.OpSamrLookupIdsInDomain, dcerpc.EncodeLookupIdsRequest(hs, nil))},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, _, err := dcerpc.ParseLookupIdsResponse(b); return err })},
		{name: "lookup ids bad stub", in: [][]byte{req(dcerpc.OpSamrLookupIdsInDomain, nil)}, fault: dcerpc.FaultProtoError},
		{name: "enum users without list right", in: [][]byte{connect, openDomain(machine, 0x200),
			req(dcerpc.OpSamrEnumerateUsersInDomain, dcerpc.EncodeEnumRequest(dcerpc.OpSamrEnumerateUsersInDomain, hd, 0, 100))},
			check: status(dcerpc.StatusAccessDenied, func(b []byte) error { _, _, _, err := dcerpc.ParseEnumResponse(b); return err })},
		{name: "enum users bad stub", in: [][]byte{req(dcerpc.OpSamrEnumerateUsersInDomain, nil)}, fault: dcerpc.FaultProtoError},
		{name: "open user", in: [][]byte{connect, machineDom, open(dcerpc.OpSamrOpenUser, amy, maxAllowed)}, check: handleStatus(0)},
		{name: "open user for writing", in: [][]byte{connect, machineDom, open(dcerpc.OpSamrOpenUser, amy, 0x40000000)},
			check: handleStatus(dcerpc.StatusAccessDenied)},
		{name: "open group as a user", in: [][]byte{connect, machineDom, open(dcerpc.OpSamrOpenGroup, amy, maxAllowed)},
			check: handleStatus(dcerpc.StatusNoSuchGroup)},
		{name: "open user without lookup right", in: [][]byte{connect, openDomain(machine, 0x100), open(dcerpc.OpSamrOpenUser, amy, maxAllowed)},
			check: handleStatus(dcerpc.StatusAccessDenied)},
		{name: "open user unknown handle", in: [][]byte{open(dcerpc.OpSamrOpenUser, amy, maxAllowed)}, fault: dcerpc.FaultContextMismatch},
		{name: "open bad stub", in: [][]byte{req(dcerpc.OpSamrOpenUser, nil)}, fault: dcerpc.FaultProtoError},
		{name: "rid to sid", in: [][]byte{connect, builtinDom, req(dcerpc.OpSamrRidToSid, dcerpc.EncodeSamrOpenRequest(dcerpc.OpSamrRidToSid, hd, 0, 545))},
			check: func(t *testing.T, stub []byte) {
				if sid, err := dcerpc.ParseSIDResponse(stub); err != nil || dcerpc.SIDString(sid) != "S-1-5-32-545" {
					t.Fatal(sid, err)
				}
			}},
		{name: "rid to sid on the server", in: [][]byte{connect, req(dcerpc.OpSamrRidToSid, dcerpc.EncodeSamrOpenRequest(dcerpc.OpSamrRidToSid, hs, 0, 545))},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, err := dcerpc.ParseSIDResponse(b); return err })},
		{name: "user info on a domain", in: [][]byte{connect, machineDom, query(dcerpc.OpSamrQueryInformationUser, hd, 1)},
			check: userStatus(dcerpc.StatusInvalidHandle)},
		{name: "user info bad stub", in: [][]byte{req(dcerpc.OpSamrQueryInformationUser, nil)}, fault: dcerpc.FaultProtoError},
		{name: "user groups on a domain", in: [][]byte{connect, machineDom, onHandle(dcerpc.OpSamrGetGroupsForUser, hd)},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, err := dcerpc.ParseGroupsResponse(b); return err })},
		{name: "user groups bad stub", in: [][]byte{req(dcerpc.OpSamrGetGroupsForUser, nil)}, fault: dcerpc.FaultProtoError},
		{name: "user password info", in: [][]byte{connect, machineDom, open(dcerpc.OpSamrOpenUser, amy, maxAllowed),
			onHandle(dcerpc.OpSamrGetUserDomainPasswordInformation, hx)},
			check: status(0, func(b []byte) error { _, _, err := dcerpc.ParsePasswordInfoResponse(b); return err })},
		{name: "domain password info", in: [][]byte{req(dcerpc.OpSamrGetDomainPasswordInformation, nil)},
			check: status(0, func(b []byte) error { _, _, err := dcerpc.ParsePasswordInfoResponse(b); return err })},
		{name: "alias members on a domain", in: [][]byte{connect, machineDom, onHandle(dcerpc.OpSamrGetMembersInAlias, hd)},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, err := dcerpc.ParseSIDsResponse(b); return err })},
		{name: "alias info", in: [][]byte{connect, builtinDom, open(dcerpc.OpSamrOpenAlias, 545, maxAllowed),
			query(dcerpc.OpSamrQueryInformationAlias, hx, 1)}, check: func(t *testing.T, stub []byte) {
			if g, err := dcerpc.ParseAliasInfoResponse(stub); err != nil || g.Name != "Users" || g.MemberCount != 2 || g.AdminComment == "" {
				t.Fatal(g, err)
			}
		}},
		{name: "alias info unknown level", in: [][]byte{connect, builtinDom, open(dcerpc.OpSamrOpenAlias, 545, maxAllowed),
			query(dcerpc.OpSamrQueryInformationAlias, hx, 4)},
			check: status(dcerpc.StatusInvalidInfoClass, func(b []byte) error { _, err := dcerpc.ParseAliasInfoResponse(b); return err })},
		{name: "alias info on a domain", in: [][]byte{connect, builtinDom, query(dcerpc.OpSamrQueryInformationAlias, hd, 1)},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, err := dcerpc.ParseAliasInfoResponse(b); return err })},
		{name: "group info", in: [][]byte{connect, machineDom, open(dcerpc.OpSamrOpenGroup, 513, maxAllowed),
			query(dcerpc.OpSamrQueryInformationGroup, hx, 1)}, check: func(t *testing.T, stub []byte) {
			if g, err := dcerpc.ParseGroupInfoResponse(stub); err != nil || g.Name != "None" || g.Attributes != 7 || g.MemberCount < 2 {
				t.Fatal(g, err)
			}
		}},
		{name: "group info unknown level", in: [][]byte{connect, machineDom, open(dcerpc.OpSamrOpenGroup, 513, maxAllowed),
			query(dcerpc.OpSamrQueryInformationGroup, hx, 6)},
			check: status(dcerpc.StatusInvalidInfoClass, func(b []byte) error { _, err := dcerpc.ParseGroupInfoResponse(b); return err })},
		{name: "group info on a domain", in: [][]byte{connect, machineDom, query(dcerpc.OpSamrQueryInformationGroup, hd, 1)},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, err := dcerpc.ParseGroupInfoResponse(b); return err })},
		{name: "group members", in: [][]byte{connect, machineDom, open(dcerpc.OpSamrOpenGroup, 513, maxAllowed),
			onHandle(dcerpc.OpSamrGetMembersInGroup, hx)}, check: func(t *testing.T, stub []byte) {
			m, err := dcerpc.ParseGroupMembersResponse(stub)
			if err != nil || !slices.Contains(m, dcerpc.RIDAttr{RID: amy, Attributes: 7}) {
				t.Fatal(m, err)
			}
		}},
		{name: "group members on a domain", in: [][]byte{connect, machineDom, onHandle(dcerpc.OpSamrGetMembersInGroup, hd)},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, err := dcerpc.ParseGroupMembersResponse(b); return err })},
		{name: "display users", in: [][]byte{connect, machineDom, display(dcerpc.OpSamrQueryDisplayInformation, 1, 0, 1000, 1<<16)},
			check: func(t *testing.T, stub []byte) {
				_, e, _, err := dcerpc.ParseDisplayResponse(stub)
				if err != nil || len(e) < 2 || e[0].Index != 1 || e[0].Control != 0x210 {
					t.Fatal(e, err)
				}
				if !slices.IsSortedFunc(e, func(a, b dcerpc.DisplayEntry) int {
					return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
				}) {
					t.Fatal("not sorted by name")
				}
			}},
		{name: "display one user", in: [][]byte{connect, machineDom, display(dcerpc.OpSamrQueryDisplayInformation2, 4, 0, 1, 1<<16)},
			check: func(t *testing.T, stub []byte) {
				if _, e, more, err := dcerpc.ParseDisplayResponse(stub); err != nil || !more || len(e) != 1 {
					t.Fatal(e, more, err)
				}
			}},
		{name: "display machines", in: [][]byte{connect, machineDom, display(dcerpc.OpSamrQueryDisplayInformation3, 2, 0, 10, 1000)},
			check: displayed(2, nil, false)},
		{name: "display groups on builtin", in: [][]byte{connect, builtinDom, display(dcerpc.OpSamrQueryDisplayInformation, 3, 0, 10, 1000)},
			check: func(t *testing.T, stub []byte) {
				_, e, _, err := dcerpc.ParseDisplayResponse(stub)
				if err != nil || !reflect.DeepEqual(e, []dcerpc.DisplayEntry{{Index: 1, RID: 513, Control: 7, Name: "None"}}) {
					t.Fatal(e, err)
				}
			}},
		{name: "display oem groups", in: [][]byte{connect, machineDom, display(dcerpc.OpSamrQueryDisplayInformation, 5, 0, 10, 1000)},
			check: displayed(5, []string{"None"}, false)},
		{name: "display from past int32", in: [][]byte{connect, machineDom, display(dcerpc.OpSamrQueryDisplayInformation, 5, 1<<31, 10, 1000)},
			check: displayed(5, nil, false)},
		{name: "display more than int32", in: [][]byte{connect, machineDom, display(dcerpc.OpSamrQueryDisplayInformation, 5, 0, 1<<31, 1<<31)},
			check: displayed(5, []string{"None"}, false)},
		{name: "display unknown level", in: [][]byte{connect, machineDom, display(dcerpc.OpSamrQueryDisplayInformation, 6, 0, 10, 1000)},
			check: status(dcerpc.StatusInvalidInfoClass, func(b []byte) error { _, _, _, err := dcerpc.ParseDisplayResponse(b); return err })},
		{name: "display on the server", in: [][]byte{connect, req(dcerpc.OpSamrQueryDisplayInformation, dcerpc.EncodeDisplayRequest(hs, 1, 0, 1, 100))},
			check: status(dcerpc.StatusInvalidHandle, func(b []byte) error { _, _, _, err := dcerpc.ParseDisplayResponse(b); return err })},
		{name: "display bad stub", in: [][]byte{req(dcerpc.OpSamrQueryDisplayInformation, nil)}, fault: dcerpc.FaultProtoError},
		{name: "display index", in: [][]byte{connect, machineDom, req(dcerpc.OpSamrGetDisplayEnumerationIndex,
			dcerpc.EncodeDisplayIndexRequest(hd, 3, "NONE"))}, check: index(0, 0)},
		{name: "display index past the end", in: [][]byte{connect, machineDom, req(dcerpc.OpSamrGetDisplayEnumerationIndex2,
			dcerpc.EncodeDisplayIndexRequest(hd, 3, "zz"))}, check: index(0, dcerpc.StatusNoMoreEntries)},
		{name: "display index unknown level", in: [][]byte{connect, machineDom, req(dcerpc.OpSamrGetDisplayEnumerationIndex,
			dcerpc.EncodeDisplayIndexRequest(hd, 9, ""))}, check: index(0, dcerpc.StatusInvalidInfoClass)},
		{name: "display index on the server", in: [][]byte{connect, req(dcerpc.OpSamrGetDisplayEnumerationIndex,
			dcerpc.EncodeDisplayIndexRequest(hs, 1, ""))}, check: index(0, dcerpc.StatusInvalidHandle)},
		{name: "display index bad stub", in: [][]byte{req(dcerpc.OpSamrGetDisplayEnumerationIndex, nil)}, fault: dcerpc.FaultProtoError},
		{name: "remove member from foreign domain", in: [][]byte{connect, machineDom, onHandle(dcerpc.OpSamrRemoveMemberFromForeignDomain, hd)},
			check: func(t *testing.T, stub []byte) {
				if le.Uint32(stub) != 0 {
					t.Fatalf("%x", stub)
				}
			}},
		{name: "remove member bad stub", in: [][]byte{req(dcerpc.OpSamrRemoveMemberFromForeignDomain, nil)}, fault: dcerpc.FaultProtoError},
		{name: "create user denied", in: [][]byte{connect, machineDom, onHandle(dcerpc.OpSamrCreateUser2InDomain, hd)},
			check: func(t *testing.T, stub []byte) {
				if len(stub) != 32 || le.Uint32(stub[28:]) != dcerpc.StatusAccessDenied {
					t.Fatalf("%x", stub)
				}
			}},
		{name: "create user unknown handle", in: [][]byte{onHandle(dcerpc.OpSamrCreateUser2InDomain, bogus)}, fault: dcerpc.FaultContextMismatch},
		{name: "create user bad stub", in: [][]byte{req(dcerpc.OpSamrCreateUser2InDomain, nil)}, fault: dcerpc.FaultProtoError},
		{name: "change password denied", in: [][]byte{req(dcerpc.OpSamrUnicodeChangePasswordUser2, nil)},
			check: func(t *testing.T, stub []byte) {
				if le.Uint32(stub) != dcerpc.StatusAccessDenied {
					t.Fatalf("%x", stub)
				}
			}},
		{name: "unknown opnum", in: [][]byte{req(99, nil)}, fault: dcerpc.FaultOpRangeError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connectIPC(t, addr)
			fid := c.mustOpen(pipeReq("samr"))
			stub, fault := samrCall(t, c, fid, append([][]byte{bind}, tt.in...)...)
			if fault != tt.fault {
				t.Fatalf("fault %#x, want %#x", fault, tt.fault)
			}
			if tt.check != nil {
				tt.check(t, stub)
			}
		})
	}

	t.Run("paged display", func(t *testing.T) {
		c := connectIPC(t, addr)
		fid := c.mustOpen(pipeReq("samr"))
		stub, _ := samrCall(t, c, fid, bind, connect, machineDom, display(dcerpc.OpSamrQueryDisplayInformation, 1, 1, 1000, 1))
		_, e, more, err := dcerpc.ParseDisplayResponse(stub)
		if err != nil || !more || len(e) != 1 || e[0].Index != 2 {
			t.Fatal(e, more, err)
		}
	})
}

// The SID a user gets in ACLs is the one samr names: its RID in the
// machine domain.
func TestSAMRUserSIDInACLs(t *testing.T) {
	_, addr := newServer(t, nil)
	ctx := t.Context()
	s := session(t, addr, &smbclient.NTLM{User: testUser, Password: testPass})
	m, err := s.OpenSAMR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	domains, err := m.Domains(ctx)
	if err != nil {
		t.Fatal(err)
	}
	machine, err := m.LookupDomain(ctx, domains[0])
	if err != nil {
		t.Fatal(err)
	}
	d, err := m.OpenDomain(ctx, machine)
	if err != nil {
		t.Fatal(err)
	}
	rids, _, err := d.LookupNames(ctx, []string{testUser})
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.Mount(ctx, "data")
	if err != nil {
		t.Fatal(err)
	}
	f, err := sh.Create(ctx, "owned", &smbclient.OpenOptions{DesiredAccess: smb2.ReadControl | smb2.FileWriteData,
		CreateDisposition: smb2.FileCreate})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	sd, err := f.SecurityDescriptor(ctx, smb2.OwnerSecurityInformation)
	if err != nil {
		t.Fatal(err)
	}
	off := le.Uint32(sd[4:])
	owner := dcerpc.SIDString(sd[off : off+8+4*uint32(sd[off+1])])
	if want := fmt.Sprintf("%s-%d", machine, rids[0]); owner != want {
		t.Fatalf("owner %s, samr says %s", owner, want)
	}
}
