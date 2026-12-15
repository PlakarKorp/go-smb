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
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	smbclient "github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
)

// session dials addr with the client library.
func session(t *testing.T, addr string, auth smbclient.Authenticator) *smbclient.Session {
	t.Helper()
	s, err := (&smbclient.Dialer{Auth: auth}).Dial(t.Context(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func openLSA(t *testing.T, s *smbclient.Session) *smbclient.LSA {
	t.Helper()
	l, err := s.OpenLSA(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func lookupSID(t *testing.T, l *smbclient.LSA, name string) string {
	t.Helper()
	a, err := l.LookupNames(t.Context(), []string{name})
	if err != nil || a[0].Type == dcerpc.SidTypeUnknown {
		t.Fatalf("lookup %q: %+v %v", name, a, err)
	}
	return a[0].SID
}

func TestLSA(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) {
		s.Name = "srv"
		s.Anonymous = true
		s.Shares[0].Users = []string{"carol", testUser}
	})
	ctx := t.Context()
	s := session(t, addr, &smbclient.NTLM{User: testUser, Password: testPass})
	l := openLSA(t, s)

	t.Run("query info", func(t *testing.T) {
		for _, tc := range []struct {
			class uint16
			name  string
			sid   bool
		}{
			{dcerpc.PolicyPrimaryDomainInformation, "WORKGROUP", false},
			{dcerpc.PolicyAccountDomainInformation, "SRV", true},
			{dcerpc.PolicyDNSDomainInformation, "WORKGROUP", false},
		} {
			info, err := l.QueryInfo(ctx, tc.class)
			if err != nil || info.Name != tc.name || (info.SID != nil) != tc.sid {
				t.Fatalf("class %d: %+v %v", tc.class, info, err)
			}
		}
		_, err := l.QueryInfo(ctx, 2)
		var se *dcerpc.StatusError
		if !errors.As(err, &se) || se.Status != dcerpc.StatusInvalidInfoClass {
			t.Fatal(err)
		}
	})

	machine, err := l.QueryInfo(ctx, dcerpc.PolicyAccountDomainInformation)
	if err != nil {
		t.Fatal(err)
	}
	machineSID := dcerpc.SIDString(machine.SID)
	userSID := lookupSID(t, l, testUser)

	t.Run("lookup names", func(t *testing.T) {
		names := []string{testUser, `SRV\` + testUser, `workgroup\` + testUser, "Everyone", `BUILTIN\Users`,
			`NT AUTHORITY\Authenticated Users`, `BUILTIN\`, "srv", "", `BUILTIN\nobody`, `OTHER\` + testUser}
		got, err := l.LookupNames(ctx, names)
		if err != nil {
			t.Fatal(err)
		}
		want := []smbclient.Account{
			{Name: testUser, Domain: "SRV", SID: userSID, Type: dcerpc.SidTypeUser},
			{Name: testUser, Domain: "SRV", SID: userSID, Type: dcerpc.SidTypeUser},
			{Name: testUser, Domain: "SRV", SID: userSID, Type: dcerpc.SidTypeUser},
			{Name: "Everyone", SID: "S-1-1-0", Type: dcerpc.SidTypeWellKnownGroup},
			{Name: "Users", Domain: "BUILTIN", SID: "S-1-5-32-545", Type: dcerpc.SidTypeAlias},
			{Name: "Authenticated Users", Domain: "NT AUTHORITY", SID: "S-1-5-11", Type: dcerpc.SidTypeWellKnownGroup},
			{Name: "", Domain: "BUILTIN", SID: "S-1-5-32", Type: dcerpc.SidTypeDomain},
			{Name: "srv", Domain: "SRV", SID: machineSID, Type: dcerpc.SidTypeDomain},
			{Name: "", Domain: "SRV", SID: machineSID, Type: dcerpc.SidTypeDomain},
			{Name: "nobody", Type: dcerpc.SidTypeUnknown},
			{Name: testUser, Type: dcerpc.SidTypeUnknown},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got  %+v\nwant %+v", got, want)
		}
	})

	t.Run("lookup sids", func(t *testing.T) {
		sids := []string{"S-1-1-0", "S-1-3-0", "S-1-5", "S-1-5-32-544", "S-1-5-7", machineSID, userSID,
			builtinSID("srv", "carol"), "S-1-5-21-1-2-3-4"}
		got, err := l.LookupSIDs(ctx, sids)
		if err != nil {
			t.Fatal(err)
		}
		want := []smbclient.Account{
			{Name: "Everyone", SID: sids[0], Type: dcerpc.SidTypeWellKnownGroup},
			{Name: "CREATOR OWNER", SID: sids[1], Type: dcerpc.SidTypeWellKnownGroup},
			{Name: "NT AUTHORITY", Domain: "NT AUTHORITY", SID: sids[2], Type: dcerpc.SidTypeDomain},
			{Name: "Administrators", Domain: "BUILTIN", SID: sids[3], Type: dcerpc.SidTypeAlias},
			{Name: "ANONYMOUS LOGON", Domain: "NT AUTHORITY", SID: sids[4], Type: dcerpc.SidTypeWellKnownGroup},
			{Name: "SRV", Domain: "SRV", SID: machineSID, Type: dcerpc.SidTypeDomain},
			{Name: testUser, Domain: "SRV", SID: userSID, Type: dcerpc.SidTypeUser},
			{Name: "carol", Domain: "SRV", SID: sids[7], Type: dcerpc.SidTypeUser},
			{Name: sids[8], SID: sids[8], Type: dcerpc.SidTypeUnknown},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got  %+v\nwant %+v", got, want)
		}
	})

	t.Run("user name", func(t *testing.T) {
		u, d, err := s.UserName(ctx)
		if err != nil || u != testUser || d != "SRV" {
			t.Fatal(u, d, err)
		}
		u, d, err = session(t, addr, smbclient.Anonymous{}).UserName(ctx)
		if err != nil || u != "ANONYMOUS LOGON" || d != "NT AUTHORITY" {
			t.Fatal(u, d, err)
		}
	})

	t.Run("domain role", func(t *testing.T) {
		info, err := s.DomainRole(ctx)
		want := &dcerpc.DsRoleInfo{Level: 1, Role: dcerpc.DsRoleStandaloneServer, Domain: "WORKGROUP"}
		if err != nil || !reflect.DeepEqual(info, want) {
			t.Fatal(info, err)
		}
	})

	if err := l.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// builtinSID is the SID a server named srv gives a user name: its RID in
// the machine domain, both derived from names so that they stay the same
// across restarts.
func builtinSID(srv, name string) string {
	return fmt.Sprintf("%s-%d", dcerpc.SIDString(machineSID(srv)), userRID(name))
}

// Names looked up are remembered so that a later lookup by SID names them
// back, in a bounded table; the users of live sessions are always named.
func TestLSALearnedNames(t *testing.T) {
	_, addr := newServer(t, nil)
	ctx := t.Context()
	l := openLSA(t, session(t, addr, &smbclient.NTLM{User: testUser, Password: testPass}))
	sid := lookupSID(t, l, "dave")
	if got, err := l.LookupSIDs(ctx, []string{sid}); err != nil || got[0].Name != "dave" {
		t.Fatalf("%+v %v", got, err)
	}
	for i := range 5 {
		names := make([]string, 1000)
		for j := range names {
			names[j] = fmt.Sprintf("u%d-%d", i, j)
		}
		if _, err := l.LookupNames(ctx, names); err != nil {
			t.Fatal(err)
		}
	}
	got, err := l.LookupSIDs(ctx, []string{builtinSID("GOSMB", testUser)})
	if err != nil || got[0].Name != testUser {
		t.Fatalf("%+v %v", got, err)
	}
}

// With Token, users resolve to their domain SIDs.
func TestLSAToken(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) {
		s.Token = func(user, domain string) []string {
			switch strings.ToLower(user) {
			case testUser:
				return []string{"S-1-5-21-7-8-9-1104", "S-1-5-21-7-8-9-513"}
			case "odd":
				return []string{"S-1-99"}
			case "broken":
				return []string{"nope"}
			}
			return nil
		}
	})
	ctx := t.Context()
	s := session(t, addr, &smbclient.NTLM{User: testUser, Password: testPass})
	l := openLSA(t, s)
	got, err := l.LookupNames(ctx, []string{testUser, `DOM\` + testUser, "odd", "broken", "eve"})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		domain, sid string
		typ         uint16
	}{
		{"WORKGROUP", "S-1-5-21-7-8-9-1104", dcerpc.SidTypeUser},
		{"WORKGROUP", "S-1-5-21-7-8-9-1104", dcerpc.SidTypeUser}, // one domain per SID
		{"WORKGROUP", "S-1-99", dcerpc.SidTypeUser},
		{"", "", dcerpc.SidTypeUnknown},
		{"GOSMB", builtinSID("GOSMB", "eve"), dcerpc.SidTypeUser},
	}
	for i, w := range want {
		if got[i].Domain != w.domain || got[i].SID != w.sid || got[i].Type != w.typ {
			t.Fatalf("%d: %+v, want %+v", i, got[i], w)
		}
	}
	// The session's own SID is named from the session, with its domain.
	acc, err := l.LookupSIDs(ctx, []string{"S-1-5-21-7-8-9-1104", "S-1-5-21-7-8-9-513"})
	if err != nil || acc[0].Name != testUser || acc[0].Domain != "WORKGROUP" || acc[1].Type != dcerpc.SidTypeUnknown {
		t.Fatalf("%+v %v", acc, err)
	}
	u, d, err := s.UserName(ctx)
	if err != nil || u != testUser || d != "WORKGROUP" {
		t.Fatal(u, d, err)
	}
}

// rpcStub runs PDUs on fid and returns the last answer's stub, or the
// fault status.
func rpcStub(t *testing.T, c *client, fid smb2.FileID, pdus ...[]byte) ([]byte, uint32) {
	t.Helper()
	var out []byte
	for _, in := range pdus {
		h, resp := c.ioctl(fid, smb2.FSCTLPipeTransceive, in, 1<<16)
		if h.Status != 0 {
			t.Fatalf("transceive: %v", h.Status)
		}
		ir, err := smb2.DecodeIoctlResponse(resp)
		if err != nil {
			t.Fatal(err)
		}
		out = ir.Output
	}
	ph, body, err := dcerpc.ParseHeader(out)
	if err != nil {
		t.Fatal(err)
	}
	if ph.Type == dcerpc.PTypeFault {
		return nil, le.Uint32(body[8:])
	}
	stub, err := dcerpc.ParseResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	return stub, 0
}

func TestLSAPipe(t *testing.T) {
	_, addr := newServer(t, nil)
	bind := func(iface dcerpc.SyntaxID) []byte {
		return (&dcerpc.Bind{CallID: 1, Abstract: iface, Transfer: []dcerpc.SyntaxID{dcerpc.NDR20}}).Encode(dcerpc.PTypeBind)
	}
	req := func(opnum uint16, stub []byte) []byte { return dcerpc.EncodeRequest(2, 0, opnum, stub) }
	open := req(dcerpc.OpLsarOpenPolicy, dcerpc.EncodeOpenPolicyRequest(0x02000000))
	h1 := dcerpc.PolicyHandle{4: 1}
	bogus := dcerpc.PolicyHandle{4: 9}
	sids := [][]byte{{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}}

	tests := []struct {
		name  string
		pipe  string
		iface dcerpc.SyntaxID
		in    [][]byte
		fault uint32
		check func(t *testing.T, stub []byte)
	}{
		{name: "open policy", in: [][]byte{open}, check: func(t *testing.T, stub []byte) {
			if h, err := dcerpc.ParseHandleResponse(stub); err != nil || h != h1 {
				t.Fatal(h, err)
			}
		}},
		{name: "open policy3", in: [][]byte{req(dcerpc.OpLsarOpenPolicy3, dcerpc.EncodeOpenPolicy2Request(`\\srv`, 1))}, check: func(t *testing.T, stub []byte) {
			if len(stub) != 40 || dcerpc.PolicyHandle(stub[16:36]) != h1 {
				t.Fatalf("%x", stub)
			}
		}},
		{name: "open policy3 bad stub", in: [][]byte{req(dcerpc.OpLsarOpenPolicy3, []byte{1})}, fault: dcerpc.FaultProtoError},
		{name: "open policy bad stub", in: [][]byte{req(dcerpc.OpLsarOpenPolicy2, []byte{1})}, fault: dcerpc.FaultProtoError},
		{name: "close", in: [][]byte{open, req(dcerpc.OpLsarClose, dcerpc.EncodeCloseRequest(h1))}, check: func(t *testing.T, stub []byte) {
			if _, err := dcerpc.ParseHandleResponse(stub); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "close twice", in: [][]byte{open, req(dcerpc.OpLsarClose, dcerpc.EncodeCloseRequest(h1)),
			req(dcerpc.OpLsarClose, dcerpc.EncodeCloseRequest(h1))}, fault: dcerpc.FaultContextMismatch},
		{name: "close bad stub", in: [][]byte{req(dcerpc.OpLsarClose, nil)}, fault: dcerpc.FaultProtoError},
		{name: "query info", in: [][]byte{open, req(dcerpc.OpLsarQueryInformationPolicy, dcerpc.EncodeQueryInfoPolicyRequest(h1, 3))},
			check: func(t *testing.T, stub []byte) {
				if info, err := dcerpc.ParseQueryInfoPolicyResponse(stub); err != nil || info.Name != "WORKGROUP" {
					t.Fatal(info, err)
				}
			}},
		{name: "query info unknown handle", in: [][]byte{req(dcerpc.OpLsarQueryInformationPolicy, dcerpc.EncodeQueryInfoPolicyRequest(bogus, 3))},
			fault: dcerpc.FaultContextMismatch},
		{name: "query info bad stub", in: [][]byte{req(dcerpc.OpLsarQueryInformationPolicy2, nil)}, fault: dcerpc.FaultProtoError},
		{name: "lookup names", in: [][]byte{open, req(dcerpc.OpLsarLookupNames, dcerpc.EncodeLookupNamesRequest(dcerpc.OpLsarLookupNames, h1, []string{"Guests"}))},
			check: func(t *testing.T, stub []byte) {
				_, items, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames, stub)
				if err != nil || dcerpc.SIDString(items[0].SID) != "S-1-5-32-546" {
					t.Fatal(items, err)
				}
			}},
		{name: "lookup names2", in: [][]byte{open, req(dcerpc.OpLsarLookupNames2, dcerpc.EncodeLookupNamesRequest(dcerpc.OpLsarLookupNames2, h1, []string{"SYSTEM"}))},
			check: func(t *testing.T, stub []byte) {
				_, items, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames2, stub)
				if err != nil || dcerpc.SIDString(items[0].SID) != "S-1-5-18" {
					t.Fatal(items, err)
				}
			}},
		{name: "lookup names4 needs no handle", in: [][]byte{req(dcerpc.OpLsarLookupNames4, dcerpc.EncodeLookupNamesRequest(dcerpc.OpLsarLookupNames4, bogus, []string{"NETWORK"}))},
			check: func(t *testing.T, stub []byte) {
				_, items, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames4, stub)
				if err != nil || dcerpc.SIDString(items[0].SID) != "S-1-5-2" {
					t.Fatal(items, err)
				}
			}},
		{name: "lookup names unknown handle", in: [][]byte{req(dcerpc.OpLsarLookupNames3, dcerpc.EncodeLookupNamesRequest(dcerpc.OpLsarLookupNames3, bogus, nil))},
			fault: dcerpc.FaultContextMismatch},
		{name: "lookup names bad stub", in: [][]byte{req(dcerpc.OpLsarLookupNames, []byte{1})}, fault: dcerpc.FaultProtoError},
		{name: "lookup sids", in: [][]byte{open, req(dcerpc.OpLsarLookupSids, dcerpc.EncodeLookupSidsRequest(dcerpc.OpLsarLookupSids, h1, sids))},
			check: func(t *testing.T, stub []byte) {
				_, items, err := dcerpc.ParseLookupSidsResponse(dcerpc.OpLsarLookupSids, stub)
				if err != nil || items[0].Name != "Everyone" {
					t.Fatal(items, err)
				}
			}},
		{name: "lookup sids3 needs no handle", in: [][]byte{req(dcerpc.OpLsarLookupSids3, dcerpc.EncodeLookupSidsRequest(dcerpc.OpLsarLookupSids3, bogus, sids))},
			check: func(t *testing.T, stub []byte) {
				if _, items, err := dcerpc.ParseLookupSidsResponse(dcerpc.OpLsarLookupSids3, stub); err != nil || items[0].Name != "Everyone" {
					t.Fatal(items, err)
				}
			}},
		{name: "lookup sids unknown handle", in: [][]byte{req(dcerpc.OpLsarLookupSids2, dcerpc.EncodeLookupSidsRequest(dcerpc.OpLsarLookupSids2, bogus, sids))},
			fault: dcerpc.FaultContextMismatch},
		{name: "lookup sids bad stub", in: [][]byte{req(dcerpc.OpLsarLookupSids, []byte{1})}, fault: dcerpc.FaultProtoError},
		{name: "get user name bad stub", in: [][]byte{req(dcerpc.OpLsarGetUserName, []byte{1})}, fault: dcerpc.FaultProtoError},
		{name: "unknown lsarpc opnum", in: [][]byte{req(99, nil)}, fault: dcerpc.FaultOpRangeError},
		{name: "lsass alias", pipe: "lsass", in: [][]byte{open}},
		{name: "dssetup levels", iface: dcerpc.DSSETUP, in: [][]byte{req(0, dcerpc.EncodeDsRoleRequest(3))}, check: func(t *testing.T, stub []byte) {
			if info, err := dcerpc.ParseDsRoleResponse(stub); err != nil || info.Level != 3 {
				t.Fatal(info, err)
			}
		}},
		{name: "dssetup unknown level", iface: dcerpc.DSSETUP, in: [][]byte{req(0, dcerpc.EncodeDsRoleRequest(9))}, check: func(t *testing.T, stub []byte) {
			var fe *dcerpc.FaultError
			if _, err := dcerpc.ParseDsRoleResponse(stub); !errors.As(err, &fe) || fe.Status != 87 {
				t.Fatal(err)
			}
		}},
		{name: "dssetup bad stub", iface: dcerpc.DSSETUP, in: [][]byte{req(0, nil)}, fault: dcerpc.FaultProtoError},
		{name: "dssetup unknown opnum", iface: dcerpc.DSSETUP, in: [][]byte{req(1, nil)}, fault: dcerpc.FaultOpRangeError},
		{name: "srvsvc not on lsarpc", iface: dcerpc.SRVSVC, in: [][]byte{req(dcerpc.OpNetrShareEnum, nil)}, fault: dcerpc.FaultUnkIf},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.pipe == "" {
				tt.pipe = "lsarpc"
			}
			if tt.iface == (dcerpc.SyntaxID{}) {
				tt.iface = dcerpc.LSARPC
			}
			c := connectIPC(t, addr)
			fid := c.mustOpen(pipeReq(tt.pipe))
			stub, fault := rpcStub(t, c, fid, append([][]byte{bind(tt.iface)}, tt.in...)...)
			if fault != tt.fault {
				t.Fatalf("fault %#x, want %#x", fault, tt.fault)
			}
			if tt.check != nil {
				tt.check(t, stub)
			}
		})
	}

	t.Run("handle limit", func(t *testing.T) {
		c := connectIPC(t, addr)
		fid := c.mustOpen(pipeReq("lsarpc"))
		rpcStub(t, c, fid, bind(dcerpc.LSARPC))
		for i := range 65 {
			stub, _ := rpcStub(t, c, fid, open)
			_, err := dcerpc.ParseHandleResponse(stub)
			var se *dcerpc.StatusError
			if (i < 64) != (err == nil) || (err != nil && (!errors.As(err, &se) || se.Status != dcerpc.StatusInsufficientResources)) {
				t.Fatalf("open %d: %v", i, err)
			}
		}
	})
}

// A session halfway through its setup has no account to name.
func TestLSAHalfSession(t *testing.T) {
	_, addr := newServer(t, nil)
	half := dial(t, addr)
	want(t, half.negotiate(half.negReq()), 0)
	ini := &spnego.Initiator{Mechs: []spnego.Mech{spnego.NTLMInitiator{Client: ntlmUser(testUser, testPass)}}}
	tok, _, err := ini.Step(half.neg.SecurityBuffer)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := half.call(smb2.SessionSetup, (&smb2.SessionSetupRequest{SecurityMode: 1, SecurityBuffer: tok}).Encode())
	want(t, h.Status, smb2.StatusMoreProcessingRequired)

	l := openLSA(t, session(t, addr, &smbclient.NTLM{User: testUser, Password: testPass}))
	if _, err := l.LookupSIDs(context.Background(), []string{"S-1-5-21-1-2-3-4"}); err != nil {
		t.Fatal(err)
	}
}
