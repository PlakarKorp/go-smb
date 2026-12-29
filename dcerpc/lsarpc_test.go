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

package dcerpc_test

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/PlakarKorp/go-smb/dcerpc"
)

func mustSID(t *testing.T, s string) []byte {
	t.Helper()
	b, err := dcerpc.ParseSID(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantStatus(t *testing.T, err error, st uint32) {
	t.Helper()
	var se *dcerpc.StatusError
	if !errors.As(err, &se) || se.Status != st {
		t.Fatalf("err = %v, want status %#x", err, st)
	}
	if !strings.Contains(err.Error(), "status 0x") {
		t.Fatalf("message %q", err)
	}
}

func TestSID(t *testing.T) {
	for _, s := range []string{"S-1-1-0", "S-1-5", "S-1-5-21-1-2-3-1104", "S-1-0x123456789ABC-7"} {
		t.Run(s, func(t *testing.T) {
			if got := dcerpc.SIDString(mustSID(t, s)); got != s {
				t.Fatalf("round trip %q", got)
			}
		})
	}
	for _, s := range []string{"S-1", "X-1-5", "S-2-5", "S-1-x", "S-1-5-x", "S-1-0x1000000000000", "S-1-5-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1"} {
		t.Run("reject "+s, func(t *testing.T) {
			if _, err := dcerpc.ParseSID(s); err == nil {
				t.Fatal("parsed")
			}
		})
	}
	for _, b := range [][]byte{nil, {1, 2, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0}} {
		if s := dcerpc.SIDString(b); s != "" {
			t.Fatalf("SIDString(%x) = %q", b, s)
		}
	}
}

func TestOpenPolicy(t *testing.T) {
	tests := []struct {
		name  string
		opnum uint16
		stub  []byte
		ok    bool
	}{
		{"open policy", dcerpc.OpLsarOpenPolicy, dcerpc.EncodeOpenPolicyRequest(1), true},
		{"open policy2", dcerpc.OpLsarOpenPolicy2, dcerpc.EncodeOpenPolicy2Request(`\\srv`, 1), true},
		{"no server name", dcerpc.OpLsarOpenPolicy2, ndr(0, 24, 0, 0, 0, 0, 0, 1), true},
		{"truncated", dcerpc.OpLsarOpenPolicy2, dcerpc.EncodeOpenPolicy2Request(`\\srv`, 1)[:20], false},
		{"bad server name", dcerpc.OpLsarOpenPolicy2, ndr(1, 2, 0, 3), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := dcerpc.ParseOpenPolicyRequest(tt.opnum, tt.stub); (err == nil) != tt.ok {
				t.Fatalf("err = %v", err)
			}
		})
	}

	h := dcerpc.PolicyHandle{1, 2, 3}
	t.Run("handle response", func(t *testing.T) {
		got, err := dcerpc.ParseHandleResponse(dcerpc.EncodeHandleResponse(h, 0))
		if err != nil || got != h {
			t.Fatalf("%x %v", got, err)
		}
	})
	t.Run("handle response status", func(t *testing.T) {
		_, err := dcerpc.ParseHandleResponse(dcerpc.EncodeHandleResponse(h, dcerpc.StatusInsufficientResources))
		wantStatus(t, err, dcerpc.StatusInsufficientResources)
	})
	t.Run("open policy3 response", func(t *testing.T) {
		got := dcerpc.EncodeOpenPolicy3Response(h, 0)
		want := append(ndr(1, 1, 1, 0), h[:]...)
		if !bytes.Equal(got, append(want, 0, 0, 0, 0)) {
			t.Fatalf("%x", got)
		}
	})
	t.Run("short handle response", func(t *testing.T) {
		if _, err := dcerpc.ParseHandleResponse(h[:]); !errors.Is(err, dcerpc.ErrMalformed) {
			t.Fatal(err)
		}
	})
	t.Run("close request", func(t *testing.T) {
		got, err := dcerpc.ParseCloseRequest(dcerpc.EncodeCloseRequest(h))
		if err != nil || got != h {
			t.Fatalf("%x %v", got, err)
		}
		if _, err := dcerpc.ParseCloseRequest(h[:4]); err == nil {
			t.Fatal("short close parsed")
		}
	})
}

func TestQueryInfoPolicy(t *testing.T) {
	h := dcerpc.PolicyHandle{9}
	t.Run("request", func(t *testing.T) {
		gh, class, err := dcerpc.ParseQueryInfoPolicyRequest(dcerpc.EncodeQueryInfoPolicyRequest(h, 12))
		if err != nil || gh != h || class != 12 {
			t.Fatalf("%x %d %v", gh, class, err)
		}
		for _, stub := range [][]byte{h[:4], h[:]} {
			if _, _, err := dcerpc.ParseQueryInfoPolicyRequest(stub); err == nil {
				t.Fatalf("%d bytes parsed", len(stub))
			}
		}
	})

	sid := []byte{1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0}
	infos := []*dcerpc.PolicyInfo{
		{Class: dcerpc.PolicyPrimaryDomainInformation, Name: "WORKGROUP"},
		{Class: dcerpc.PolicyAccountDomainInformation, Name: "SRV", SID: sid},
		{Class: dcerpc.PolicyDNSDomainInformation, Name: "DOM", DNSDomain: "dom.example", DNSForest: "example", DomainGUID: [16]byte{1, 2}, SID: sid},
		{Class: dcerpc.PolicyDNSDomainInformationInt, Name: "DOM"},
	}
	for _, info := range infos {
		t.Run(info.Name, func(t *testing.T) {
			got, err := dcerpc.ParseQueryInfoPolicyResponse(dcerpc.EncodeQueryInfoPolicyResponse(info, 0))
			if err != nil || !reflect.DeepEqual(got, info) {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}

	// MS-LSAD 2.2.4.4: a referent, the union's discriminant, then the
	// structure with its strings and SID deferred.
	t.Run("wire", func(t *testing.T) {
		got := dcerpc.EncodeQueryInfoPolicyResponse(&dcerpc.PolicyInfo{Class: 5, Name: "AB", SID: sid[:12]}, 0)
		want := []byte{4, 0, 2, 0, 5, 0, 0, 0, 4, 0, 4, 0, 8, 0, 2, 0, 12, 0, 2, 0,
			2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 'A', 0, 'B', 0,
			1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0, 0, 0, 0}
		if !bytes.Equal(got, want) {
			t.Fatalf("got\n%x\nwant\n%x", got, want)
		}
	})

	t.Run("status", func(t *testing.T) {
		_, err := dcerpc.ParseQueryInfoPolicyResponse(dcerpc.EncodeQueryInfoPolicyResponse(nil, dcerpc.StatusInvalidInfoClass))
		wantStatus(t, err, dcerpc.StatusInvalidInfoClass)
	})
	t.Run("status after information", func(t *testing.T) {
		_, err := dcerpc.ParseQueryInfoPolicyResponse(dcerpc.EncodeQueryInfoPolicyResponse(infos[0], 5))
		wantStatus(t, err, 5)
	})
	full := dcerpc.EncodeQueryInfoPolicyResponse(infos[2], 0)
	for _, tc := range []struct {
		name string
		stub []byte
	}{
		{"null without status", ndr(0, 0)},
		{"empty", nil},
		{"unknown class", ndr(1, 2)},
		{"truncated", full[:len(full)-6]},
		{"bad sid", func() []byte {
			b := dcerpc.EncodeQueryInfoPolicyResponse(infos[1], 0)
			b[len(b)-4-len(sid)-4] = 9
			return b
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := dcerpc.ParseQueryInfoPolicyResponse(tc.stub); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestLookupNames(t *testing.T) {
	h := dcerpc.PolicyHandle{7}
	names := []string{"alice", `BUILTIN\Users`, "", strings.Repeat("x", 0x8000)}
	for _, opnum := range []uint16{dcerpc.OpLsarLookupNames, dcerpc.OpLsarLookupNames2, dcerpc.OpLsarLookupNames3, dcerpc.OpLsarLookupNames4} {
		t.Run("request", func(t *testing.T) {
			gh, got, err := dcerpc.ParseLookupNamesRequest(opnum, dcerpc.EncodeLookupNamesRequest(opnum, h, names))
			want := append(names[:3:3], strings.Repeat("x", 0x7fff))
			wh := h
			if opnum == dcerpc.OpLsarLookupNames4 {
				wh = dcerpc.PolicyHandle{}
			}
			if err != nil || gh != wh || !reflect.DeepEqual(got, want) {
				t.Fatalf("%x %d names %v", gh, len(got), err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		stub []byte
	}{
		{"truncated handle", h[:3]},
		{"count mismatch", append(h[:], ndr(2, 3)...)},
		{"too many", append(h[:], ndr(1001, 1001)...)},
		{"more than sent", append(h[:], ndr(100, 100, 0)...)},
		{"bad string", append(h[:], ndr(1, 1, 0x20002, 0x20004, 1, 0, 5)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := dcerpc.ParseLookupNamesRequest(dcerpc.OpLsarLookupNames, tc.stub); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	builtin := mustSID(t, "S-1-5-32")
	local := mustSID(t, "S-1-5-21-1-2-3")
	domains := []dcerpc.TrustInfo{{Name: "BUILTIN", SID: builtin}, {Name: "SRV", SID: local}}
	items := []dcerpc.Translation{
		{Type: dcerpc.SidTypeUser, SID: mustSID(t, "S-1-5-21-1-2-3-1000"), DomainIndex: 1},
		{Type: dcerpc.SidTypeAlias, SID: mustSID(t, "S-1-5-32-545"), DomainIndex: 0},
		{Type: dcerpc.SidTypeDomain, SID: builtin, DomainIndex: 0},
		{Type: dcerpc.SidTypeUnknown, DomainIndex: -1},
	}
	for _, opnum := range []uint16{dcerpc.OpLsarLookupNames, dcerpc.OpLsarLookupNames2, dcerpc.OpLsarLookupNames3, dcerpc.OpLsarLookupNames4} {
		t.Run("response", func(t *testing.T) {
			gd, got, err := dcerpc.ParseLookupNamesResponse(opnum, dcerpc.EncodeLookupNamesResponse(opnum, domains, items))
			if err != nil || !reflect.DeepEqual(gd, domains) || !reflect.DeepEqual(got, items) {
				t.Fatalf("%v\n%+v\n%+v", err, gd, got)
			}
		})
	}
	t.Run("all mapped", func(t *testing.T) {
		_, got, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames3, dcerpc.EncodeLookupNamesResponse(dcerpc.OpLsarLookupNames3, domains, items[:1]))
		if err != nil || len(got) != 1 {
			t.Fatal(err)
		}
	})
	t.Run("none mapped", func(t *testing.T) {
		b := dcerpc.EncodeLookupNamesResponse(dcerpc.OpLsarLookupNames, nil, items[3:])
		if st := le.Uint32(b[len(b)-4:]); st != dcerpc.StatusNoneMapped {
			t.Fatalf("status %#x", st)
		}
		ds, got, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames, b)
		if err != nil || ds != nil || len(got) != 1 || got[0].SID != nil {
			t.Fatalf("%v %+v %+v", err, ds, got)
		}
	})
	t.Run("nothing asked", func(t *testing.T) {
		ds, got, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames, dcerpc.EncodeLookupNamesResponse(dcerpc.OpLsarLookupNames, nil, nil))
		if err != nil || ds != nil || got != nil {
			t.Fatalf("%v %+v %+v", err, ds, got)
		}
	})
	t.Run("domain index out of range", func(t *testing.T) {
		_, got, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames2,
			dcerpc.EncodeLookupNamesResponse(dcerpc.OpLsarLookupNames2, domains, []dcerpc.Translation{{Type: 1, SID: items[0].SID, DomainIndex: 5}}))
		if err != nil || got[0].SID != nil {
			t.Fatalf("%v %+v", err, got)
		}
	})
	t.Run("failure", func(t *testing.T) {
		_, _, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames, ndr(0, 0, 0, 0, uint32(0xc0000022)))
		wantStatus(t, err, 0xc0000022)
	})
	full := dcerpc.EncodeLookupNamesResponse(dcerpc.OpLsarLookupNames3, domains, items)
	for _, tc := range []struct {
		name string
		stub []byte
	}{
		{"empty", nil},
		{"truncated", full[:len(full)-12]},
		{"domain count mismatch", ndr(0x20000, 2, 0x20004, 2, 3)},
		{"translation count mismatch", ndr(0, 2, 0x20000, 3)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames3, tc.stub); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	t.Run("domain list without domains", func(t *testing.T) {
		ds, _, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames3, ndr(0x20000, 2, 0, 2, 0, 0, 0, 0))
		if err != nil || ds != nil {
			t.Fatal(ds, err)
		}
	})
}

func TestLookupSids(t *testing.T) {
	h := dcerpc.PolicyHandle{3}
	sids := [][]byte{mustSID(t, "S-1-1-0"), mustSID(t, "S-1-5-21-1-2-3-1000")}
	for _, opnum := range []uint16{dcerpc.OpLsarLookupSids, dcerpc.OpLsarLookupSids2, dcerpc.OpLsarLookupSids3} {
		t.Run("request", func(t *testing.T) {
			gh, got, err := dcerpc.ParseLookupSidsRequest(opnum, dcerpc.EncodeLookupSidsRequest(opnum, h, sids))
			want := h
			if opnum == dcerpc.OpLsarLookupSids3 {
				want = dcerpc.PolicyHandle{}
			}
			if err != nil || gh != want || !reflect.DeepEqual(got, sids) {
				t.Fatalf("%x %x %v", gh, got, err)
			}
		})
	}
	t.Run("no sids", func(t *testing.T) {
		_, got, err := dcerpc.ParseLookupSidsRequest(dcerpc.OpLsarLookupSids, dcerpc.EncodeLookupSidsRequest(dcerpc.OpLsarLookupSids, h, nil))
		if err != nil || got != nil {
			t.Fatal(got, err)
		}
	})
	t.Run("malformed sid clipped", func(t *testing.T) {
		in := [][]byte{{1, 3, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0}, {1}}
		_, got, err := dcerpc.ParseLookupSidsRequest(dcerpc.OpLsarLookupSids, dcerpc.EncodeLookupSidsRequest(dcerpc.OpLsarLookupSids, h, in))
		want := [][]byte{in[0][:12], {1, 0, 0, 0, 0, 0, 0, 0}}
		want[0][1] = 1
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%x %v", got, err)
		}
	})
	for _, tc := range []struct {
		name string
		stub []byte
	}{
		{"count mismatch", append(h[:], ndr(1, 0x20000, 2)...)},
		{"too many", append(h[:], ndr(20481, 0x20000, 20481)...)},
		{"null sid", append(h[:], ndr(1, 0x20000, 1, 0)...)},
		{"bad sid", append(h[:], ndr(1, 0x20000, 1, 0x20004, 1, 0x0102, 0)...)},
		{"truncated", h[:5]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := dcerpc.ParseLookupSidsRequest(dcerpc.OpLsarLookupSids, tc.stub); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	domains := []dcerpc.TrustInfo{{Name: "", SID: mustSID(t, "S-1-1")}, {Name: "SRV"}}
	items := []dcerpc.Translation{
		{Type: dcerpc.SidTypeWellKnownGroup, Name: "Everyone", DomainIndex: 0},
		{Type: dcerpc.SidTypeUnknown, Name: "S-1-5-21-9-9-9-9", DomainIndex: -1},
		{Type: dcerpc.SidTypeUser, DomainIndex: 1},
	}
	for _, opnum := range []uint16{dcerpc.OpLsarLookupSids, dcerpc.OpLsarLookupSids2, dcerpc.OpLsarLookupSids3} {
		t.Run("response", func(t *testing.T) {
			gd, got, err := dcerpc.ParseLookupSidsResponse(opnum, dcerpc.EncodeLookupSidsResponse(opnum, domains, items))
			if err != nil || !reflect.DeepEqual(gd, domains) || !reflect.DeepEqual(got, items) {
				t.Fatalf("%v\n%+v\n%+v", err, gd, got)
			}
		})
	}
	t.Run("nothing asked", func(t *testing.T) {
		_, got, err := dcerpc.ParseLookupSidsResponse(dcerpc.OpLsarLookupSids, dcerpc.EncodeLookupSidsResponse(dcerpc.OpLsarLookupSids, nil, nil))
		if err != nil || got != nil {
			t.Fatal(got, err)
		}
	})
	full := dcerpc.EncodeLookupSidsResponse(dcerpc.OpLsarLookupSids2, domains, items)
	for _, tc := range []struct {
		name string
		stub []byte
	}{
		{"truncated", full[:len(full)-12]},
		{"translation count mismatch", ndr(0, 2, 0x20000, 3)},
		{"failure", ndr(0, 0, 0, 0, uint32(0xc0000022))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := dcerpc.ParseLookupSidsResponse(dcerpc.OpLsarLookupSids2, tc.stub); err == nil {
				t.Fatal("parsed")
			}
		})
	}
}

func TestGetUserName(t *testing.T) {
	for _, domain := range []bool{false, true} {
		t.Run("request", func(t *testing.T) {
			got, err := dcerpc.ParseGetUserNameRequest(dcerpc.EncodeGetUserNameRequest(`\\srv`, domain))
			if err != nil || got != domain {
				t.Fatal(got, err)
			}
		})
	}
	// Samba sends both names as empty strings with a buffer.
	t.Run("request with strings", func(t *testing.T) {
		stub := ndr(0, 0x20000, 0, 0x20004, 1, 0, 1, 0, 0x20008, 0x2000c, 0, 0x20010, 1, 0, 1, 0)
		got, err := dcerpc.ParseGetUserNameRequest(stub)
		if err != nil || !got {
			t.Fatal(got, err)
		}
		if _, err := dcerpc.ParseGetUserNameRequest(ndr(1)); err == nil {
			t.Fatal("truncated parsed")
		}
	})
	for _, tc := range []struct {
		name, user, domain string
		with               bool
	}{
		{"user", "alice", "", false},
		{"user and domain", "alice", "SRV", true},
		{"anonymous", "ANONYMOUS LOGON", "NT AUTHORITY", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, d, err := dcerpc.ParseGetUserNameResponse(dcerpc.EncodeGetUserNameResponse(tc.user, tc.domain, tc.with))
			if err != nil || u != tc.user || d != tc.domain {
				t.Fatal(u, d, err)
			}
		})
	}
	t.Run("failure", func(t *testing.T) {
		_, _, err := dcerpc.ParseGetUserNameResponse(ndr(0, 0, uint32(0xc0000022)))
		wantStatus(t, err, 0xc0000022)
	})
	t.Run("truncated", func(t *testing.T) {
		if _, _, err := dcerpc.ParseGetUserNameResponse(ndr(0x20000)); !errors.Is(err, dcerpc.ErrMalformed) {
			t.Fatal(err)
		}
	})
}
