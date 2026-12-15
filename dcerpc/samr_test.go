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
	"fmt"
	"reflect"
	"testing"

	"github.com/PlakarKorp/go-smb/dcerpc"
)

// parsed bundles what a parser returned besides its error.
type parsed []any

// samrCase is an encoding, the parser that reads it back and what that
// parser must return; every strict prefix of the encoding must fail.
type samrCase struct {
	name  string
	enc   []byte
	parse func([]byte) (any, error)
	want  any
}

func runSamr(t *testing.T, tests []samrCase) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.parse(tt.enc)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got  %#v\nwant %#v", got, tt.want)
			}
			for n := range len(tt.enc) {
				if _, err := tt.parse(tt.enc[:n]); err == nil {
					t.Fatalf("%d of %d bytes parsed", n, len(tt.enc))
				}
			}
		})
	}
}

var (
	sh    = dcerpc.PolicyHandle{4: 7}
	hours = bytes.Repeat([]byte{0xff}, 21)
)

func fullUser(level uint16) *dcerpc.UserInfo {
	return &dcerpc.UserInfo{Level: level, Name: "bob", FullName: "Bob B", HomeDirectory: `\\srv\bob`, HomeDrive: "H:",
		Script: "s.bat", Profile: `\\srv\p`, AdminComment: "admin", Workstations: "ws", Comment: "c", Parameters: "p",
		RID: 1001, PrimaryGroup: 513, AccountControl: 0x210, FieldsPresent: 7, LastLogon: 1, LastLogoff: 2,
		PasswordLastSet: 3, PasswordCanChange: 4, PasswordMustChange: 5, AccountExpires: 6, LogonHours: hours,
		BadPasswordCount: 8, LogonCount: 9, CountryCode: 10, CodePage: 11}
}

// userLevels are, per level, the fields of fullUser it carries.
var userLevels = map[uint16]func(u *dcerpc.UserInfo) dcerpc.UserInfo{
	1: func(u *dcerpc.UserInfo) dcerpc.UserInfo {
		return dcerpc.UserInfo{Name: u.Name, FullName: u.FullName, PrimaryGroup: u.PrimaryGroup, AdminComment: u.AdminComment, Comment: u.Comment}
	},
	2: func(u *dcerpc.UserInfo) dcerpc.UserInfo {
		return dcerpc.UserInfo{Comment: u.Comment, CountryCode: u.CountryCode, CodePage: u.CodePage}
	},
	3: func(u *dcerpc.UserInfo) dcerpc.UserInfo {
		v := *u
		v.AdminComment, v.Comment, v.Parameters, v.FieldsPresent, v.AccountExpires, v.CountryCode, v.CodePage = "", "", "", 0, 0, 0, 0
		return v
	},
	4: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{LogonHours: u.LogonHours} },
	5: func(u *dcerpc.UserInfo) dcerpc.UserInfo {
		v := *u
		v.Comment, v.Parameters, v.FieldsPresent, v.PasswordCanChange, v.PasswordMustChange, v.CountryCode, v.CodePage = "", "", 0, 0, 0, 0, 0
		return v
	},
	6: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{Name: u.Name, FullName: u.FullName} },
	7: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{Name: u.Name} },
	8: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{FullName: u.FullName} },
	9: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{PrimaryGroup: u.PrimaryGroup} },
	10: func(u *dcerpc.UserInfo) dcerpc.UserInfo {
		return dcerpc.UserInfo{HomeDirectory: u.HomeDirectory, HomeDrive: u.HomeDrive}
	},
	11: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{Script: u.Script} },
	12: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{Profile: u.Profile} },
	13: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{AdminComment: u.AdminComment} },
	14: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{Workstations: u.Workstations} },
	16: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{AccountControl: u.AccountControl} },
	17: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{AccountExpires: u.AccountExpires} },
	20: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return dcerpc.UserInfo{Parameters: u.Parameters} },
	21: func(u *dcerpc.UserInfo) dcerpc.UserInfo { return *u },
}

var fullDomain = dcerpc.DomainInfo{MinPasswordLength: 1, PasswordHistory: 2, PasswordProperties: 3, MaxPasswordAge: 4,
	MinPasswordAge: 5, ForceLogoff: 6, OEMInformation: "oem", Name: "SRV", Primary: "PDC", ModifiedCount: 7, CreationTime: 8,
	State: 1, Role: 3, Users: 9, Groups: 10, Aliases: 11, LockoutDuration: 12, LockoutWindow: 13, LockoutThreshold: 14,
	ModifiedCountAtLastPromotion: 15}

var domainLevels = map[uint16]func(d dcerpc.DomainInfo) dcerpc.DomainInfo{
	1: func(d dcerpc.DomainInfo) dcerpc.DomainInfo {
		return dcerpc.DomainInfo{MinPasswordLength: d.MinPasswordLength, PasswordHistory: d.PasswordHistory,
			PasswordProperties: d.PasswordProperties, MaxPasswordAge: d.MaxPasswordAge, MinPasswordAge: d.MinPasswordAge}
	},
	2: func(d dcerpc.DomainInfo) dcerpc.DomainInfo {
		return dcerpc.DomainInfo{ForceLogoff: d.ForceLogoff, OEMInformation: d.OEMInformation, Name: d.Name, Primary: d.Primary,
			ModifiedCount: d.ModifiedCount, State: d.State, Role: d.Role, Users: d.Users, Groups: d.Groups, Aliases: d.Aliases}
	},
	3: func(d dcerpc.DomainInfo) dcerpc.DomainInfo { return dcerpc.DomainInfo{ForceLogoff: d.ForceLogoff} },
	4: func(d dcerpc.DomainInfo) dcerpc.DomainInfo {
		return dcerpc.DomainInfo{OEMInformation: d.OEMInformation}
	},
	5: func(d dcerpc.DomainInfo) dcerpc.DomainInfo { return dcerpc.DomainInfo{Name: d.Name} },
	6: func(d dcerpc.DomainInfo) dcerpc.DomainInfo { return dcerpc.DomainInfo{Primary: d.Primary} },
	7: func(d dcerpc.DomainInfo) dcerpc.DomainInfo { return dcerpc.DomainInfo{Role: d.Role} },
	8: func(d dcerpc.DomainInfo) dcerpc.DomainInfo {
		return dcerpc.DomainInfo{ModifiedCount: d.ModifiedCount, CreationTime: d.CreationTime}
	},
	9: func(d dcerpc.DomainInfo) dcerpc.DomainInfo { return dcerpc.DomainInfo{State: d.State} },
	11: func(d dcerpc.DomainInfo) dcerpc.DomainInfo {
		return dcerpc.DomainInfo{ForceLogoff: d.ForceLogoff, OEMInformation: d.OEMInformation, Name: d.Name, Primary: d.Primary,
			ModifiedCount: d.ModifiedCount, State: d.State, Role: d.Role, Users: d.Users, Groups: d.Groups, Aliases: d.Aliases,
			LockoutDuration: d.LockoutDuration, LockoutWindow: d.LockoutWindow, LockoutThreshold: d.LockoutThreshold}
	},
	12: func(d dcerpc.DomainInfo) dcerpc.DomainInfo {
		return dcerpc.DomainInfo{LockoutDuration: d.LockoutDuration, LockoutWindow: d.LockoutWindow, LockoutThreshold: d.LockoutThreshold}
	},
	13: func(d dcerpc.DomainInfo) dcerpc.DomainInfo {
		return dcerpc.DomainInfo{ModifiedCount: d.ModifiedCount, CreationTime: d.CreationTime,
			ModifiedCountAtLastPromotion: d.ModifiedCountAtLastPromotion}
	},
}

func two[A, B any](a A, b B, err error) (any, error)           { return parsed{a, b}, err }
func three[A, B, C any](a A, b B, c C, err error) (any, error) { return parsed{a, b, c}, err }

func TestSamrInfo(t *testing.T) {
	var tests []samrCase
	for level, fields := range userLevels {
		want := fields(fullUser(level))
		want.Level = level
		tests = append(tests, samrCase{name: fmt.Sprintf("user level %d", level),
			enc: dcerpc.EncodeUserInfoResponse(fullUser(level), 0), want: &want,
			parse: func(b []byte) (any, error) { return dcerpc.ParseUserInfoResponse(b) }})
	}
	for level, fields := range domainLevels {
		d := fullDomain
		d.Level = level
		want := fields(d)
		want.Level = level
		tests = append(tests, samrCase{name: fmt.Sprintf("domain level %d", level),
			enc: dcerpc.EncodeDomainInfoResponse(&d, 0), want: &want,
			parse: func(b []byte) (any, error) { return dcerpc.ParseDomainInfoResponse(b) }})
	}
	group := dcerpc.GroupInfo{Name: "None", AdminComment: "Ordinary", Attributes: 7, MemberCount: 2}
	for _, tc := range []struct {
		level uint16
		want  dcerpc.GroupInfo
	}{
		{1, group}, {5, group}, {2, dcerpc.GroupInfo{Name: "None"}}, {3, dcerpc.GroupInfo{Attributes: 7}},
		{4, dcerpc.GroupInfo{AdminComment: "Ordinary"}},
	} {
		g := group
		g.Level, tc.want.Level = tc.level, tc.level
		tests = append(tests, samrCase{name: fmt.Sprintf("group level %d", tc.level), enc: dcerpc.EncodeGroupInfoResponse(&g, 0),
			want: &tc.want, parse: func(b []byte) (any, error) { return dcerpc.ParseGroupInfoResponse(b) }})
	}
	for _, tc := range []struct {
		level uint16
		want  dcerpc.GroupInfo
	}{
		{1, dcerpc.GroupInfo{Name: "None", AdminComment: "Ordinary", MemberCount: 2}}, {2, dcerpc.GroupInfo{Name: "None"}},
		{3, dcerpc.GroupInfo{AdminComment: "Ordinary"}},
	} {
		g := group
		g.Level, tc.want.Level = tc.level, tc.level
		tests = append(tests, samrCase{name: fmt.Sprintf("alias level %d", tc.level), enc: dcerpc.EncodeAliasInfoResponse(&g, 0),
			want: &tc.want, parse: func(b []byte) (any, error) { return dcerpc.ParseAliasInfoResponse(b) }})
	}
	runSamr(t, tests)

	t.Run("statuses", func(t *testing.T) {
		for _, enc := range [][]byte{dcerpc.EncodeUserInfoResponse(nil, dcerpc.StatusAccessDenied),
			dcerpc.EncodeDomainInfoResponse(nil, dcerpc.StatusAccessDenied),
			dcerpc.EncodeGroupInfoResponse(nil, dcerpc.StatusAccessDenied),
			dcerpc.EncodeAliasInfoResponse(nil, dcerpc.StatusAccessDenied)} {
			_, err := dcerpc.ParseUserInfoResponse(enc)
			wantStatus(t, err, dcerpc.StatusAccessDenied)
		}
	})
	t.Run("rejects", func(t *testing.T) {
		parsers := []func([]byte) error{
			func(b []byte) error { _, err := dcerpc.ParseUserInfoResponse(b); return err },
			func(b []byte) error { _, err := dcerpc.ParseDomainInfoResponse(b); return err },
			func(b []byte) error { _, err := dcerpc.ParseGroupInfoResponse(b); return err },
			func(b []byte) error { _, err := dcerpc.ParseAliasInfoResponse(b); return err },
		}
		for _, stub := range [][]byte{
			ndr(0, 0),                                // null without a status
			ndr(0x20000, 99, 0),                      // unknown level
			ndr(0x20000, 13, 0x00080008, 0x20004, 0), // level 13 user with a string that is not there
		} {
			for i, p := range parsers {
				if err := p(stub); !errors.Is(err, dcerpc.ErrMalformed) {
					t.Fatalf("parser %d on %x: %v", i, stub, err)
				}
			}
		}
		// A security descriptor whose size disagrees with its array, and
		// logon hours whose length passes their maximum.
		user := dcerpc.EncodeUserInfoResponse(fullUser(21), 0)
		sd := dcerpc.EncodeSecurityResponse([]byte{1, 2, 3, 4}, 0)
		sd[12]++
		hb := dcerpc.EncodeUserInfoResponse(&dcerpc.UserInfo{Level: 4, LogonHours: hours}, 0)
		le.PutUint32(hb[16:], 20)
		for _, f := range []func() error{
			func() error { _, err := dcerpc.ParseSecurityResponse(sd); return err },
			func() error { _, err := dcerpc.ParseUserInfoResponse(hb); return err },
			func() error {
				_, err := dcerpc.ParseUserInfoResponse(append(user[:len(user)-4], 1, 0, 0, 0))
				return err
			},
		} {
			if err := f(); err == nil {
				t.Fatal("parsed")
			}
		}
	})
	t.Run("empty", func(t *testing.T) {
		u, err := dcerpc.ParseUserInfoResponse(dcerpc.EncodeUserInfoResponse(&dcerpc.UserInfo{Level: 21}, 0))
		if err != nil || !reflect.DeepEqual(u, &dcerpc.UserInfo{Level: 21}) {
			t.Fatal(u, err)
		}
	})
}

func TestSamrRequests(t *testing.T) {
	sid := mustSID(t, "S-1-5-21-1-2-3")
	connect := func(opnum uint16) func([]byte) (any, error) {
		return func(b []byte) (any, error) { return dcerpc.ParseSamrConnectRequest(opnum, b) }
	}
	runSamr(t, []samrCase{
		{"connect", dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect, "", 5), connect(dcerpc.OpSamrConnect), uint32(5)},
		{"connect2", dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect2, `\\srv`, 6), connect(dcerpc.OpSamrConnect2), uint32(6)},
		{"connect3", dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect3, `\\srv`, 7), connect(dcerpc.OpSamrConnect3), uint32(7)},
		{"connect4", dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect4, `\\srv`, 8), connect(dcerpc.OpSamrConnect4), uint32(8)},
		{"connect5", dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect5, `\\srv`, 9), connect(dcerpc.OpSamrConnect5), uint32(9)},
		{"connect2 without server", ndr(0, 3), connect(dcerpc.OpSamrConnect2), uint32(3)},
		{"open user", dcerpc.EncodeSamrOpenRequest(dcerpc.OpSamrOpenUser, sh, 1, 1001),
			func(b []byte) (any, error) { return three(dcerpc.ParseSamrOpenRequest(dcerpc.OpSamrOpenUser, b)) }, parsed{sh, uint32(1), uint32(1001)}},
		{"rid to sid", dcerpc.EncodeSamrOpenRequest(dcerpc.OpSamrRidToSid, sh, 1, 1001),
			func(b []byte) (any, error) { return three(dcerpc.ParseSamrOpenRequest(dcerpc.OpSamrRidToSid, b)) }, parsed{sh, uint32(0), uint32(1001)}},
		{"open domain", dcerpc.EncodeOpenDomainRequest(sh, 2, sid),
			func(b []byte) (any, error) { return three(dcerpc.ParseOpenDomainRequest(b)) }, parsed{sh, uint32(2), sid}},
		{"lookup domain", dcerpc.EncodeLookupDomainRequest(sh, "SRV"),
			func(b []byte) (any, error) { return two(dcerpc.ParseLookupDomainRequest(b)) }, parsed{sh, "SRV"}},
		{"enum users", dcerpc.EncodeEnumRequest(dcerpc.OpSamrEnumerateUsersInDomain, sh, 3, 100),
			func(b []byte) (any, error) {
				return three(dcerpc.ParseEnumRequest(dcerpc.OpSamrEnumerateUsersInDomain, b))
			}, parsed{sh, uint32(3), uint32(100)}},
		{"enum aliases", dcerpc.EncodeEnumRequest(dcerpc.OpSamrEnumerateAliasesInDomain, sh, 3, 100),
			func(b []byte) (any, error) {
				return three(dcerpc.ParseEnumRequest(dcerpc.OpSamrEnumerateAliasesInDomain, b))
			}, parsed{sh, uint32(3), uint32(100)}},
		{"lookup names", dcerpc.EncodeSamrLookupNamesRequest(sh, []string{"bob", ""}),
			func(b []byte) (any, error) { return two(dcerpc.ParseSamrLookupNamesRequest(b)) }, parsed{sh, []string{"bob", ""}}},
		{"lookup ids", dcerpc.EncodeLookupIdsRequest(sh, []uint32{500, 501}),
			func(b []byte) (any, error) { return two(dcerpc.ParseLookupIdsRequest(b)) }, parsed{sh, []uint32{500, 501}}},
		{"alias membership", dcerpc.EncodeAliasMembershipRequest(sh, [][]byte{sid}),
			func(b []byte) (any, error) { return two(dcerpc.ParseAliasMembershipRequest(b)) }, parsed{sh, [][]byte{sid}}},
		{"query security", dcerpc.EncodeQuerySecurityRequest(sh, 4),
			func(b []byte) (any, error) { return two(dcerpc.ParseQuerySecurityRequest(b)) }, parsed{sh, uint32(4)}},
		{"display", dcerpc.EncodeDisplayRequest(sh, 1, 2, 3, 4), func(b []byte) (any, error) {
			h, level, index, count, max, err := dcerpc.ParseDisplayRequest(b)
			return parsed{h, level, index, count, max}, err
		}, parsed{sh, uint16(1), uint32(2), uint32(3), uint32(4)}},
		{"display index", dcerpc.EncodeDisplayIndexRequest(sh, 1, "b"),
			func(b []byte) (any, error) { return three(dcerpc.ParseDisplayIndexRequest(b)) }, parsed{sh, uint16(1), "b"}},
	})

	t.Run("rejects", func(t *testing.T) {
		bad5 := dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect5, "", 1)
		le.PutUint32(bad5[len(bad5)-12:], 2)
		tooMany := dcerpc.EncodeLookupIdsRequest(sh, make([]uint32, 1001))
		mismatch := dcerpc.EncodeLookupIdsRequest(sh, []uint32{1})
		le.PutUint32(mismatch[20:], 2)
		sidsMismatch := dcerpc.EncodeAliasMembershipRequest(sh, [][]byte{sid})
		le.PutUint32(sidsMismatch[28:], 2)
		sidsTooMany := append(sh[:], ndr(20481, 1, 20481)...)
		for name, f := range map[string]func() error{
			"connect5 version": func() error { _, err := dcerpc.ParseSamrConnectRequest(dcerpc.OpSamrConnect5, bad5); return err },
			"lookup too many":  func() error { _, _, err := dcerpc.ParseLookupIdsRequest(tooMany); return err },
			"lookup mismatch":  func() error { _, _, err := dcerpc.ParseLookupIdsRequest(mismatch); return err },
			"sids mismatch":    func() error { _, _, err := dcerpc.ParseAliasMembershipRequest(sidsMismatch); return err },
			"sids too many":    func() error { _, _, err := dcerpc.ParseAliasMembershipRequest(sidsTooMany); return err },
		} {
			if err := f(); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})
	t.Run("null sids", func(t *testing.T) {
		_, sids, err := dcerpc.ParseAliasMembershipRequest(append(sh[:], ndr(1, 0x20000, 1, 0)...))
		if err != nil || len(sids) != 1 || sids[0] != nil {
			t.Fatal(sids, err)
		}
		_, sids, err = dcerpc.ParseAliasMembershipRequest(dcerpc.EncodeAliasMembershipRequest(sh, nil))
		if err != nil || sids != nil {
			t.Fatal(sids, err)
		}
	})
}

func TestSamrResponses(t *testing.T) {
	sid := mustSID(t, "S-1-5-32")
	entries := []dcerpc.SamEntry{{RID: 1, Name: "a"}, {RID: 2, Name: ""}}
	groups := []dcerpc.RIDAttr{{RID: 513, Attributes: 7}}
	display := []dcerpc.DisplayEntry{{Index: 1, RID: 1001, Control: 0x10, Name: "bob", Comment: "c", FullName: "Bob"}}
	enum := func(b []byte) (any, error) {
		e, resume, more, err := dcerpc.ParseEnumResponse(b)
		return parsed{e, resume, more}, err
	}
	disp := func(b []byte) (any, error) {
		level, e, more, err := dcerpc.ParseDisplayResponse(b)
		return parsed{level, e, more}, err
	}
	runSamr(t, []samrCase{
		{"sid", dcerpc.EncodeSIDResponse(sid, 0), func(b []byte) (any, error) { return dcerpc.ParseSIDResponse(b) }, sid},
		{"enum", dcerpc.EncodeEnumResponse(2, entries, 0), enum, parsed{entries, uint32(2), false}},
		{"enum more", dcerpc.EncodeEnumResponse(1, entries[:1], dcerpc.StatusMoreEntries), enum, parsed{entries[:1], uint32(1), true}},
		{"enum empty", dcerpc.EncodeEnumResponse(0, nil, 0), enum, parsed{[]dcerpc.SamEntry(nil), uint32(0), false}},
		{"lookup names", dcerpc.EncodeSamrLookupNamesResponse([]uint32{1, 0}, []uint32{1, dcerpc.SidTypeUnknown}, 0),
			func(b []byte) (any, error) { return two(dcerpc.ParseSamrLookupNamesResponse(b)) },
			parsed{[]uint32{1, 0}, []uint32{1, dcerpc.SidTypeUnknown}}},
		{"lookup names none", dcerpc.EncodeSamrLookupNamesResponse([]uint32{0}, []uint32{dcerpc.SidTypeUnknown}, 0),
			func(b []byte) (any, error) { return two(dcerpc.ParseSamrLookupNamesResponse(b)) },
			parsed{[]uint32{0}, []uint32{dcerpc.SidTypeUnknown}}},
		{"lookup ids", dcerpc.EncodeLookupIdsResponse([]string{"a", ""}, []uint32{1, dcerpc.SidTypeUnknown}, 0),
			func(b []byte) (any, error) { return two(dcerpc.ParseLookupIdsResponse(b)) },
			parsed{[]string{"a", ""}, []uint32{1, dcerpc.SidTypeUnknown}}},
		{"ulongs", dcerpc.EncodeULongsResponse([]uint32{545}, 0), func(b []byte) (any, error) { return dcerpc.ParseULongsResponse(b) }, []uint32{545}},
		{"ulong", dcerpc.EncodeULongResponse(3, 0), func(b []byte) (any, error) { return dcerpc.ParseULongResponse(b) }, uint32(3)},
		{"sids", dcerpc.EncodeSIDsResponse([][]byte{sid}, 0), func(b []byte) (any, error) { return dcerpc.ParseSIDsResponse(b) }, [][]byte{sid}},
		{"groups", dcerpc.EncodeGroupsResponse(groups, 0), func(b []byte) (any, error) { return dcerpc.ParseGroupsResponse(b) }, groups},
		{"no groups", dcerpc.EncodeGroupsResponse(nil, 0), func(b []byte) (any, error) { return dcerpc.ParseGroupsResponse(b) }, []dcerpc.RIDAttr(nil)},
		{"group members", dcerpc.EncodeGroupMembersResponse(groups, 0), func(b []byte) (any, error) { return dcerpc.ParseGroupMembersResponse(b) }, groups},
		{"security", dcerpc.EncodeSecurityResponse([]byte{1, 0, 4, 0x80}, 0), func(b []byte) (any, error) { return dcerpc.ParseSecurityResponse(b) },
			[]byte{1, 0, 4, 0x80}},
		{"password info", dcerpc.EncodePasswordInfoResponse(7, 1, 0),
			func(b []byte) (any, error) { return two(dcerpc.ParsePasswordInfoResponse(b)) }, parsed{uint16(7), uint32(1)}},
		{"display users", dcerpc.EncodeDisplayResponse(1, 1, display, 0), disp, parsed{uint16(1), display, false}},
		{"display groups", dcerpc.EncodeDisplayResponse(3, 1, display, dcerpc.StatusMoreEntries), disp,
			parsed{uint16(3), []dcerpc.DisplayEntry{{Index: 1, RID: 1001, Control: 0x10, Name: "bob", Comment: "c"}}, true}},
		{"display oem", dcerpc.EncodeDisplayResponse(4, 1, display, 0), disp,
			parsed{uint16(4), []dcerpc.DisplayEntry{{Index: 1, Name: "bob"}}, false}},
		{"display oem empty name", dcerpc.EncodeDisplayResponse(5, 1, []dcerpc.DisplayEntry{{Index: 2}}, 0), disp,
			parsed{uint16(5), []dcerpc.DisplayEntry{{Index: 2}}, false}},
		{"display none", dcerpc.EncodeDisplayResponse(9, 0, nil, 0), disp, parsed{uint16(9), []dcerpc.DisplayEntry(nil), false}},
	})

	t.Run("statuses", func(t *testing.T) {
		st := uint32(dcerpc.StatusAccessDenied)
		for name, f := range map[string]func() error{
			"sid": func() error { _, err := dcerpc.ParseSIDResponse(dcerpc.EncodeSIDResponse(nil, st)); return err },
			"enum": func() error {
				_, _, _, err := dcerpc.ParseEnumResponse(dcerpc.EncodeEnumResponse(0, nil, st))
				return err
			},
			"lookup names": func() error {
				_, _, err := dcerpc.ParseSamrLookupNamesResponse(dcerpc.EncodeSamrLookupNamesResponse(nil, nil, st))
				return err
			},
			"lookup ids": func() error {
				_, _, err := dcerpc.ParseLookupIdsResponse(dcerpc.EncodeLookupIdsResponse(nil, nil, st))
				return err
			},
			"ulongs": func() error { _, err := dcerpc.ParseULongsResponse(dcerpc.EncodeULongsResponse(nil, st)); return err },
			"ulong":  func() error { _, err := dcerpc.ParseULongResponse(dcerpc.EncodeULongResponse(0, st)); return err },
			"sids":   func() error { _, err := dcerpc.ParseSIDsResponse(dcerpc.EncodeSIDsResponse(nil, st)); return err },
			"groups": func() error { _, err := dcerpc.ParseGroupsResponse(dcerpc.EncodeGroupsResponse(nil, st)); return err },
			"group members": func() error {
				_, err := dcerpc.ParseGroupMembersResponse(dcerpc.EncodeGroupMembersResponse(nil, st))
				return err
			},
			"security": func() error {
				_, err := dcerpc.ParseSecurityResponse(dcerpc.EncodeSecurityResponse(nil, st))
				return err
			},
			"password info": func() error {
				_, _, err := dcerpc.ParsePasswordInfoResponse(dcerpc.EncodePasswordInfoResponse(0, 0, st))
				return err
			},
			"display": func() error {
				_, _, _, err := dcerpc.ParseDisplayResponse(dcerpc.EncodeDisplayResponse(1, 0, nil, st))
				return err
			},
			"denied": func() error {
				_, err := dcerpc.ParseHandleResponse(dcerpc.EncodeDeniedResponse(dcerpc.OpSamrDeleteUser, st))
				return err
			},
		} {
			t.Run(name, func(t *testing.T) { wantStatus(t, f(), st) })
		}
	})

	t.Run("rejects", func(t *testing.T) {
		count := func(enc []byte, off int) []byte {
			b := append([]byte(nil), enc...)
			le.PutUint32(b[off:], le.Uint32(b[off:])+1)
			return b
		}
		lookupMismatch := append(ndr(1, 0x20000, 1, 1), ndr(0, 0)...)
		lookupMismatch = append(lookupMismatch, 0, 0, 0, 0)
		for name, f := range map[string]func() error{
			"enum count": func() error {
				_, _, _, err := dcerpc.ParseEnumResponse(count(dcerpc.EncodeEnumResponse(2, entries, 0), 16))
				return err
			},
			"ulongs count": func() error {
				_, err := dcerpc.ParseULongsResponse(count(dcerpc.EncodeULongsResponse([]uint32{1}, 0), 8))
				return err
			},
			"lookup names len": func() error { _, _, err := dcerpc.ParseSamrLookupNamesResponse(lookupMismatch); return err },
			"lookup ids count": func() error {
				_, _, err := dcerpc.ParseLookupIdsResponse(count(dcerpc.EncodeLookupIdsResponse([]string{"a"}, []uint32{1}, 0), 8))
				return err
			},
			"lookup ids len": func() error {
				_, _, err := dcerpc.ParseLookupIdsResponse(append(ndr(0, 0), dcerpc.EncodeULongsResponse([]uint32{1}, 0)...))
				return err
			},
			"groups count": func() error {
				_, err := dcerpc.ParseGroupsResponse(count(dcerpc.EncodeGroupsResponse(groups, 0), 12))
				return err
			},
			"members count": func() error {
				_, err := dcerpc.ParseGroupMembersResponse(count(dcerpc.EncodeGroupMembersResponse(groups, 0), 16))
				return err
			},
			"display count": func() error {
				_, _, _, err := dcerpc.ParseDisplayResponse(count(dcerpc.EncodeDisplayResponse(1, 1, display, 0), 20))
				return err
			},
			"display level": func() error {
				b := dcerpc.EncodeDisplayResponse(1, 1, display, 0)
				b[8] = 7
				_, _, _, err := dcerpc.ParseDisplayResponse(b)
				return err
			},
		} {
			t.Run(name, func(t *testing.T) {
				if err := f(); !errors.Is(err, dcerpc.ErrMalformed) {
					t.Fatal(err)
				}
			})
		}
	})
}

func TestSamrWrites(t *testing.T) {
	tests := []struct {
		opnum         uint16
		write, handle bool
		outs          int
	}{
		{dcerpc.OpSamrCreateUser2InDomain, true, true, 28},
		{dcerpc.OpSamrCreateUserInDomain, true, true, 24},
		{dcerpc.OpSamrDeleteUser, true, true, 20},
		{dcerpc.OpSamrSetInformationUser2, true, true, 0},
		{dcerpc.OpSamrUnicodeChangePasswordUser2, true, false, 0},
		{dcerpc.OpSamrUnicodeChangePasswordUser3, true, false, 8},
		{dcerpc.OpSamrQueryInformationUser, false, false, 0},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("opnum %d", tt.opnum), func(t *testing.T) {
			write, handle := dcerpc.SamrWrite(tt.opnum)
			if write != tt.write || handle != tt.handle {
				t.Fatalf("SamrWrite = %v %v", write, handle)
			}
			if tt.write {
				b := dcerpc.EncodeDeniedResponse(tt.opnum, dcerpc.StatusAccessDenied)
				if len(b) != tt.outs+4 || le.Uint32(b[tt.outs:]) != dcerpc.StatusAccessDenied {
					t.Fatalf("%x", b)
				}
			}
		})
	}
}
