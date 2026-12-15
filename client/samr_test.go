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
	"context"
	"maps"
	"sync"
	"testing"

	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/smb2"
)

// pages is lsa with a sequence of answers per opnum, the last repeated; a
// nil answer is a fault.
func pages(stubs map[uint16][][]byte) responder {
	var mu sync.Mutex
	calls := map[uint16]int{}
	return func(f *fake, h *smb2.Header, msg []byte) {
		req, err := smb2.DecodeIoctlRequest(msg)
		if err != nil {
			f.reply(h, smb2.StatusNotSupported, nil)
			return
		}
		ph, body, _ := dcerpc.ParseHeader(req.Input)
		out := bindAck(0)
		if ph.Type == dcerpc.PTypeRequest {
			_, opnum, _, _ := dcerpc.ParseRequest(body)
			mu.Lock()
			n := calls[opnum]
			calls[opnum]++
			mu.Unlock()
			out = dcerpc.EncodeFault(ph.CallID, 0, dcerpc.FaultOpRangeError)
			if seq := stubs[opnum]; len(seq) > 0 && seq[min(n, len(seq)-1)] != nil {
				out = dcerpc.EncodeResponse(ph.CallID, 0, seq[min(n, len(seq)-1)], 4280)[0]
			}
		}
		f.reply(h, smb2.StatusSuccess, ioctlOut(out))
	}
}

func TestSAMR(t *testing.T) {
	builtin, _ := dcerpc.ParseSID("S-1-5-32")
	network, _ := dcerpc.ParseSID("S-1-5-2")
	opened := dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{4: 1}, 0)
	one := func(b []byte) [][]byte { return [][]byte{b} }
	users := []dcerpc.SamEntry{{RID: 1001, Name: "bob"}}
	full := map[uint16][][]byte{
		dcerpc.OpSamrConnect2:    one(opened),
		dcerpc.OpSamrCloseHandle: one(dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, 0)),
		dcerpc.OpSamrEnumerateDomainsInSamServer: {dcerpc.EncodeEnumResponse(1, []dcerpc.SamEntry{{Name: "SRV"}}, dcerpc.StatusMoreEntries),
			dcerpc.EncodeEnumResponse(2, []dcerpc.SamEntry{{RID: 1, Name: "Builtin"}}, 0)},
		dcerpc.OpSamrLookupDomainInSamServer:  one(dcerpc.EncodeSIDResponse(builtin, 0)),
		dcerpc.OpSamrOpenDomain:               one(opened),
		dcerpc.OpSamrQueryInformationDomain2:  one(dcerpc.EncodeDomainInfoResponse(&dcerpc.DomainInfo{Level: 5, Name: "SRV"}, 0)),
		dcerpc.OpSamrEnumerateUsersInDomain:   one(dcerpc.EncodeEnumResponse(1, users, 0)),
		dcerpc.OpSamrEnumerateGroupsInDomain:  one(dcerpc.EncodeEnumResponse(1, []dcerpc.SamEntry{{RID: 513, Name: "None"}}, 0)),
		dcerpc.OpSamrEnumerateAliasesInDomain: one(dcerpc.EncodeEnumResponse(1, []dcerpc.SamEntry{{RID: 545, Name: "Users"}}, 0)),
		dcerpc.OpSamrLookupNamesInDomain:      one(dcerpc.EncodeSamrLookupNamesResponse([]uint32{1001}, []uint32{dcerpc.SidTypeUser}, 0)),
		dcerpc.OpSamrLookupIdsInDomain:        one(dcerpc.EncodeLookupIdsResponse([]string{"bob"}, []uint32{dcerpc.SidTypeUser}, 0)),
		dcerpc.OpSamrGetAliasMembership:       one(dcerpc.EncodeULongsResponse([]uint32{545}, 0)),
		dcerpc.OpSamrOpenAlias:                one(opened),
		dcerpc.OpSamrOpenUser:                 one(opened),
		dcerpc.OpSamrGetMembersInAlias:        one(dcerpc.EncodeSIDsResponse([][]byte{network}, 0)),
		dcerpc.OpSamrQueryInformationUser2:    one(dcerpc.EncodeUserInfoResponse(&dcerpc.UserInfo{Level: 7, Name: "bob"}, 0)),
		dcerpc.OpSamrGetGroupsForUser:         one(dcerpc.EncodeGroupsResponse([]dcerpc.RIDAttr{{RID: 513, Attributes: 7}}, 0)),
	}
	// with returns the script answering as full but for op, which answers
	// seq in turn.
	with := func(op uint16, seq ...[]byte) script {
		m := maps.Clone(full)
		m[op] = seq
		return script{smb2.Ioctl: pages(m)}
	}
	ok := script{smb2.Ioctl: pages(full)}
	garbage := []byte{1}

	onSAMR := func(fn func(ctx context.Context, m *SAMR) (any, error)) func(context.Context, *Share) (any, error) {
		return func(ctx context.Context, sh *Share) (any, error) {
			m, err := sh.s.OpenSAMR(ctx)
			if err != nil {
				return nil, err
			}
			got, err := fn(ctx, m)
			if cerr := m.Close(ctx); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, err
			}
			return got, nil
		}
	}
	onDomain := func(fn func(ctx context.Context, d *SAMRDomain) (any, error)) func(context.Context, *Share) (any, error) {
		return onSAMR(func(ctx context.Context, m *SAMR) (any, error) {
			d, err := m.OpenDomain(ctx, "S-1-5-32")
			if err != nil {
				return nil, err
			}
			got, err := fn(ctx, d)
			if cerr := d.Close(ctx); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, err
			}
			return got, nil
		})
	}
	domains := onSAMR(func(ctx context.Context, m *SAMR) (any, error) { return m.Domains(ctx) })
	lookupDomain := onSAMR(func(ctx context.Context, m *SAMR) (any, error) { return m.LookupDomain(ctx, "Builtin") })
	openBadSID := onSAMR(func(ctx context.Context, m *SAMR) (any, error) { return m.OpenDomain(ctx, "nope") })
	info := onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) { return d.Info(ctx, 5) })
	enumUsers := onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) { return d.Users(ctx) })
	enumGroups := onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) { return d.Groups(ctx) })
	enumAliases := onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) { return d.Aliases(ctx) })
	lookupNames := func(names ...string) func(context.Context, *Share) (any, error) {
		return onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) {
			rids, types, err := d.LookupNames(ctx, names)
			if err != nil {
				return nil, err
			}
			return [][]uint32{rids, types}, nil
		})
	}
	lookupRIDs := func(rids ...uint32) func(context.Context, *Share) (any, error) {
		return onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) {
			names, types, err := d.LookupRIDs(ctx, rids)
			if err != nil {
				return nil, err
			}
			return []any{names, types}, nil
		})
	}
	membership := func(sids ...string) func(context.Context, *Share) (any, error) {
		return onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) { return d.AliasMembership(ctx, sids) })
	}
	aliasMembers := onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) { return d.AliasMembers(ctx, 545) })
	userInfo := onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) {
		u, err := d.UserInfo(ctx, 1001, 7)
		if err != nil {
			return nil, err
		}
		return u.Name, nil
	})
	userGroups := onDomain(func(ctx context.Context, d *SAMRDomain) (any, error) { return d.UserGroups(ctx, 1001) })

	runOps(t, []opCase{
		{name: "open refused", sc: script{smb2.Create: fail(smb2.StatusAccessDenied)}, run: domains, err: smb2.StatusAccessDenied},
		{name: "connect fault", sc: with(dcerpc.OpSamrConnect2, nil), run: domains, err: errMsg("samr connect")},
		{name: "connect denied", sc: with(dcerpc.OpSamrConnect2, dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, dcerpc.StatusAccessDenied)),
			run: domains, err: errMsg("status 0xc0000022")},
		{name: "close fault", sc: with(dcerpc.OpSamrCloseHandle, nil), run: domains, err: errMsg("fault")},
		{name: "close garbage", sc: with(dcerpc.OpSamrCloseHandle, garbage), run: domains, err: dcerpc.ErrMalformed},
		{name: "domains", sc: ok, run: domains, want: []string{"SRV", "Builtin"}},
		{name: "domains fault", sc: with(dcerpc.OpSamrEnumerateDomainsInSamServer, nil), run: domains, err: errMsg("fault")},
		{name: "domains garbage", sc: with(dcerpc.OpSamrEnumerateDomainsInSamServer, garbage), run: domains, err: dcerpc.ErrMalformed},
		{name: "domains more of nothing", sc: with(dcerpc.OpSamrEnumerateDomainsInSamServer,
			dcerpc.EncodeEnumResponse(0, nil, dcerpc.StatusMoreEntries)), run: domains, err: dcerpc.ErrMalformed},
		{name: "lookup domain", sc: ok, run: lookupDomain, want: "S-1-5-32"},
		{name: "lookup domain fault", sc: with(dcerpc.OpSamrLookupDomainInSamServer, nil), run: lookupDomain, err: errMsg("fault")},
		{name: "lookup domain garbage", sc: with(dcerpc.OpSamrLookupDomainInSamServer, garbage), run: lookupDomain, err: dcerpc.ErrMalformed},
		{name: "open domain bad sid", sc: ok, run: openBadSID, err: errMsg("invalid SID")},
		{name: "open domain fault", sc: with(dcerpc.OpSamrOpenDomain, nil), run: info, err: errMsg("fault")},
		{name: "open domain garbage", sc: with(dcerpc.OpSamrOpenDomain, garbage), run: info, err: dcerpc.ErrMalformed},
		{name: "domain info", sc: ok, run: info, want: &dcerpc.DomainInfo{Level: 5, Name: "SRV"}},
		{name: "domain info fault", sc: with(dcerpc.OpSamrQueryInformationDomain2, nil), run: info, err: errMsg("fault")},
		{name: "users", sc: ok, run: enumUsers, want: users},
		{name: "groups", sc: ok, run: enumGroups, want: []dcerpc.SamEntry{{RID: 513, Name: "None"}}},
		{name: "aliases", sc: ok, run: enumAliases, want: []dcerpc.SamEntry{{RID: 545, Name: "Users"}}},
		{name: "lookup names", sc: ok, run: lookupNames("bob"), want: [][]uint32{{1001}, {dcerpc.SidTypeUser}}},
		{name: "lookup names fault", sc: with(dcerpc.OpSamrLookupNamesInDomain, nil), run: lookupNames("bob"), err: errMsg("fault")},
		{name: "lookup names garbage", sc: with(dcerpc.OpSamrLookupNamesInDomain, garbage), run: lookupNames("bob"), err: dcerpc.ErrMalformed},
		{name: "lookup names short answer", sc: ok, run: lookupNames("bob", "amy"), err: dcerpc.ErrMalformed},
		{name: "lookup rids", sc: ok, run: lookupRIDs(1001), want: []any{[]string{"bob"}, []uint32{dcerpc.SidTypeUser}}},
		{name: "lookup rids fault", sc: with(dcerpc.OpSamrLookupIdsInDomain, nil), run: lookupRIDs(1001), err: errMsg("fault")},
		{name: "lookup rids garbage", sc: with(dcerpc.OpSamrLookupIdsInDomain, garbage), run: lookupRIDs(1001), err: dcerpc.ErrMalformed},
		{name: "lookup rids short answer", sc: ok, run: lookupRIDs(1001, 1002), err: dcerpc.ErrMalformed},
		{name: "alias membership", sc: ok, run: membership("S-1-5-2"), want: []uint32{545}},
		{name: "alias membership bad sid", sc: ok, run: membership("nope"), err: errMsg("invalid SID")},
		{name: "alias membership fault", sc: with(dcerpc.OpSamrGetAliasMembership, nil), run: membership("S-1-5-2"), err: errMsg("fault")},
		{name: "alias members", sc: ok, run: aliasMembers, want: []string{"S-1-5-2"}},
		{name: "alias members fault", sc: with(dcerpc.OpSamrGetMembersInAlias, nil), run: aliasMembers, err: errMsg("fault")},
		{name: "alias members garbage", sc: with(dcerpc.OpSamrGetMembersInAlias, garbage), run: aliasMembers, err: dcerpc.ErrMalformed},
		{name: "open alias fault", sc: with(dcerpc.OpSamrOpenAlias, nil), run: aliasMembers, err: errMsg("fault")},
		{name: "open alias garbage", sc: with(dcerpc.OpSamrOpenAlias, garbage), run: aliasMembers, err: dcerpc.ErrMalformed},
		{name: "account close fault", sc: with(dcerpc.OpSamrCloseHandle, nil), run: aliasMembers, err: errMsg("fault")},
		{name: "user info", sc: ok, run: userInfo, want: "bob"},
		{name: "user info fault", sc: with(dcerpc.OpSamrQueryInformationUser2, nil), run: userInfo, err: errMsg("fault")},
		{name: "user groups", sc: ok, run: userGroups, want: []dcerpc.RIDAttr{{RID: 513, Attributes: 7}}},
		{name: "user groups fault", sc: with(dcerpc.OpSamrGetGroupsForUser, nil), run: userGroups, err: errMsg("fault")},
	}, pipeShare)
}
