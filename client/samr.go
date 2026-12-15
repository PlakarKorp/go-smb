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
	"errors"
	"fmt"

	"github.com/PlakarKorp/go-smb/dcerpc"
)

// enumPage is the preferred maximum length of one enumeration call.
const enumPage = 0x10000

// SAMR is a samr binding holding a server handle.
type SAMR struct {
	p *Pipe
	h dcerpc.PolicyHandle
}

// SAMRDomain is a domain opened on a SAMR binding.
type SAMRDomain struct {
	p *Pipe
	h dcerpc.PolicyHandle
}

// OpenSAMR opens the samr pipe and a server handle with SamrConnect2.
func (s *Session) OpenSAMR(ctx context.Context) (*SAMR, error) {
	p, err := s.OpenPipe(ctx, "samr", dcerpc.SAMR)
	if err != nil {
		return nil, err
	}
	out, err := p.Call(ctx, dcerpc.OpSamrConnect2, dcerpc.EncodeSamrConnectRequest(dcerpc.OpSamrConnect2, `\\`+s.c.serverName, maximumAllowed))
	if err == nil {
		var h dcerpc.PolicyHandle
		if h, err = dcerpc.ParseHandleResponse(out); err == nil {
			return &SAMR{p: p, h: h}, nil
		}
	}
	p.Close(ctx)
	return nil, fmt.Errorf("samr connect: %w", err)
}

func closeHandle(ctx context.Context, p *Pipe, h dcerpc.PolicyHandle) error {
	out, err := p.Call(ctx, dcerpc.OpSamrCloseHandle, dcerpc.EncodeCloseRequest(h))
	if err != nil {
		return err
	}
	_, err = dcerpc.ParseHandleResponse(out)
	return err
}

// Close closes the server handle and the pipe.
func (m *SAMR) Close(ctx context.Context) error {
	err := closeHandle(ctx, m.p, m.h)
	m.p.Close(ctx)
	return err
}

// enumerate runs an enumeration call until the server has nothing left.
func enumerate(ctx context.Context, p *Pipe, opnum uint16, h dcerpc.PolicyHandle) ([]dcerpc.SamEntry, error) {
	var all []dcerpc.SamEntry
	resume := uint32(0)
	for {
		out, err := p.Call(ctx, opnum, dcerpc.EncodeEnumRequest(opnum, h, resume, enumPage))
		if err != nil {
			return nil, err
		}
		entries, next, more, err := dcerpc.ParseEnumResponse(out)
		if err != nil {
			return nil, err
		}
		all = append(all, entries...)
		if !more {
			return all, nil
		}
		if len(entries) == 0 {
			return nil, dcerpc.ErrMalformed
		}
		resume = next
	}
}

// Domains lists the domains of the server: its own and Builtin.
func (m *SAMR) Domains(ctx context.Context) ([]string, error) {
	entries, err := enumerate(ctx, m.p, dcerpc.OpSamrEnumerateDomainsInSamServer, m.h)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name
	}
	return names, nil
}

// LookupDomain returns the SID of a domain of the server.
func (m *SAMR) LookupDomain(ctx context.Context, name string) (string, error) {
	out, err := m.p.Call(ctx, dcerpc.OpSamrLookupDomainInSamServer, dcerpc.EncodeLookupDomainRequest(m.h, name))
	if err != nil {
		return "", err
	}
	sid, err := dcerpc.ParseSIDResponse(out)
	if err != nil {
		return "", err
	}
	return dcerpc.SIDString(sid), nil
}

// OpenDomain opens the domain of the given SID.
func (m *SAMR) OpenDomain(ctx context.Context, sid string) (*SAMRDomain, error) {
	bin, err := dcerpc.ParseSID(sid)
	if err != nil {
		return nil, err
	}
	out, err := m.p.Call(ctx, dcerpc.OpSamrOpenDomain, dcerpc.EncodeOpenDomainRequest(m.h, maximumAllowed, bin))
	if err != nil {
		return nil, err
	}
	h, err := dcerpc.ParseHandleResponse(out)
	if err != nil {
		return nil, err
	}
	return &SAMRDomain{p: m.p, h: h}, nil
}

// Close closes the domain handle.
func (d *SAMRDomain) Close(ctx context.Context) error { return closeHandle(ctx, d.p, d.h) }

// Info returns one level of the domain's information with
// SamrQueryInformationDomain2.
func (d *SAMRDomain) Info(ctx context.Context, level uint16) (*dcerpc.DomainInfo, error) {
	out, err := d.p.Call(ctx, dcerpc.OpSamrQueryInformationDomain2, dcerpc.EncodeQueryInfoPolicyRequest(d.h, level))
	if err != nil {
		return nil, err
	}
	return dcerpc.ParseDomainInfoResponse(out)
}

// Users lists the domain's users.
func (d *SAMRDomain) Users(ctx context.Context) ([]dcerpc.SamEntry, error) {
	return enumerate(ctx, d.p, dcerpc.OpSamrEnumerateUsersInDomain, d.h)
}

// Groups lists the domain's groups.
func (d *SAMRDomain) Groups(ctx context.Context) ([]dcerpc.SamEntry, error) {
	return enumerate(ctx, d.p, dcerpc.OpSamrEnumerateGroupsInDomain, d.h)
}

// Aliases lists the domain's aliases.
func (d *SAMRDomain) Aliases(ctx context.Context) ([]dcerpc.SamEntry, error) {
	return enumerate(ctx, d.p, dcerpc.OpSamrEnumerateAliasesInDomain, d.h)
}

// LookupNames returns the RID and SID_NAME_USE of each name, 0 and
// dcerpc.SidTypeUnknown for one the domain does not hold.
func (d *SAMRDomain) LookupNames(ctx context.Context, names []string) (rids, types []uint32, err error) {
	out, err := d.p.Call(ctx, dcerpc.OpSamrLookupNamesInDomain, dcerpc.EncodeSamrLookupNamesRequest(d.h, names))
	if err != nil {
		return nil, nil, err
	}
	if rids, types, err = dcerpc.ParseSamrLookupNamesResponse(out); err != nil {
		return nil, nil, err
	}
	if len(rids) != len(names) {
		return nil, nil, dcerpc.ErrMalformed
	}
	return rids, types, nil
}

// LookupRIDs returns the name and SID_NAME_USE of each RID, "" and
// dcerpc.SidTypeUnknown for one the domain does not hold.
func (d *SAMRDomain) LookupRIDs(ctx context.Context, rids []uint32) (names []string, types []uint32, err error) {
	out, err := d.p.Call(ctx, dcerpc.OpSamrLookupIdsInDomain, dcerpc.EncodeLookupIdsRequest(d.h, rids))
	if err != nil {
		return nil, nil, err
	}
	if names, types, err = dcerpc.ParseLookupIdsResponse(out); err != nil {
		return nil, nil, err
	}
	if len(names) != len(rids) {
		return nil, nil, dcerpc.ErrMalformed
	}
	return names, types, nil
}

// AliasMembership returns the RIDs of the domain's aliases holding any of
// the SIDs.
func (d *SAMRDomain) AliasMembership(ctx context.Context, sids []string) ([]uint32, error) {
	bin := make([][]byte, len(sids))
	for i, s := range sids {
		b, err := dcerpc.ParseSID(s)
		if err != nil {
			return nil, err
		}
		bin[i] = b
	}
	out, err := d.p.Call(ctx, dcerpc.OpSamrGetAliasMembership, dcerpc.EncodeAliasMembershipRequest(d.h, bin))
	if err != nil {
		return nil, err
	}
	return dcerpc.ParseULongsResponse(out)
}

// open opens the account of a RID with SamrOpenUser, SamrOpenGroup or
// SamrOpenAlias, runs fn on its handle and closes it.
func (d *SAMRDomain) open(ctx context.Context, opnum uint16, rid uint32, fn func(h dcerpc.PolicyHandle) error) error {
	out, err := d.p.Call(ctx, opnum, dcerpc.EncodeSamrOpenRequest(opnum, d.h, maximumAllowed, rid))
	if err != nil {
		return err
	}
	h, err := dcerpc.ParseHandleResponse(out)
	if err != nil {
		return err
	}
	return errors.Join(fn(h), closeHandle(ctx, d.p, h))
}

// AliasMembers returns the SIDs of the members of an alias.
func (d *SAMRDomain) AliasMembers(ctx context.Context, rid uint32) ([]string, error) {
	var sids []string
	err := d.open(ctx, dcerpc.OpSamrOpenAlias, rid, func(h dcerpc.PolicyHandle) error {
		out, err := d.p.Call(ctx, dcerpc.OpSamrGetMembersInAlias, dcerpc.EncodeCloseRequest(h))
		if err != nil {
			return err
		}
		bin, err := dcerpc.ParseSIDsResponse(out)
		for _, b := range bin {
			sids = append(sids, dcerpc.SIDString(b))
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return sids, nil
}

// UserInfo returns one level of a user's information with
// SamrQueryInformationUser2.
func (d *SAMRDomain) UserInfo(ctx context.Context, rid uint32, level uint16) (*dcerpc.UserInfo, error) {
	var info *dcerpc.UserInfo
	err := d.open(ctx, dcerpc.OpSamrOpenUser, rid, func(h dcerpc.PolicyHandle) error {
		out, err := d.p.Call(ctx, dcerpc.OpSamrQueryInformationUser2, dcerpc.EncodeQueryInfoPolicyRequest(h, level))
		if err != nil {
			return err
		}
		info, err = dcerpc.ParseUserInfoResponse(out)
		return err
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

// UserGroups returns the groups of the domain a user belongs to.
func (d *SAMRDomain) UserGroups(ctx context.Context, rid uint32) ([]dcerpc.RIDAttr, error) {
	var groups []dcerpc.RIDAttr
	err := d.open(ctx, dcerpc.OpSamrOpenUser, rid, func(h dcerpc.PolicyHandle) error {
		out, err := d.p.Call(ctx, dcerpc.OpSamrGetGroupsForUser, dcerpc.EncodeCloseRequest(h))
		if err != nil {
			return err
		}
		groups, err = dcerpc.ParseGroupsResponse(out)
		return err
	})
	if err != nil {
		return nil, err
	}
	return groups, nil
}
