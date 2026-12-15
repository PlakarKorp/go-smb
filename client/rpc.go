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
	"fmt"
	"strings"

	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/smb2"
)

// Pipe is a DCE/RPC binding over a named pipe of IPC$.
type Pipe struct {
	ipc    *Share
	f      *File
	callID uint32
}

// OpenPipe opens \PIPE\name on IPC$ and binds to the interface.
func (s *Session) OpenPipe(ctx context.Context, name string, iface dcerpc.SyntaxID) (*Pipe, error) {
	ipc, err := s.mountIPC(ctx)
	if err != nil {
		return nil, err
	}
	f, err := ipc.Create(ctx, name, &OpenOptions{DesiredAccess: smb2.FileReadData | smb2.FileWriteData | smb2.FileReadAttributes,
		CreateDisposition: smb2.FileOpen, ShareAccess: smb2.FileShareRead | smb2.FileShareWrite})
	if err != nil {
		_ = ipc.Umount(ctx) // the pipe is the error worth reporting
		return nil, err
	}
	p := &Pipe{ipc: ipc, f: f, callID: 1}
	bind := (&dcerpc.Bind{CallID: p.callID, Abstract: iface, Transfer: []dcerpc.SyntaxID{dcerpc.NDR20}}).Encode(dcerpc.PTypeBind)
	resp, err := f.Transact(ctx, bind)
	if err != nil {
		p.Close(ctx)
		return nil, err
	}
	h, body, err := dcerpc.ParseHeader(resp)
	if err != nil || h.Type != dcerpc.PTypeBindAck {
		p.Close(ctx)
		return nil, fmt.Errorf("bind %s: %w", name, dcerpc.ErrMalformed)
	}
	res, err := dcerpc.ParseBindAck(body)
	if err != nil || len(res) == 0 || res[0].Result != 0 {
		p.Close(ctx)
		return nil, fmt.Errorf("bind %s: rejected", name)
	}
	return p, nil
}

// Call runs one RPC and returns the response stub, reassembling fragments.
func (p *Pipe) Call(ctx context.Context, opnum uint16, stub []byte) ([]byte, error) {
	p.callID++
	resp, err := p.f.Transact(ctx, dcerpc.EncodeRequest(p.callID, 0, opnum, stub))
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		h, body, err := dcerpc.ParseHeader(resp)
		if err != nil {
			return nil, err
		}
		switch h.Type {
		case dcerpc.PTypeFault:
			if len(body) < 12 {
				return nil, dcerpc.ErrMalformed
			}
			return nil, &dcerpc.FaultError{Status: le.Uint32(body[8:])}
		case dcerpc.PTypeResponse:
		default:
			return nil, dcerpc.ErrMalformed
		}
		s, err := dcerpc.ParseResponse(body)
		if err != nil {
			return nil, err
		}
		out = append(out, s...)
		if h.Flags&dcerpc.FlagLastFrag != 0 {
			return out, nil
		}
		resp = resp[dcerpc.FragLength(resp):]
		if len(resp) == 0 {
			buf := make([]byte, 4280)
			n, err := p.f.ReadAtContext(ctx, buf, 0)
			if err != nil && n == 0 {
				return nil, err
			}
			resp = buf[:n]
		}
	}
}

// Close closes the pipe and its IPC$ tree.
func (p *Pipe) Close(ctx context.Context) {
	_ = p.f.CloseContext(ctx) // nothing was written that could be lost
	_ = p.ipc.Umount(ctx)
}

// ListShares enumerates the server's shares with srvsvc NetrShareEnum.
func (s *Session) ListShares(ctx context.Context) ([]dcerpc.ShareInfo, error) {
	p, err := s.OpenPipe(ctx, "srvsvc", dcerpc.SRVSVC)
	if err != nil {
		return nil, err
	}
	defer p.Close(ctx)
	out, err := p.Call(ctx, dcerpc.OpNetrShareEnum, dcerpc.EncodeShareEnumRequest(`\\`+s.c.serverName))
	if err != nil {
		return nil, err
	}
	return dcerpc.ParseShareEnumResponse(out)
}

// ShareInfo returns one share's description with srvsvc NetrShareGetInfo.
func (s *Session) ShareInfo(ctx context.Context, name string) (*dcerpc.ShareInfo, error) {
	p, err := s.OpenPipe(ctx, "srvsvc", dcerpc.SRVSVC)
	if err != nil {
		return nil, err
	}
	defer p.Close(ctx)
	out, err := p.Call(ctx, dcerpc.OpNetrShareGetInfo, dcerpc.EncodeShareGetInfoRequest(`\\`+s.c.serverName, name, 1))
	if err != nil {
		return nil, err
	}
	return dcerpc.ParseShareGetInfoResponse(out)
}

// ServerInfo returns the server's description with srvsvc NetrServerGetInfo.
func (s *Session) ServerInfo(ctx context.Context) (*dcerpc.ServerInfo, error) {
	p, err := s.OpenPipe(ctx, "srvsvc", dcerpc.SRVSVC)
	if err != nil {
		return nil, err
	}
	defer p.Close(ctx)
	out, err := p.Call(ctx, dcerpc.OpNetrServerGetInfo, dcerpc.EncodeServerGetInfoRequest(`\\`+s.c.serverName))
	if err != nil {
		return nil, err
	}
	return dcerpc.ParseServerGetInfoResponse(out)
}

// maximumAllowed asks LsarOpenPolicy2 for whatever access is granted.
const maximumAllowed = 0x02000000

// Account is a name or SID an LSA lookup resolved, SID in its string form;
// Type is dcerpc.SidTypeUnknown for one the server could not map.
type Account struct {
	Name, Domain, SID string
	Type              uint16
}

// LSA is an lsarpc binding holding a policy handle.
type LSA struct {
	p *Pipe
	h dcerpc.PolicyHandle
}

// OpenLSA opens the lsarpc pipe and a policy handle with LsarOpenPolicy2.
func (s *Session) OpenLSA(ctx context.Context) (*LSA, error) {
	p, err := s.OpenPipe(ctx, "lsarpc", dcerpc.LSARPC)
	if err != nil {
		return nil, err
	}
	out, err := p.Call(ctx, dcerpc.OpLsarOpenPolicy2, dcerpc.EncodeOpenPolicy2Request(`\\`+s.c.serverName, maximumAllowed))
	if err == nil {
		var h dcerpc.PolicyHandle
		if h, err = dcerpc.ParseHandleResponse(out); err == nil {
			return &LSA{p: p, h: h}, nil
		}
	}
	p.Close(ctx)
	return nil, fmt.Errorf("lsarpc open policy: %w", err)
}

// Close closes the policy handle and the pipe.
func (l *LSA) Close(ctx context.Context) error {
	out, err := l.p.Call(ctx, dcerpc.OpLsarClose, dcerpc.EncodeCloseRequest(l.h))
	l.p.Close(ctx)
	if err != nil {
		return err
	}
	_, err = dcerpc.ParseHandleResponse(out)
	return err
}

// QueryInfo returns one of the domain classes of the server's policy with
// LsarQueryInformationPolicy2.
func (l *LSA) QueryInfo(ctx context.Context, class uint16) (*dcerpc.PolicyInfo, error) {
	out, err := l.p.Call(ctx, dcerpc.OpLsarQueryInformationPolicy2, dcerpc.EncodeQueryInfoPolicyRequest(l.h, class))
	if err != nil {
		return nil, err
	}
	return dcerpc.ParseQueryInfoPolicyResponse(out)
}

func domainName(ds []dcerpc.TrustInfo, i int32) string {
	if i < 0 || int(i) >= len(ds) {
		return ""
	}
	return ds[i].Name
}

// LookupNames resolves "name" or "DOMAIN\name" with LsarLookupNames3.
func (l *LSA) LookupNames(ctx context.Context, names []string) ([]Account, error) {
	out, err := l.p.Call(ctx, dcerpc.OpLsarLookupNames3, dcerpc.EncodeLookupNamesRequest(dcerpc.OpLsarLookupNames3, l.h, names))
	if err != nil {
		return nil, err
	}
	ds, items, err := dcerpc.ParseLookupNamesResponse(dcerpc.OpLsarLookupNames3, out)
	if err != nil {
		return nil, err
	}
	if len(items) != len(names) {
		return nil, dcerpc.ErrMalformed
	}
	accts := make([]Account, len(names))
	for i, t := range items {
		name := names[i]
		if _, n, ok := strings.Cut(name, `\`); ok {
			name = n
		}
		accts[i] = Account{Name: name, Domain: domainName(ds, t.DomainIndex), SID: dcerpc.SIDString(t.SID), Type: t.Type}
	}
	return accts, nil
}

// LookupSIDs names SIDs given in their string form with LsarLookupSids2.
func (l *LSA) LookupSIDs(ctx context.Context, sids []string) ([]Account, error) {
	bin := make([][]byte, len(sids))
	for i, s := range sids {
		b, err := dcerpc.ParseSID(s)
		if err != nil {
			return nil, err
		}
		bin[i] = b
	}
	out, err := l.p.Call(ctx, dcerpc.OpLsarLookupSids2, dcerpc.EncodeLookupSidsRequest(dcerpc.OpLsarLookupSids2, l.h, bin))
	if err != nil {
		return nil, err
	}
	ds, items, err := dcerpc.ParseLookupSidsResponse(dcerpc.OpLsarLookupSids2, out)
	if err != nil {
		return nil, err
	}
	if len(items) != len(sids) {
		return nil, dcerpc.ErrMalformed
	}
	accts := make([]Account, len(sids))
	for i, t := range items {
		accts[i] = Account{Name: t.Name, Domain: domainName(ds, t.DomainIndex), SID: dcerpc.SIDString(bin[i]), Type: t.Type}
	}
	return accts, nil
}

// UserName returns the account the session runs as and its domain, with
// lsarpc LsarGetUserName.
func (s *Session) UserName(ctx context.Context) (user, domain string, err error) {
	p, err := s.OpenPipe(ctx, "lsarpc", dcerpc.LSARPC)
	if err != nil {
		return "", "", err
	}
	defer p.Close(ctx)
	out, err := p.Call(ctx, dcerpc.OpLsarGetUserName, dcerpc.EncodeGetUserNameRequest(`\\`+s.c.serverName, true))
	if err != nil {
		return "", "", err
	}
	return dcerpc.ParseGetUserNameResponse(out)
}

// DomainRole returns the server's role and domain with dssetup
// DsRolerGetPrimaryDomainInformation.
func (s *Session) DomainRole(ctx context.Context) (*dcerpc.DsRoleInfo, error) {
	p, err := s.OpenPipe(ctx, "lsarpc", dcerpc.DSSETUP)
	if err != nil {
		return nil, err
	}
	defer p.Close(ctx)
	out, err := p.Call(ctx, dcerpc.OpDsRolerGetPrimaryDomainInformation, dcerpc.EncodeDsRoleRequest(dcerpc.DsRolePrimaryDomainInfoBasic))
	if err != nil {
		return nil, err
	}
	return dcerpc.ParseDsRoleResponse(out)
}
