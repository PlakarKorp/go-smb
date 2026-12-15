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
	"io/fs"
	"testing"

	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/smb2"
)

func bindAck(result uint16) []byte {
	return dcerpc.EncodeBindAck(dcerpc.PTypeBindAck, 1, 1, "", []dcerpc.BindResult{{Result: result}})
}

// rpc answers binds with bind and requests with call, on the pipe.
func rpc(bind, call []byte) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		req, err := smb2.DecodeIoctlRequest(msg)
		if err != nil || req.CtlCode != smb2.FSCTLPipeTransceive {
			f.reply(h, smb2.StatusNotSupported, nil)
			return
		}
		out := call
		if ph, _, err := dcerpc.ParseHeader(req.Input); err == nil && ph.Type == dcerpc.PTypeBind {
			out = bind
		}
		f.reply(h, smb2.StatusSuccess, ioctlOut(out))
	}
}

// truncated cuts a PDU to n bytes and fixes its fragment length.
func truncated(pdu []byte, n int) []byte {
	b := append([]byte(nil), pdu[:n]...)
	le.PutUint16(b[8:], uint16(n))
	return b
}

func pipeShare(t *testing.T, sc script) *Share {
	if sc[smb2.TreeConnect] == nil {
		sc[smb2.TreeConnect] = ok(treeResp(smb2.ShareTypePipe, 0))
	}
	return fakeShare(t, sc)
}

func TestPipe(t *testing.T) {
	stub := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	frags := dcerpc.EncodeResponse(2, 0, stub, 40)
	var joined []byte
	for _, f := range frags {
		joined = append(joined, f...)
	}
	call := func(ctx context.Context, sh *Share) (any, error) {
		p, err := sh.s.OpenPipe(ctx, "srvsvc", dcerpc.SRVSVC)
		if err != nil {
			return nil, err
		}
		defer p.Close(ctx)
		out, err := p.Call(ctx, 0, nil)
		if err != nil {
			return nil, err
		}
		return string(out), nil
	}
	fault := dcerpc.EncodeFault(2, 0, dcerpc.FaultAccessDenied)
	ok0 := bindAck(0)
	denied := fail(smb2.StatusAccessDenied)

	runOps(t, []opCase{
		{name: "IPC$ refused", sc: script{smb2.TreeConnect: trees(denied)}, err: smb2.StatusAccessDenied, run: listShares},
		{name: "IPC$ refused for share info", sc: script{smb2.TreeConnect: trees(denied)}, err: smb2.StatusAccessDenied, run: shareInfo},
		{name: "IPC$ refused for server info", sc: script{smb2.TreeConnect: trees(denied)}, err: smb2.StatusAccessDenied, run: serverInfo},
		{name: "no such pipe", sc: script{smb2.Create: fail(smb2.StatusObjectNameNotFound)}, err: fs.ErrNotExist, run: call},
		{name: "bind refused", sc: script{smb2.Ioctl: denied}, err: smb2.StatusAccessDenied, run: call},
		{name: "bind answered by a fault", sc: script{smb2.Ioctl: rpc(fault, nil)}, err: dcerpc.ErrMalformed, run: call},
		{name: "bind rejected", sc: script{smb2.Ioctl: rpc(bindAck(2), nil)}, err: errMsg("rejected"), run: call},
		{name: "call refused", err: smb2.StatusAccessDenied, run: serverInfo, sc: script{
			smb2.Ioctl: seq(rpc(ok0, nil), denied)}},
		{name: "call answered with garbage", sc: script{smb2.Ioctl: rpc(ok0, []byte{1, 2, 3})}, err: dcerpc.ErrMalformed, run: shareInfo},
		{name: "fault", sc: script{smb2.Ioctl: rpc(ok0, fault)}, want: uint32(dcerpc.FaultAccessDenied),
			run: func(ctx context.Context, sh *Share) (any, error) {
				var fe *dcerpc.FaultError
				if _, err := listShares(ctx, sh); !errors.As(err, &fe) {
					return nil, err
				}
				return fe.Status, nil
			}},
		{name: "short fault", sc: script{smb2.Ioctl: rpc(ok0, truncated(fault, 20))}, err: dcerpc.ErrMalformed, run: call},
		{name: "unexpected PDU", sc: script{smb2.Ioctl: rpc(ok0, ok0)}, err: dcerpc.ErrMalformed, run: call},
		{name: "short response", sc: script{smb2.Ioctl: rpc(ok0, truncated(frags[0], 20))}, err: dcerpc.ErrMalformed, run: call},
		{name: "fragments in one reply", sc: script{smb2.Ioctl: rpc(ok0, joined)}, want: string(stub), run: call},
		{name: "fragments read from the pipe", want: string(stub), run: call, sc: script{
			smb2.Ioctl: rpc(ok0, frags[0]), smb2.Read: ok(readResp(string(joined[len(frags[0]):])))}},
		{name: "fragment read refused", err: smb2.StatusAccessDenied, run: call, sc: script{
			smb2.Ioctl: rpc(ok0, frags[0]), smb2.Read: denied}},
	}, pipeShare)
}

func listShares(ctx context.Context, sh *Share) (any, error) { return only2(sh.s.ListShares(ctx)) }

func shareInfo(ctx context.Context, sh *Share) (any, error) {
	return only2(sh.s.ShareInfo(ctx, "data"))
}

func serverInfo(ctx context.Context, sh *Share) (any, error) { return only2(sh.s.ServerInfo(ctx)) }

// lsa answers binds and, by opnum, requests with stubs; an opnum without
// a stub gets an op range fault.
func lsa(stubs map[uint16][]byte) responder {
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
			out = dcerpc.EncodeFault(ph.CallID, 0, dcerpc.FaultOpRangeError)
			if stub, ok := stubs[opnum]; ok {
				out = dcerpc.EncodeResponse(ph.CallID, 0, stub, 4280)[0]
			}
		}
		f.reply(h, smb2.StatusSuccess, ioctlOut(out))
	}
}

func TestLSA(t *testing.T) {
	everyone, _ := dcerpc.ParseSID("S-1-1-0")
	world, _ := dcerpc.ParseSID("S-1-1")
	h := dcerpc.PolicyHandle{4: 1}
	opened := dcerpc.EncodeHandleResponse(h, 0)
	domains := []dcerpc.TrustInfo{{Name: "", SID: world}}
	names := dcerpc.EncodeLookupNamesResponse(dcerpc.OpLsarLookupNames3, domains, []dcerpc.Translation{
		{Type: dcerpc.SidTypeWellKnownGroup, SID: everyone, DomainIndex: 0}, {Type: dcerpc.SidTypeUnknown, DomainIndex: -1}})
	sids := dcerpc.EncodeLookupSidsResponse(dcerpc.OpLsarLookupSids2, domains, []dcerpc.Translation{
		{Type: dcerpc.SidTypeWellKnownGroup, Name: "Everyone", DomainIndex: 0}})
	full := map[uint16][]byte{
		dcerpc.OpLsarOpenPolicy2:             opened,
		dcerpc.OpLsarClose:                   dcerpc.EncodeHandleResponse(dcerpc.PolicyHandle{}, 0),
		dcerpc.OpLsarQueryInformationPolicy2: dcerpc.EncodeQueryInfoPolicyResponse(&dcerpc.PolicyInfo{Class: 3, Name: "WG"}, 0),
		dcerpc.OpLsarLookupNames3:            names,
		dcerpc.OpLsarLookupSids2:             sids,
	}
	without := func(op uint16, stub []byte) map[uint16][]byte {
		m := map[uint16][]byte{}
		for k, v := range full {
			m[k] = v
		}
		if stub == nil {
			delete(m, op)
		} else {
			m[op] = stub
		}
		return m
	}
	onLSA := func(fn func(ctx context.Context, l *LSA) (any, error)) func(context.Context, *Share) (any, error) {
		return func(ctx context.Context, sh *Share) (any, error) {
			l, err := sh.s.OpenLSA(ctx)
			if err != nil {
				return nil, err
			}
			got, err := fn(ctx, l)
			if cerr := l.Close(ctx); err == nil && cerr != nil {
				return nil, cerr
			}
			return got, err
		}
	}
	query := onLSA(func(ctx context.Context, l *LSA) (any, error) {
		info, err := l.QueryInfo(ctx, 3)
		if err != nil {
			return nil, err
		}
		return info.Name, nil
	})
	lookupNames := onLSA(func(ctx context.Context, l *LSA) (any, error) {
		a, err := l.LookupNames(ctx, []string{"Everyone", `X\y`})
		if err != nil {
			return nil, err
		}
		return a, nil
	})
	lookupSIDs := func(sids ...string) func(context.Context, *Share) (any, error) {
		return onLSA(func(ctx context.Context, l *LSA) (any, error) {
			a, err := l.LookupSIDs(ctx, sids)
			if err != nil {
				return nil, err
			}
			return a, nil
		})
	}
	runOps(t, []opCase{
		{name: "query info", sc: script{smb2.Ioctl: lsa(full)}, run: query, want: "WG"},
		{name: "query info fault", sc: script{smb2.Ioctl: lsa(without(dcerpc.OpLsarQueryInformationPolicy2, nil))}, run: query,
			err: errMsg("fault")},
		{name: "open refused", sc: script{smb2.Create: fail(smb2.StatusAccessDenied)}, run: query, err: smb2.StatusAccessDenied},
		{name: "open policy fault", sc: script{smb2.Ioctl: lsa(nil)}, run: query, err: errMsg("open policy")},
		{name: "open policy status", sc: script{smb2.Ioctl: lsa(without(dcerpc.OpLsarOpenPolicy2, dcerpc.EncodeHandleResponse(h, 0xc0000022)))},
			run: query, err: errMsg("status 0xc0000022")},
		{name: "close fault", sc: script{smb2.Ioctl: lsa(without(dcerpc.OpLsarClose, nil))}, run: query, err: errMsg("fault")},
		{name: "lookup names", sc: script{smb2.Ioctl: lsa(full)}, run: lookupNames, want: []Account{
			{Name: "Everyone", SID: "S-1-1-0", Type: dcerpc.SidTypeWellKnownGroup}, {Name: "y", Type: dcerpc.SidTypeUnknown}}},
		{name: "lookup names fault", sc: script{smb2.Ioctl: lsa(without(dcerpc.OpLsarLookupNames3, nil))}, run: lookupNames, err: errMsg("fault")},
		{name: "lookup names garbage", sc: script{smb2.Ioctl: lsa(without(dcerpc.OpLsarLookupNames3, []byte{1}))}, run: lookupNames,
			err: dcerpc.ErrMalformed},
		{name: "lookup names short answer", sc: script{smb2.Ioctl: lsa(without(dcerpc.OpLsarLookupNames3,
			dcerpc.EncodeLookupNamesResponse(dcerpc.OpLsarLookupNames3, nil, nil)))}, run: lookupNames, err: dcerpc.ErrMalformed},
		{name: "lookup sids", sc: script{smb2.Ioctl: lsa(full)}, run: lookupSIDs("S-1-1-0"), want: []Account{
			{Name: "Everyone", SID: "S-1-1-0", Type: dcerpc.SidTypeWellKnownGroup}}},
		{name: "lookup bad sid", sc: script{smb2.Ioctl: lsa(full)}, run: lookupSIDs("nope"), err: errMsg("invalid SID")},
		{name: "lookup sids fault", sc: script{smb2.Ioctl: lsa(without(dcerpc.OpLsarLookupSids2, nil))}, run: lookupSIDs("S-1-1-0"), err: errMsg("fault")},
		{name: "lookup sids garbage", sc: script{smb2.Ioctl: lsa(without(dcerpc.OpLsarLookupSids2, []byte{1}))}, run: lookupSIDs("S-1-1-0"),
			err: dcerpc.ErrMalformed},
		{name: "lookup sids short answer", sc: script{smb2.Ioctl: lsa(full)}, run: lookupSIDs("S-1-1-0", "S-1-5"), err: dcerpc.ErrMalformed},
	}, pipeShare)

	userName := func(ctx context.Context, sh *Share) (any, error) {
		u, d, err := sh.s.UserName(ctx)
		if err != nil {
			return nil, err
		}
		return u + `\` + d, nil
	}
	role := func(ctx context.Context, sh *Share) (any, error) {
		info, err := sh.s.DomainRole(ctx)
		if err != nil {
			return nil, err
		}
		return info.Domain, nil
	}
	runOps(t, []opCase{
		{name: "user name", run: userName, want: `alice\SRV`, sc: script{smb2.Ioctl: lsa(map[uint16][]byte{
			dcerpc.OpLsarGetUserName: dcerpc.EncodeGetUserNameResponse("alice", "SRV", true)})}},
		{name: "user name fault", sc: script{smb2.Ioctl: lsa(nil)}, run: userName, err: errMsg("fault")},
		{name: "user name refused", sc: script{smb2.Create: fail(smb2.StatusAccessDenied)}, run: userName, err: smb2.StatusAccessDenied},
		{name: "domain role", run: role, want: "WG", sc: script{smb2.Ioctl: lsa(map[uint16][]byte{
			dcerpc.OpDsRolerGetPrimaryDomainInformation: dcerpc.EncodeDsRoleResponse(&dcerpc.DsRoleInfo{Level: 1, Domain: "WG"}, 0)})}},
		{name: "domain role fault", sc: script{smb2.Ioctl: lsa(nil)}, run: role, err: errMsg("fault")},
		{name: "domain role refused", sc: script{smb2.Create: fail(smb2.StatusAccessDenied)}, run: role, err: smb2.StatusAccessDenied},
	}, pipeShare)
}
