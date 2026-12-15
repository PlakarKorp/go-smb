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
	"strings"
	"testing"

	"github.com/PlakarKorp/go-smb/smb2"
)

// trees answers IPC$ with ipc and any other share with the default.
func trees(ipc responder) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		if req, err := smb2.DecodeTreeConnectRequest(msg); err == nil && strings.HasSuffix(req.Path, `\IPC$`) {
			ipc(f, h, msg)
			return
		}
		f.reply(h, smb2.StatusSuccess, treeResp(smb2.ShareTypeDisk, 0))
	}
}

func TestValidateNegotiate(t *testing.T) {
	answer := func(d smb2.Dialect) responder {
		return ok(ioctlOut((&smb2.ValidateNegotiateInfo{Capabilities: smb2.CapLargeMTU | smb2.CapLeasing,
			GUID: fakeGUID, Dialects: []smb2.Dialect{d}}).EncodeResponse()))
	}
	tests := []struct {
		name     string
		ipc      responder
		validate responder
		err      error
	}{
		{name: "matches", validate: answer(smb2.SMB300)},
		{name: "not implemented", validate: fail(smb2.StatusNotSupported)},
		{name: "refused", validate: fail(smb2.StatusAccessDenied), err: ErrValidateNeg},
		{name: "malformed", validate: ok(ioctlOut([]byte{1, 2, 3})), err: smb2.ErrMalformed},
		{name: "downgraded", validate: answer(smb2.SMB302), err: ErrValidateNeg},
		{name: "IPC$ refused", ipc: fail(smb2.StatusAccessDenied), err: smb2.StatusAccessDenied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.ipc == nil {
				tc.ipc = ok(treeResp(smb2.ShareTypePipe, 0))
			}
			s := dialFake(t, &Dialer{Auth: keyed}, with(script{
				smb2.Negotiate:   negotiate(smb2.SMB300, 0),
				smb2.TreeConnect: trees(tc.ipc),
				smb2.Ioctl:       ioctls(map[uint32]responder{smb2.FSCTLValidateNegotiateInfo: tc.validate}),
			}))
			_, err := s.Mount(ctxT(t), "data")
			checkErr(t, err, tc.err)
		})
	}
}

func TestTree(t *testing.T) {
	refs := []smb2.DFSReferral{{Version: 3, Path: `\srv\dfs`, Target: `\other\share`}}
	tests := []struct {
		name string
		sc   script
		run  func(ctx context.Context, s *Session) (any, error)
		want any
		err  error
	}{
		{name: "mount refused", sc: script{smb2.TreeConnect: fail(smb2.StatusBadNetworkName)},
			run: mountData, err: smb2.StatusBadNetworkName},
		{name: "mount malformed", sc: script{smb2.TreeConnect: ok([]byte{1})}, run: mountData, err: smb2.ErrMalformed},
		{name: "mount needs encryption", sc: script{smb2.TreeConnect: ok(treeResp(smb2.ShareTypeDisk, smb2.ShareFlagEncryptData))},
			run: mountData, err: ErrNoEncryption},
		{name: "interfaces: IPC$ refused", sc: script{smb2.TreeConnect: fail(smb2.StatusAccessDenied)},
			run: interfaces, err: smb2.StatusAccessDenied},
		{name: "interfaces: IPC$ malformed", sc: script{smb2.TreeConnect: ok([]byte{1})},
			run: interfaces, err: smb2.ErrMalformed},
		{name: "interfaces: refused", run: interfaces, err: smb2.StatusNotSupported},
		{name: "referrals: IPC$ refused", sc: script{smb2.TreeConnect: fail(smb2.StatusAccessDenied)},
			run: referrals, err: smb2.StatusAccessDenied},
		{name: "referrals", run: referrals, want: 1, sc: script{smb2.Ioctl: ioctls(map[uint32]responder{
			smb2.FSCTLDfsGetReferrals: ok(ioctlOut(smb2.EncodeDFSReferralResponse(4, refs)))})}},
		{name: "ioctl malformed", sc: script{smb2.Ioctl: ok([]byte{1})}, err: smb2.ErrMalformed,
			run: func(ctx context.Context, s *Session) (any, error) {
				sh, err := s.Mount(ctx, "data")
				if err != nil {
					return nil, err
				}
				_, err = sh.Ioctl(ctx, smb2.FSCTLQueryNetworkInterfaceInfo, nil, 1024)
				return nil, err
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.run(ctxT(t), dialFake(t, &Dialer{Auth: keyed}, with(tc.sc)))
			checkErr(t, err, tc.err)
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func mountData(ctx context.Context, s *Session) (any, error) {
	_, err := s.Mount(ctx, "data")
	return nil, err
}

func interfaces(ctx context.Context, s *Session) (any, error) {
	_, err := s.Interfaces(ctx)
	return nil, err
}

func referrals(ctx context.Context, s *Session) (any, error) {
	refs, err := s.Referrals(ctx, `\srv\dfs`)
	if err != nil {
		return nil, err
	}
	return len(refs), nil
}
