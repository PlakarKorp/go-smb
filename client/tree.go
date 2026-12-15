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
	"strings"

	"github.com/PlakarKorp/go-smb/smb2"
)

// Share is a connected tree.
type Share struct {
	s            *Session
	id           uint32
	name         string
	shareType    uint8
	flags        uint32
	capabilities uint32
	access       uint32
	encrypt      bool
}

// Mount connects to a share by name ("data") or UNC path ("\\srv\data").
func (s *Session) Mount(ctx context.Context, name string) (*Share, error) {
	path := name
	if !strings.HasPrefix(name, `\\`) {
		path = `\\` + s.c.serverName + `\` + strings.TrimLeft(name, `\/`)
	}
	if err := s.validateNegotiate(ctx); err != nil {
		return nil, err
	}
	r, err := s.c.roundTrip(ctx, &request{cmd: smb2.TreeConnect, sess: s,
		body: (&smb2.TreeConnectRequest{Path: path}).Encode()})
	if err != nil {
		return nil, fmt.Errorf("mount %s: %w", name, mapErr(err))
	}
	resp, err := smb2.DecodeTreeConnectResponse(r.msg)
	if err != nil {
		return nil, err
	}
	sh := &Share{s: s, id: r.hdr.TreeID, name: path, shareType: resp.ShareType,
		flags: resp.ShareFlags, capabilities: resp.Capabilities, access: resp.MaximalAccess}
	sh.encrypt = resp.ShareFlags&smb2.ShareFlagEncryptData != 0
	if sh.encrypt && s.encrypt == nil {
		_ = sh.Umount(ctx) // the mount is already refused
		return nil, ErrNoEncryption
	}
	return sh, nil
}

// validateNegotiate runs FSCTL_VALIDATE_NEGOTIATE_INFO once per session on
// SMB 3.0 and 3.0.2, which lack the preauth integrity hash that protects
// 3.1.1 negotiation against downgrade.
func (s *Session) validateNegotiate(ctx context.Context) error {
	c := s.c
	if s.validated || c.dialect < smb2.SMB300 || c.dialect >= smb2.SMB311 || s.signer == nil {
		return nil
	}
	in := (&smb2.ValidateNegotiateInfo{Capabilities: c.offeredCaps, GUID: c.clientGUID,
		SecurityMode: c.securityMode, Dialects: c.offered}).EncodeRequest()
	ipc, err := s.mountIPC(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = ipc.Umount(ctx) }() // IPC$ is only a means here
	r := ipc.req(smb2.Ioctl, (&smb2.IoctlRequest{CtlCode: smb2.FSCTLValidateNegotiateInfo, FileID: smb2.AnyFileID,
		Input: in, MaxOutputResponse: 24, Flags: smb2.IoctlIsFSCTL}).Encode())
	r.sign = true
	out, err := ipc.ioctlReq(ctx, r)
	if err != nil {
		// Servers that do not implement it answer NOT_SUPPORTED or
		// INVALID_DEVICE_REQUEST, signed; anything else is suspicious.
		if errors.Is(err, smb2.StatusNotSupported) || errors.Is(err, smb2.StatusInvalidDeviceRequest) || errors.Is(err, smb2.StatusFileClosed) {
			s.validated = true
			return nil
		}
		return fmt.Errorf("%w: %w", ErrValidateNeg, err)
	}
	v, err := smb2.DecodeValidateNegotiateResponse(out)
	if err != nil {
		return err
	}
	if v.Dialects[0] != c.dialect || v.GUID != c.serverGUID || v.SecurityMode != c.serverMode || v.Capabilities != c.capabilities {
		return ErrValidateNeg
	}
	s.validated = true
	return nil
}

// mountIPC connects IPC$ without validation, which would recurse.
func (s *Session) mountIPC(ctx context.Context) (*Share, error) {
	r, err := s.c.roundTrip(ctx, &request{cmd: smb2.TreeConnect, sess: s,
		body: (&smb2.TreeConnectRequest{Path: `\\` + s.c.serverName + `\IPC$`}).Encode()})
	if err != nil {
		return nil, fmt.Errorf("mount IPC$: %w", err)
	}
	resp, err := smb2.DecodeTreeConnectResponse(r.msg)
	if err != nil {
		return nil, err
	}
	return &Share{s: s, id: r.hdr.TreeID, name: "IPC$", shareType: resp.ShareType, flags: resp.ShareFlags,
		encrypt: resp.ShareFlags&smb2.ShareFlagEncryptData != 0}, nil
}

// Umount disconnects the tree.
func (sh *Share) Umount(ctx context.Context) error {
	_, err := sh.s.c.roundTrip(ctx, sh.req(smb2.TreeDisconnect, smb2.EncodeEmpty()))
	return err
}

// Name returns the UNC path of the share.
func (sh *Share) Name() string { return sh.name }

// Type returns smb2.ShareTypeDisk, ShareTypePipe or ShareTypePrint.
func (sh *Share) Type() uint8 { return sh.shareType }

// Flags returns the share flags.
func (sh *Share) Flags() uint32 { return sh.flags }

// Capabilities returns the share capabilities.
func (sh *Share) Capabilities() uint32 { return sh.capabilities }

// MaximalAccess returns the access the session has on the share.
func (sh *Share) MaximalAccess() uint32 { return sh.access }

// Encrypted reports whether traffic on the share is encrypted.
func (sh *Share) Encrypted() bool { return sh.encrypt || sh.s.encryptAll }

func (sh *Share) req(cmd smb2.Command, body []byte) *request {
	r := &request{cmd: cmd, body: body, sess: sh.s, treeID: sh.id, encrypt: sh.encrypt}
	if cmd == smb2.Create && sh.isDFS() {
		r.flags = smb2.FlagDFSOperations
	}
	return r
}

func (sh *Share) ioctl(ctx context.Context, id smb2.FileID, code uint32, in []byte, maxOut uint32) ([]byte, error) {
	r := sh.req(smb2.Ioctl, (&smb2.IoctlRequest{CtlCode: code, FileID: id, Input: in,
		MaxOutputResponse: maxOut, Flags: smb2.IoctlIsFSCTL}).Encode())
	r.payload = max(len(in), int(maxOut))
	return sh.ioctlReq(ctx, r)
}

func (sh *Share) ioctlReq(ctx context.Context, r *request) ([]byte, error) {
	resp, err := sh.s.c.roundTrip(ctx, r, smb2.StatusBufferOverflow)
	if err != nil {
		return nil, err
	}
	out, err := smb2.DecodeIoctlResponse(resp.msg)
	if err != nil {
		return nil, err
	}
	return out.Output, nil
}

// Ioctl sends an FSCTL that addresses no particular open, such as
// FSCTL_DFS_GET_REFERRALS or FSCTL_QUERY_NETWORK_INTERFACE_INFO.
func (sh *Share) Ioctl(ctx context.Context, code uint32, in []byte, maxOut uint32) ([]byte, error) {
	return sh.ioctl(ctx, smb2.AnyFileID, code, in, maxOut)
}

// Interfaces lists the server's network interfaces, for multichannel.
func (s *Session) Interfaces(ctx context.Context) ([]smb2.NetworkInterface, error) {
	ipc, err := s.mountIPC(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ipc.Umount(ctx) }() // IPC$ is only a means here
	out, err := ipc.ioctl(ctx, smb2.AnyFileID, smb2.FSCTLQueryNetworkInterfaceInfo, nil, 64<<10)
	if err != nil {
		return nil, err
	}
	return smb2.DecodeInterfaces(out)
}

// Referrals asks for the DFS referrals of a UNC path.
func (s *Session) Referrals(ctx context.Context, path string) ([]smb2.DFSReferral, error) {
	_, refs, err := s.referral(ctx, path)
	return refs, err
}

// winPath turns a slash-separated path relative to the share root into the
// form SMB expects.
func winPath(name string) string {
	name = strings.ReplaceAll(name, "/", `\`)
	name = strings.Trim(name, `\`)
	if name == "." {
		return ""
	}
	return strings.TrimPrefix(name, `.\`)
}
