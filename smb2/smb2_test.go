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

package smb2_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
)

var le = binary.LittleEndian

// msg prefixes a body with an empty header: decoders take whole messages and
// resolve buffer offsets from the start of the header.
func msg(body []byte) []byte {
	return append(make([]byte, smb2.HeaderSize), body...)
}

var (
	fid  = smb2.FileID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	guid = smb2.GUID{0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0}
)

// TestMessages round-trips every request and response body, checks the
// StructureSize and buffer offsets MS-SMB2 2.2 mandates, and checks that a
// body cut after StructureSize or carrying a wrong one is rejected.
func TestMessages(t *testing.T) {
	tests := []struct {
		name   string
		body   []byte
		size   uint16
		offPos int // position of a buffer offset field in the body, -1 if none
		offLen int // 1, 2 or 4 bytes
		off    int // its value per the spec
		decode func([]byte) (any, error)
		want   any
	}{
		{
			name: "SessionSetupRequest",
			body: (&smb2.SessionSetupRequest{Flags: 1, SecurityMode: 2, Capabilities: 3, Channel: 4, PreviousSessionID: 5, SecurityBuffer: []byte("ntlm")}).Encode(),
			size: 25, offPos: 12, offLen: 2, off: 88,
			decode: func(m []byte) (any, error) { return smb2.DecodeSessionSetupRequest(m) },
			want:   &smb2.SessionSetupRequest{Flags: 1, SecurityMode: 2, Capabilities: 3, Channel: 4, PreviousSessionID: 5, SecurityBuffer: []byte("ntlm")},
		},
		{
			name: "SessionSetupRequestEmpty",
			body: (&smb2.SessionSetupRequest{}).Encode(),
			size: 25, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeSessionSetupRequest(m) },
			want:   &smb2.SessionSetupRequest{},
		},
		{
			name: "SessionSetupResponse",
			body: (&smb2.SessionSetupResponse{SessionFlags: smb2.SessionFlagIsGuest, SecurityBuffer: []byte{1, 2}}).Encode(),
			size: 9, offPos: 4, offLen: 2, off: 72,
			decode: func(m []byte) (any, error) { return smb2.DecodeSessionSetupResponse(m) },
			want:   &smb2.SessionSetupResponse{SessionFlags: smb2.SessionFlagIsGuest, SecurityBuffer: []byte{1, 2}},
		},
		{
			name: "TreeConnectRequest",
			body: (&smb2.TreeConnectRequest{Path: `\\srv\share`}).Encode(),
			size: 9, offPos: 4, offLen: 2, off: 72,
			decode: func(m []byte) (any, error) { return smb2.DecodeTreeConnectRequest(m) },
			want:   &smb2.TreeConnectRequest{Path: `\\srv\share`},
		},
		{
			name: "TreeConnectResponse",
			body: (&smb2.TreeConnectResponse{ShareType: smb2.ShareTypeDisk, ShareFlags: 2, Capabilities: 3, MaximalAccess: 4}).Encode(),
			size: 16, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeTreeConnectResponse(m) },
			want:   &smb2.TreeConnectResponse{ShareType: smb2.ShareTypeDisk, ShareFlags: 2, Capabilities: 3, MaximalAccess: 4},
		},
		{
			name: "ErrorResponse",
			body: (&smb2.ErrorResponse{ErrorContextCount: 1, ErrorData: []byte{9, 9, 9}}).Encode(),
			size: 9, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeErrorResponse(m) },
			want:   &smb2.ErrorResponse{ErrorContextCount: 1, ErrorData: []byte{9, 9, 9}},
		},
		{
			name: "ErrorResponseEmpty",
			body: (&smb2.ErrorResponse{}).Encode(),
			size: 9, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeErrorResponse(m) },
			want:   &smb2.ErrorResponse{},
		},
		{
			name: "CreateRequest",
			body: (&smb2.CreateRequest{SecurityFlags: 1, RequestedOplockLevel: smb2.OplockLevelLease, ImpersonationLevel: smb2.Impersonation,
				SmbCreateFlags: 7, DesiredAccess: smb2.GenericRead, FileAttributes: smb2.FileAttributeNormal, ShareAccess: smb2.FileShareRead,
				CreateDisposition: smb2.FileOpenIf, CreateOptions: smb2.FileNonDirectoryFile, Name: `dir\file.txt`,
				Contexts: []smb2.CreateContext{{Name: smb2.CreateQueryMaximalAccessRequest}, {Name: smb2.CreateRequestLease, Data: []byte{1, 2, 3}}}}).Encode(),
			size: 57, offPos: 44, offLen: 2, off: 120,
			decode: func(m []byte) (any, error) { return smb2.DecodeCreateRequest(m) },
			want: &smb2.CreateRequest{SecurityFlags: 1, RequestedOplockLevel: smb2.OplockLevelLease, ImpersonationLevel: smb2.Impersonation,
				SmbCreateFlags: 7, DesiredAccess: smb2.GenericRead, FileAttributes: smb2.FileAttributeNormal, ShareAccess: smb2.FileShareRead,
				CreateDisposition: smb2.FileOpenIf, CreateOptions: smb2.FileNonDirectoryFile, Name: `dir\file.txt`,
				Contexts: []smb2.CreateContext{{Name: smb2.CreateQueryMaximalAccessRequest}, {Name: smb2.CreateRequestLease, Data: []byte{1, 2, 3}}}},
		},
		{
			name: "CreateRequestNoContexts",
			body: (&smb2.CreateRequest{}).Encode(),
			size: 57, offPos: 48, offLen: 4, off: 0,
			decode: func(m []byte) (any, error) { return smb2.DecodeCreateRequest(m) },
			want:   &smb2.CreateRequest{},
		},
		{
			name: "CreateResponse",
			body: (&smb2.CreateResponse{OplockLevel: 1, Flags: 2, CreateAction: smb2.FileCreated, CreationTime: 3, LastAccessTime: 4,
				LastWriteTime: 5, ChangeTime: 6, AllocationSize: 7, EndOfFile: 8, FileAttributes: 9, FileID: fid,
				Contexts: []smb2.CreateContext{{Name: smb2.CreateQueryOnDiskID, Data: make([]byte, 32)}}}).Encode(),
			size: 89, offPos: 80, offLen: 4, off: 152,
			decode: func(m []byte) (any, error) { return smb2.DecodeCreateResponse(m) },
			want: &smb2.CreateResponse{OplockLevel: 1, Flags: 2, CreateAction: smb2.FileCreated, CreationTime: 3, LastAccessTime: 4,
				LastWriteTime: 5, ChangeTime: 6, AllocationSize: 7, EndOfFile: 8, FileAttributes: 9, FileID: fid,
				Contexts: []smb2.CreateContext{{Name: smb2.CreateQueryOnDiskID, Data: make([]byte, 32)}}},
		},
		{
			name: "CreateResponseNoContexts",
			body: (&smb2.CreateResponse{FileID: fid}).Encode(),
			size: 89, offPos: 80, offLen: 4, off: 0,
			decode: func(m []byte) (any, error) { return smb2.DecodeCreateResponse(m) },
			want:   &smb2.CreateResponse{FileID: fid},
		},
		{
			name: "CloseRequest",
			body: (&smb2.CloseRequest{Flags: smb2.CloseFlagPostQueryAttrib, FileID: fid}).Encode(),
			size: 24, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeCloseRequest(m) },
			want:   &smb2.CloseRequest{Flags: smb2.CloseFlagPostQueryAttrib, FileID: fid},
		},
		{
			name: "CloseResponse",
			body: (&smb2.CloseResponse{Flags: 1, CreationTime: 2, LastAccessTime: 3, LastWriteTime: 4, ChangeTime: 5, AllocationSize: 6, EndOfFile: 7, FileAttributes: 8}).Encode(),
			size: 60, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeCloseResponse(m) },
			want:   &smb2.CloseResponse{Flags: 1, CreationTime: 2, LastAccessTime: 3, LastWriteTime: 4, ChangeTime: 5, AllocationSize: 6, EndOfFile: 7, FileAttributes: 8},
		},
		{
			name: "FlushRequest",
			body: (&smb2.FlushRequest{FileID: fid}).Encode(),
			size: 24, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeFlushRequest(m) },
			want:   &smb2.FlushRequest{FileID: fid},
		},
		{
			name: "ReadRequest",
			body: (&smb2.ReadRequest{Padding: 0x50, Flags: smb2.ReadFlagUnbuffered, Length: 1, Offset: 2, FileID: fid, MinimumCount: 3, Channel: 4, RemainingBytes: 5}).Encode(),
			size: 49, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeReadRequest(m) },
			want:   &smb2.ReadRequest{Padding: 0x50, Flags: smb2.ReadFlagUnbuffered, Length: 1, Offset: 2, FileID: fid, MinimumCount: 3, Channel: 4, RemainingBytes: 5},
		},
		{
			name: "ReadResponse",
			body: (&smb2.ReadResponse{DataRemaining: 1, Flags: 2, Data: []byte("payload")}).Encode(),
			size: 17, offPos: 2, offLen: 1, off: 80,
			decode: func(m []byte) (any, error) { return smb2.DecodeReadResponse(m) },
			want:   &smb2.ReadResponse{DataRemaining: 1, Flags: 2, Data: []byte("payload")},
		},
		{
			name: "WriteRequest",
			body: (&smb2.WriteRequest{Offset: 1, FileID: fid, Channel: 2, RemainingBytes: 3, Flags: smb2.WriteFlagWriteThrough, Data: []byte("data")}).Encode(),
			size: 49, offPos: 2, offLen: 2, off: 112,
			decode: func(m []byte) (any, error) { return smb2.DecodeWriteRequest(m) },
			want:   &smb2.WriteRequest{Offset: 1, FileID: fid, Channel: 2, RemainingBytes: 3, Flags: smb2.WriteFlagWriteThrough, Data: []byte("data")},
		},
		{
			name: "WriteResponse",
			body: (&smb2.WriteResponse{Count: 10, Remaining: 20}).Encode(),
			size: 17, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeWriteResponse(m) },
			want:   &smb2.WriteResponse{Count: 10, Remaining: 20},
		},
		{
			name: "LockRequest",
			body: (&smb2.LockRequest{LockSequence: 1, FileID: fid, Locks: []smb2.LockElement{{1, 2, smb2.LockFlagShared}, {3, 4, smb2.LockFlagUnlock}}}).Encode(),
			size: 48, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeLockRequest(m) },
			want:   &smb2.LockRequest{LockSequence: 1, FileID: fid, Locks: []smb2.LockElement{{1, 2, smb2.LockFlagShared}, {3, 4, smb2.LockFlagUnlock}}},
		},
		{
			name: "IoctlRequest",
			body: (&smb2.IoctlRequest{CtlCode: smb2.FSCTLPipeTransceive, FileID: fid, Input: []byte{1, 2, 3}, MaxInputResponse: 4, MaxOutputResponse: 5, Flags: smb2.IoctlIsFSCTL}).Encode(),
			size: 57, offPos: 24, offLen: 4, off: 120,
			decode: func(m []byte) (any, error) { return smb2.DecodeIoctlRequest(m) },
			want:   &smb2.IoctlRequest{CtlCode: smb2.FSCTLPipeTransceive, FileID: fid, Input: []byte{1, 2, 3}, MaxInputResponse: 4, MaxOutputResponse: 5, Flags: smb2.IoctlIsFSCTL},
		},
		{
			name: "IoctlRequestNoInput",
			body: (&smb2.IoctlRequest{CtlCode: smb2.FSCTLQueryNetworkInterfaceInfo, FileID: smb2.AnyFileID}).Encode(),
			size: 57, offPos: 24, offLen: 4, off: 0,
			decode: func(m []byte) (any, error) { return smb2.DecodeIoctlRequest(m) },
			want:   &smb2.IoctlRequest{CtlCode: smb2.FSCTLQueryNetworkInterfaceInfo, FileID: smb2.AnyFileID},
		},
		{
			name: "IoctlResponse",
			body: (&smb2.IoctlResponse{CtlCode: 1, FileID: fid, Input: []byte{1, 2, 3}, Output: []byte{4, 5}, Flags: 6}).Encode(),
			size: 49, offPos: 32, offLen: 4, off: 120,
			decode: func(m []byte) (any, error) { return smb2.DecodeIoctlResponse(m) },
			want:   &smb2.IoctlResponse{CtlCode: 1, FileID: fid, Input: []byte{1, 2, 3}, Output: []byte{4, 5}, Flags: 6},
		},
		{
			name: "IoctlResponseNoOutput",
			body: (&smb2.IoctlResponse{CtlCode: 1, FileID: fid}).Encode(),
			size: 49, offPos: 24, offLen: 4, off: 112,
			decode: func(m []byte) (any, error) { return smb2.DecodeIoctlResponse(m) },
			want:   &smb2.IoctlResponse{CtlCode: 1, FileID: fid},
		},
		{
			name: "QueryDirectoryRequest",
			body: (&smb2.QueryDirectoryRequest{FileInformationClass: smb2.FileIdBothDirectoryInformation, Flags: smb2.RestartScans, FileIndex: 1, FileID: fid, FileName: "*", OutputBufferLength: 65536}).Encode(),
			size: 33, offPos: 24, offLen: 2, off: 96,
			decode: func(m []byte) (any, error) { return smb2.DecodeQueryDirectoryRequest(m) },
			want:   &smb2.QueryDirectoryRequest{FileInformationClass: smb2.FileIdBothDirectoryInformation, Flags: smb2.RestartScans, FileIndex: 1, FileID: fid, FileName: "*", OutputBufferLength: 65536},
		},
		{
			name: "BufferResponse",
			body: (&smb2.BufferResponse{Buffer: []byte("listing")}).Encode(),
			size: 9, offPos: 2, offLen: 2, off: 72,
			decode: func(m []byte) (any, error) { return smb2.DecodeBufferResponse(m) },
			want:   &smb2.BufferResponse{Buffer: []byte("listing")},
		},
		{
			name: "ChangeNotifyRequest",
			body: (&smb2.ChangeNotifyRequest{Flags: smb2.WatchTree, OutputBufferLength: 1, FileID: fid, CompletionFilter: smb2.FileNotifyChangeFileName}).Encode(),
			size: 32, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeChangeNotifyRequest(m) },
			want:   &smb2.ChangeNotifyRequest{Flags: smb2.WatchTree, OutputBufferLength: 1, FileID: fid, CompletionFilter: smb2.FileNotifyChangeFileName},
		},
		{
			name: "QueryInfoRequest",
			body: (&smb2.QueryInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileFullEaInformation, OutputBufferLength: 1, Input: []byte("ea"), AdditionalInformation: 2, Flags: 3, FileID: fid}).Encode(),
			size: 41, offPos: 8, offLen: 2, off: 104,
			decode: func(m []byte) (any, error) { return smb2.DecodeQueryInfoRequest(m) },
			want:   &smb2.QueryInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileFullEaInformation, OutputBufferLength: 1, Input: []byte("ea"), AdditionalInformation: 2, Flags: 3, FileID: fid},
		},
		{
			name: "QueryInfoRequestNoInput",
			body: (&smb2.QueryInfoRequest{InfoType: smb2.InfoSecurity, FileID: fid}).Encode(),
			size: 41, offPos: 8, offLen: 2, off: 0,
			decode: func(m []byte) (any, error) { return smb2.DecodeQueryInfoRequest(m) },
			want:   &smb2.QueryInfoRequest{InfoType: smb2.InfoSecurity, FileID: fid},
		},
		{
			name: "SetInfoRequest",
			body: (&smb2.SetInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileEndOfFileInformation, Buffer: make([]byte, 8), AdditionalInformation: 1, FileID: fid}).Encode(),
			size: 33, offPos: 8, offLen: 2, off: 96,
			decode: func(m []byte) (any, error) { return smb2.DecodeSetInfoRequest(m) },
			want:   &smb2.SetInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileEndOfFileInformation, Buffer: make([]byte, 8), AdditionalInformation: 1, FileID: fid},
		},
		{
			name: "OplockBreak",
			body: (&smb2.OplockBreakMsg{OplockLevel: smb2.OplockLevelII, FileID: fid}).Encode(),
			size: 24, offPos: -1,
			decode: smb2.DecodeBreak,
			want:   &smb2.OplockBreakMsg{OplockLevel: smb2.OplockLevelII, FileID: fid},
		},
		{
			name: "LeaseBreakNotification",
			body: (&smb2.LeaseBreakNotification{NewEpoch: 1, Flags: smb2.LeaseBreakAckRequired, LeaseKey: guid, CurrentLeaseState: 7, NewLeaseState: 1}).Encode(),
			size: 44, offPos: -1,
			decode: smb2.DecodeBreak,
			want:   &smb2.LeaseBreakNotification{NewEpoch: 1, Flags: smb2.LeaseBreakAckRequired, LeaseKey: guid, CurrentLeaseState: 7, NewLeaseState: 1},
		},
		{
			name: "LeaseBreakAck",
			body: (&smb2.LeaseBreakAck{Flags: 1, LeaseKey: guid, LeaseState: smb2.LeaseReadCaching}).Encode(),
			size: 36, offPos: -1,
			decode: smb2.DecodeBreak,
			want:   &smb2.LeaseBreakAck{Flags: 1, LeaseKey: guid, LeaseState: smb2.LeaseReadCaching},
		},
		{
			name: "NegotiateRequest",
			body: (&smb2.NegotiateRequest{SecurityMode: smb2.SigningEnabled, Capabilities: smb2.CapLargeMTU, ClientGUID: guid,
				Dialects: []smb2.Dialect{smb2.SMB202, smb2.SMB210, smb2.SMB300, smb2.SMB302, smb2.SMB311},
				Contexts: []smb2.NegotiateContext{{Type: smb2.PreauthIntegrityCapabilities, Data: []byte{1, 2, 3}}, {Type: smb2.EncryptionCapabilities, Data: []byte{4, 5}}}}).Encode(),
			// 64 + 36 + 5 dialects = 110, rounded up to 8.
			size: 36, offPos: 28, offLen: 4, off: 112,
			decode: func(m []byte) (any, error) { return smb2.DecodeNegotiateRequest(m) },
			want: &smb2.NegotiateRequest{SecurityMode: smb2.SigningEnabled, Capabilities: smb2.CapLargeMTU, ClientGUID: guid,
				Dialects: []smb2.Dialect{smb2.SMB202, smb2.SMB210, smb2.SMB300, smb2.SMB302, smb2.SMB311},
				Contexts: []smb2.NegotiateContext{{Type: smb2.PreauthIntegrityCapabilities, Data: []byte{1, 2, 3}}, {Type: smb2.EncryptionCapabilities, Data: []byte{4, 5}}}},
		},
		{
			name: "NegotiateRequestNo311",
			body: (&smb2.NegotiateRequest{ClientGUID: guid, ClientStartTime: 0x1122334455667788, Dialects: []smb2.Dialect{smb2.SMB202, smb2.SMB210}}).Encode(),
			size: 36, offPos: -1,
			decode: func(m []byte) (any, error) { return smb2.DecodeNegotiateRequest(m) },
			want:   &smb2.NegotiateRequest{ClientGUID: guid, ClientStartTime: 0x1122334455667788, Dialects: []smb2.Dialect{smb2.SMB202, smb2.SMB210}},
		},
		{
			name: "NegotiateResponse",
			body: (&smb2.NegotiateResponse{SecurityMode: 1, DialectRevision: smb2.SMB311, ServerGUID: guid, Capabilities: 2, MaxTransactSize: 3,
				MaxReadSize: 4, MaxWriteSize: 5, SystemTime: 6, ServerStartTime: 7, SecurityBuffer: []byte("spnego"),
				Contexts: []smb2.NegotiateContext{{Type: smb2.SigningCapabilities, Data: []byte{1, 0, 1, 0}}}}).Encode(),
			size: 65, offPos: 56, offLen: 2, off: 128,
			decode: func(m []byte) (any, error) { return smb2.DecodeNegotiateResponse(m) },
			want: &smb2.NegotiateResponse{SecurityMode: 1, DialectRevision: smb2.SMB311, ServerGUID: guid, Capabilities: 2, MaxTransactSize: 3,
				MaxReadSize: 4, MaxWriteSize: 5, SystemTime: 6, ServerStartTime: 7, SecurityBuffer: []byte("spnego"),
				Contexts: []smb2.NegotiateContext{{Type: smb2.SigningCapabilities, Data: []byte{1, 0, 1, 0}}}},
		},
		{
			name: "NegotiateResponse302",
			body: (&smb2.NegotiateResponse{DialectRevision: smb2.SMB302, ServerGUID: guid}).Encode(),
			size: 65, offPos: 60, offLen: 4, off: 0,
			decode: func(m []byte) (any, error) { return smb2.DecodeNegotiateResponse(m) },
			want:   &smb2.NegotiateResponse{DialectRevision: smb2.SMB302, ServerGUID: guid},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := le.Uint16(tt.body); got != tt.size {
				t.Fatalf("StructureSize = %d, want %d", got, tt.size)
			}
			if tt.offPos >= 0 {
				var got int
				switch tt.offLen {
				case 1:
					got = int(tt.body[tt.offPos])
				case 2:
					got = int(le.Uint16(tt.body[tt.offPos:]))
				case 4:
					got = int(le.Uint32(tt.body[tt.offPos:]))
				}
				if got != tt.off {
					t.Fatalf("buffer offset = %d, want %d", got, tt.off)
				}
			}
			m := msg(tt.body)
			got, err := tt.decode(m)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v\nwant %+v", got, tt.want)
			}
			if _, err := tt.decode(m[:smb2.HeaderSize+2]); err == nil {
				t.Fatal("decoded a body cut after StructureSize")
			}
			bad := bytes.Clone(m)
			le.PutUint16(bad[smb2.HeaderSize:], tt.size+1)
			if _, err := tt.decode(bad); !errors.Is(err, smb2.ErrMalformed) {
				t.Fatalf("wrong StructureSize: err = %v", err)
			}
		})
	}
}

func TestDecodeRejects(t *testing.T) {
	setOff := func(b []byte, pos int, v uint32) []byte {
		b = bytes.Clone(b)
		le.PutUint32(b[pos:], v)
		return b
	}
	create := msg((&smb2.CreateRequest{Name: "a", Contexts: []smb2.CreateContext{{Name: "MxAc"}}}).Encode())
	createResp := msg((&smb2.CreateResponse{Contexts: []smb2.CreateContext{{Name: "MxAc"}}}).Encode())
	tests := []struct {
		name   string
		decode func() error
	}{
		{"CreateRequestOddNameLength", func() error {
			m := bytes.Clone(create)
			le.PutUint16(m[smb2.HeaderSize+46:], 1)
			_, err := smb2.DecodeCreateRequest(m)
			return err
		}},
		{"CreateRequestBadContexts", func() error {
			// CreateContextsLength shorter than one context header.
			_, err := smb2.DecodeCreateRequest(setOff(create, smb2.HeaderSize+52, 4))
			return err
		}},
		{"CreateResponseBadContexts", func() error {
			_, err := smb2.DecodeCreateResponse(setOff(createResp, smb2.HeaderSize+84, 4))
			return err
		}},
		{"LockRequestNoLocks", func() error {
			_, err := smb2.DecodeLockRequest(msg((&smb2.LockRequest{}).Encode()))
			return err
		}},
		{"BreakUnknownSize", func() error {
			_, err := smb2.DecodeBreak(msg([]byte{2, 0}))
			return err
		}},
		{"NegotiateContextPastEnd", func() error {
			m := msg((&smb2.NegotiateRequest{Dialects: []smb2.Dialect{smb2.SMB311}, Contexts: []smb2.NegotiateContext{{Type: 1}}}).Encode())
			_, err := smb2.DecodeNegotiateRequest(m[:len(m)-1])
			return err
		}},
		{"NegotiateContextDataPastEnd", func() error {
			m := msg((&smb2.NegotiateResponse{DialectRevision: smb2.SMB311, Contexts: []smb2.NegotiateContext{{Type: 1, Data: []byte{1, 2}}}}).Encode())
			_, err := smb2.DecodeNegotiateResponse(m[:len(m)-1])
			return err
		}},
		{"SecurityBufferPastEnd", func() error {
			m := msg((&smb2.SessionSetupResponse{SecurityBuffer: []byte{1, 2, 3}}).Encode())
			_, err := smb2.DecodeSessionSetupResponse(m[:len(m)-1])
			return err
		}},
		{"TreeConnectExtensionPastEnd", func() error {
			body := le.AppendUint16(nil, 9)
			body = le.AppendUint16(body, smb2.TreeConnectFlagExtensionPresent)
			body = le.AppendUint16(body, smb2.HeaderSize+8)
			body = le.AppendUint16(body, 2)
			_, err := smb2.DecodeTreeConnectRequest(msg(append(body, 0)))
			return err
		}},
		{"EmptyTruncated", func() error { return smb2.DecodeEmpty(make([]byte, smb2.HeaderSize+1)) }},
		{"EmptyWrongSize", func() error { return smb2.DecodeEmpty(msg([]byte{2, 0, 0, 0})) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.decode(); !errors.Is(err, smb2.ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

// A length or an offset near the top of its 32 bits is past the end whatever
// the size of int: neither its sign nor a wrapped sum may hide it.
func TestHugeLengths(t *testing.T) {
	const h = smb2.HeaderSize
	req311 := &smb2.NegotiateRequest{Dialects: []smb2.Dialect{smb2.SMB311}, Contexts: []smb2.NegotiateContext{{Type: 1}}}
	resp311 := &smb2.NegotiateResponse{DialectRevision: smb2.SMB311, Contexts: []smb2.NegotiateContext{{Type: 1}}}
	create := &smb2.CreateRequest{Name: "a", Contexts: []smb2.CreateContext{{Name: "MxAc"}}}
	eas := smb2.EncodeEAs([]smb2.EA{{Name: "a"}, {Name: "b"}})
	notify := smb2.EncodeNotify([]smb2.NotifyEvent{{Name: "a"}, {Name: "b"}})
	streams := smb2.EncodeStreams([]smb2.StreamInfo{{Name: "a"}, {Name: "b"}})
	ifs := smb2.EncodeInterfaces([]smb2.NetworkInterface{{Family: 2, IP: make([]byte, 4)}, {Family: 2, IP: make([]byte, 4)}})
	names, _ := smb2.EncodeDirEntries(smb2.FileNamesInformation, []smb2.DirEntry{{Name: "a"}, {Name: "b"}}, 1<<16)
	sample := posixSample()
	posix, _ := smb2.EncodeDirEntries(smb2.FilePosixInformation, []smb2.DirEntry{{Name: "a", Posix: &sample}, {Name: "b", Posix: &sample}}, 1<<16)
	chained := smb2.EncodeChained(8, []smb2.ChainedPayload{{Algorithm: smb2.CompressionNone, Flags: smb2.CompressionFlagChainedHdr, Data: make([]byte, 8)}})

	dir := func(class uint8) func([]byte) (int, error) {
		return func(b []byte) (int, error) { e, err := smb2.DecodeDirEntries(class, b); return len(e), err }
	}
	decodeEAs := func(b []byte) (int, error) { e, err := smb2.DecodeEAs(b); return len(e), err }
	decodeNotify := func(b []byte) (int, error) { e, err := smb2.DecodeNotify(b); return len(e), err }
	decodeStreams := func(b []byte) (int, error) { e, err := smb2.DecodeStreams(b); return len(e), err }
	decodeCreate := func(b []byte) (int, error) { _, err := smb2.DecodeCreateRequest(b); return 0, err }

	tests := []struct {
		name   string
		buf    []byte
		pos    int // of the 32-bit field
		decode func([]byte) (int, error)
		want   int // entries decoded; -1 for ErrMalformed
	}{
		{"NegotiateRequestContexts", msg(req311.Encode()), h + 28, func(b []byte) (int, error) { _, err := smb2.DecodeNegotiateRequest(b); return 0, err }, -1},
		{"NegotiateResponseContexts", msg(resp311.Encode()), h + 60, func(b []byte) (int, error) { _, err := smb2.DecodeNegotiateResponse(b); return 0, err }, -1},
		{"CreateContextsOffset", msg(create.Encode()), h + 48, decodeCreate, -1},
		{"CreateContextsLength", msg(create.Encode()), h + 52, decodeCreate, -1},
		{"WriteLength", msg((&smb2.WriteRequest{Data: []byte("x")}).Encode()), h + 4, func(b []byte) (int, error) { _, err := smb2.DecodeWriteRequest(b); return 0, err }, -1},
		{"RenameLength", (&smb2.FileRenameInfo{FileName: "a"}).Encode(), 16, func(b []byte) (int, error) { _, err := smb2.DecodeFileRenameInfo(b); return 0, err }, -1},
		{"ChainedLength", chained, 12, func(b []byte) (int, error) { _, _, _, err := smb2.DecodeCompressionHeader(b); return 0, err }, -1},

		// These decoders take a name cut short.
		{"FileAllName", (&smb2.FileAllInfo{Name: "a"}).Encode(), 96, func(b []byte) (int, error) {
			f, err := smb2.DecodeFileAllInfo(b)
			return len(f.Name), err
		}, 1},
		{"VolumeLabel", (&smb2.FsVolumeInfo{Label: "a"}).Encode(), 12, func(b []byte) (int, error) {
			f, err := smb2.DecodeFsVolumeInfo(b)
			return len(f.Label), err
		}, 1},
		{"AttributeName", (&smb2.FsAttributeInfo{Name: "a"}).Encode(), 8, func(b []byte) (int, error) {
			f, err := smb2.DecodeFsAttributeInfo(b)
			return len(f.Name), err
		}, 1},

		// A next entry past the end ends the list.
		{"DirNext", names, 0, dir(smb2.FileNamesInformation), 1},
		{"DirName", names, 8, dir(smb2.FileNamesInformation), -1},
		{"PosixDirNext", posix, 0, dir(smb2.FilePosixInformation), 1},
		{"StreamNext", streams, 0, decodeStreams, 1},
		{"StreamName", streams, 4, decodeStreams, -1},
		{"NotifyNext", notify, 0, decodeNotify, 1},
		{"NotifyName", notify, 8, decodeNotify, -1},
		{"EANext", eas, 0, decodeEAs, 1},
		{"EANextFromSecond", eas, int(le.Uint32(eas)), decodeEAs, 2},
		{"InterfaceNext", ifs, 0, func(b []byte) (int, error) { e, err := smb2.DecodeInterfaces(b); return len(e), err }, 1},
	}
	for _, tt := range tests {
		// The last one is -12, the length of the first EA: added to the
		// offset of the second in 32 bits, it goes back to the first.
		for _, v := range []uint32{0x7fffffff, 0x80000000, 0xffffffff, 0xfffffff4} {
			t.Run(fmt.Sprintf("%s/%#x", tt.name, v), func(t *testing.T) {
				b := bytes.Clone(tt.buf)
				le.PutUint32(b[tt.pos:], v)
				n, err := tt.decode(b)
				if tt.want < 0 {
					if !errors.Is(err, smb2.ErrMalformed) {
						t.Fatalf("err = %v, want ErrMalformed", err)
					}
				} else if err != nil || n != tt.want {
					t.Fatalf("got %d %v, want %d", n, err, tt.want)
				}
			})
		}
	}
}

func TestEmpty(t *testing.T) {
	b := smb2.EncodeEmpty()
	if !bytes.Equal(b, []byte{4, 0, 0, 0}) {
		t.Fatalf("EncodeEmpty = %x", b)
	}
	if err := smb2.DecodeEmpty(msg(b)); err != nil {
		t.Fatal(err)
	}
	if b := smb2.EncodeSetInfoResponse(); !bytes.Equal(b, []byte{2, 0}) {
		t.Fatalf("EncodeSetInfoResponse = %x", b)
	}
}

func TestTreeConnectExtension(t *testing.T) {
	// MS-SMB2 2.2.9.1: TreeConnectContextOffset(4), TreeConnectContextCount(2),
	// Reserved(10), then PathName; 2.2.9: PathOffset is from the header.
	path := smb2.EncodeUTF16(`\\srv\share`)
	body := le.AppendUint16(nil, 9)
	body = le.AppendUint16(body, smb2.TreeConnectFlagExtensionPresent)
	body = le.AppendUint16(body, smb2.HeaderSize+8+16)
	body = le.AppendUint16(body, uint16(len(path)))
	body = append(body, make([]byte, 16)...)
	body = append(body, path...)
	r, err := smb2.DecodeTreeConnectRequest(msg(body))
	if err != nil || r.Path != `\\srv\share` {
		t.Fatal(r, err)
	}
}

func TestHeader(t *testing.T) {
	sync := smb2.Header{CreditCharge: 1, Status: smb2.StatusPending, Command: smb2.Create, Credits: 2,
		Flags: smb2.FlagServerToRedir | smb2.FlagSigned, NextCommand: 0, MessageID: 3, TreeID: 4, SessionID: 5, Signature: [16]byte{1}}
	async := sync
	async.Flags |= smb2.FlagAsyncCommand
	async.TreeID = 0
	async.AsyncID = 0x0102030405060708

	b := sync.Append(nil)
	if len(b) != smb2.HeaderSize {
		t.Fatalf("header length = %d", len(b))
	}
	// MS-SMB2 2.2.1: magic, StructureSize 64, then fixed offsets.
	if !bytes.Equal(b[:6], []byte{0xfe, 'S', 'M', 'B', 64, 0}) || le.Uint16(b[12:]) != uint16(smb2.Create) ||
		le.Uint64(b[24:]) != 3 || le.Uint32(b[36:]) != 4 || le.Uint64(b[40:]) != 5 || b[48] != 1 {
		t.Fatalf("sync header bytes = %x", b)
	}
	if b := async.Append(nil); le.Uint64(b[32:]) != async.AsyncID {
		t.Fatalf("async header bytes = %x", b)
	}
	for _, h := range []smb2.Header{sync, async} {
		got, err := smb2.DecodeHeader(h.Append(nil))
		if err != nil {
			t.Fatal(err)
		}
		if *got != h {
			t.Fatalf("got %+v want %+v", got, h)
		}
		if !got.IsResponse() || got.IsAsync() != (h.AsyncID != 0) {
			t.Fatal("IsResponse/IsAsync")
		}
	}
	for name, b := range map[string][]byte{
		"BadMagic":     append([]byte{0xff, 'S', 'M', 'B'}, sync.Append(nil)[4:]...),
		"BadSize":      append(sync.Append(nil)[:4], append([]byte{63, 0}, sync.Append(nil)[6:]...)...),
		"Truncated":    sync.Append(nil)[:63],
		"OnlyTheMagic": smb2.ProtocolID[:],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := smb2.DecodeHeader(b); err == nil {
				t.Fatal("decoded")
			}
		})
	}
}

func TestCompound(t *testing.T) {
	h := smb2.Header{Command: smb2.Create}
	first := append(h.Append(nil), 1, 2, 3)
	second := append(h.Append(nil), 4)
	payload := smb2.Compound([][]byte{first, second})
	if len(payload) != 72+65 || le.Uint32(payload[20:]) != 72 {
		t.Fatalf("compound = %d bytes, next %d", len(payload), le.Uint32(payload[20:]))
	}
	msgs, err := smb2.SplitCompound(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 || len(msgs[0]) != 72 || !bytes.Equal(msgs[1], second) {
		t.Fatalf("split = %d messages", len(msgs))
	}
	next := func(v uint32) []byte {
		b := bytes.Clone(payload)
		le.PutUint32(b[20:], v)
		return b
	}
	for name, b := range map[string][]byte{
		"Short":         payload[:63],
		"NextTooSmall":  next(32),
		"NextUnaligned": next(68),
		"NextPastEnd":   next(1024),
		"ShortTail":     payload[:72+10],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := smb2.SplitCompound(b); !errors.Is(err, smb2.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestTransformHeader(t *testing.T) {
	th := smb2.TransformHeader{Signature: [16]byte{1}, Nonce: [16]byte{2}, OriginalMessageSize: 3, Flags: 1, SessionID: 4}
	b := th.Encode()
	// MS-SMB2 2.2.41.
	if len(b) != smb2.TransformHeaderSize || !bytes.Equal(b[:4], []byte{0xfd, 'S', 'M', 'B'}) ||
		b[4] != 1 || b[20] != 2 || le.Uint32(b[36:]) != 3 || le.Uint16(b[42:]) != 1 || le.Uint64(b[44:]) != 4 {
		t.Fatalf("transform header = %x", b)
	}
	got, err := smb2.DecodeTransformHeader(b)
	if err != nil || *got != th {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := smb2.DecodeTransformHeader(b[:51]); err == nil {
		t.Fatal("decoded truncated header")
	}
	if _, err := smb2.DecodeTransformHeader(append([]byte{0xfe}, b[1:]...)); err == nil {
		t.Fatal("decoded bad magic")
	}
}

func TestCompression(t *testing.T) {
	t.Run("Unchained", func(t *testing.T) {
		c := smb2.CompressionHeader{OriginalSize: 100, Algorithm: smb2.CompressionLZ77, Flags: smb2.CompressionFlagNone, Offset: 8}
		b := c.Encode()
		// MS-SMB2 2.2.42.1.
		if !bytes.Equal(b, []byte{0xfc, 'S', 'M', 'B', 100, 0, 0, 0, 2, 0, 0, 0, 8, 0, 0, 0}) {
			t.Fatalf("header = %x", b)
		}
		got, rest, chain, err := smb2.DecodeCompressionHeader(append(b, "rest"...))
		if err != nil || *got != c || string(rest) != "rest" || chain != nil {
			t.Fatalf("got %+v %q %v %v", got, rest, chain, err)
		}
		if _, _, _, err := smb2.DecodeCompressionHeader(b[:15]); err == nil {
			t.Fatal("decoded truncated header")
		}
	})
	t.Run("Chained", func(t *testing.T) {
		chain := []smb2.ChainedPayload{
			{Algorithm: smb2.CompressionNone, Flags: smb2.CompressionFlagChainedHdr, Data: []byte("plain")},
			{Algorithm: smb2.CompressionLZ77, OriginalSize: 50, Data: []byte("zz")},
			{Algorithm: smb2.CompressionPatternV1, Data: []byte{0xaa, 0, 0, 0, 0, 8, 0, 0}},
		}
		b := smb2.EncodeChained(63, chain)
		hdr, rest, got, err := smb2.DecodeCompressionHeader(b)
		if err != nil || hdr != nil || rest != nil {
			t.Fatalf("got %v %v %v", hdr, rest, err)
		}
		if !reflect.DeepEqual(got, chain) {
			t.Fatalf("got %+v", got)
		}
		if _, _, _, err := smb2.DecodeCompressionHeader(b[:len(b)-1]); err == nil {
			t.Fatal("decoded truncated chain")
		}
	})
	t.Run("ChainedLengthBelowOriginalSize", func(t *testing.T) {
		b := append(smb2.CompressionProtocolID[:], 0, 0, 0, 0)
		b = le.AppendUint16(b, smb2.CompressionLZ77)
		b = le.AppendUint16(b, smb2.CompressionFlagChainedHdr)
		b = le.AppendUint32(b, 2)
		b = le.AppendUint32(b, 0)
		if _, _, _, err := smb2.DecodeCompressionHeader(b); err == nil {
			t.Fatal("decoded a payload shorter than its OriginalPayloadSize field")
		}
	})
	if _, _, _, err := smb2.DecodeCompressionHeader([]byte{0xfd, 'S', 'M', 'B'}); err == nil {
		t.Fatal("decoded bad magic")
	}
}

func TestNegotiateContexts(t *testing.T) {
	t.Run("PreauthIntegrity", func(t *testing.T) {
		p := smb2.PreauthIntegrity{HashAlgorithms: []uint16{smb2.HashSHA512}, Salt: []byte{1, 2, 3, 4}}
		b := p.Encode()
		// MS-SMB2 2.2.3.1.1.
		if !bytes.Equal(b, []byte{1, 0, 4, 0, 1, 0, 1, 2, 3, 4}) {
			t.Fatalf("encoded %x", b)
		}
		got, err := smb2.DecodePreauthIntegrity(b)
		if err != nil || !reflect.DeepEqual(*got, p) {
			t.Fatalf("got %+v %v", got, err)
		}
		if _, err := smb2.DecodePreauthIntegrity(b[:9]); err == nil {
			t.Fatal("decoded truncated salt")
		}
	})
	t.Run("IDList", func(t *testing.T) {
		ids := []uint16{smb2.AES128GCM, smb2.AES256GCM}
		b := smb2.EncodeIDList(ids)
		if !bytes.Equal(b, []byte{2, 0, 2, 0, 4, 0}) {
			t.Fatalf("encoded %x", b)
		}
		got, err := smb2.DecodeIDList(b)
		if err != nil || !reflect.DeepEqual(got, ids) {
			t.Fatalf("got %v %v", got, err)
		}
		if _, err := smb2.DecodeIDList(b[:5]); err == nil {
			t.Fatal("decoded truncated list")
		}
	})
	t.Run("CompressionCaps", func(t *testing.T) {
		c := smb2.CompressionCaps{Flags: smb2.CompressionFlagChained, Algorithms: []uint16{smb2.CompressionLZ4}}
		b := c.Encode()
		// MS-SMB2 2.2.3.1.3.
		if !bytes.Equal(b, []byte{1, 0, 0, 0, 1, 0, 0, 0, 5, 0}) {
			t.Fatalf("encoded %x", b)
		}
		got, err := smb2.DecodeCompressionCaps(b)
		if err != nil || !reflect.DeepEqual(*got, c) {
			t.Fatalf("got %+v %v", got, err)
		}
		if _, err := smb2.DecodeCompressionCaps(b[:9]); err == nil {
			t.Fatal("decoded truncated caps")
		}
	})
}

func TestNegotiateContextAlignment(t *testing.T) {
	// MS-SMB2 2.2.3.1: every context but the first starts 8-byte aligned.
	m := msg((&smb2.NegotiateRequest{Dialects: []smb2.Dialect{smb2.SMB311},
		Contexts: []smb2.NegotiateContext{{Type: 1, Data: []byte{1}}, {Type: 2, Data: []byte{2}}}}).Encode())
	first := int(le.Uint32(m[smb2.HeaderSize+28:]))
	if first%8 != 0 || le.Uint16(m[first:]) != 1 || le.Uint16(m[first+2:]) != 1 {
		t.Fatalf("first context at %d", first)
	}
	if second := first + 16; le.Uint16(m[second:]) != 2 || m[second+8] != 2 {
		t.Fatalf("second context bytes %x", m[second:])
	}
}

func TestCreateContexts(t *testing.T) {
	ctxs := []smb2.CreateContext{
		{Name: smb2.CreateDurableHandleRequestV2, Data: make([]byte, 32)},
		{Name: smb2.CreateQueryMaximalAccessRequest},
		{Name: smb2.CreatePosixContext, Data: []byte{1, 2, 3, 4}},
	}
	b := smb2.EncodeCreateContexts(ctxs)
	// MS-SMB2 2.2.13.2: name at 16, data 8-aligned, Next 8-aligned.
	if le.Uint16(b[4:]) != 16 || le.Uint16(b[6:]) != 4 || le.Uint16(b[10:]) != 24 || le.Uint32(b[12:]) != 32 || le.Uint32(b[0:]) != 56 {
		t.Fatalf("first context = %x", b[:24])
	}
	got, err := smb2.DecodeCreateContexts(b)
	if err != nil || !reflect.DeepEqual(got, ctxs) {
		t.Fatalf("got %+v %v", got, err)
	}
	if data, ok := smb2.FindContext(got, smb2.CreatePosixContext); !ok || !bytes.Equal(data, []byte{1, 2, 3, 4}) {
		t.Fatal("FindContext missed the POSIX context")
	}
	if _, ok := smb2.FindContext(got, smb2.CreateRequestLease); ok {
		t.Fatal("FindContext found an absent context")
	}
	next := func(v uint32) []byte {
		c := bytes.Clone(b)
		le.PutUint32(c, v)
		return c
	}
	for name, c := range map[string][]byte{
		"Truncated":    b[:20],
		"NextTooSmall": next(8),
		"NextPastEnd":  next(4096),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := smb2.DecodeCreateContexts(c); !errors.Is(err, smb2.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestSymlinkError(t *testing.T) {
	s := smb2.SymlinkError{UnparsedPathLength: 6, SubstituteName: `\??\C:\target`, PrintName: `C:\target`, Flags: smb2.SymlinkFlagRelative}
	data := s.Encode()
	if le.Uint32(data[4:]) != 0x4C4D5953 || le.Uint32(data[8:]) != smb2.ReparseTagSymlink {
		t.Fatalf("symlink error = %x", data[:12])
	}
	for _, tt := range []struct {
		name     string
		data     []byte
		contexts uint8
	}{
		{"Plain", data, 0},
		{"ErrorContext", append(le.AppendUint32(le.AppendUint32(nil, uint32(len(data))), 0), data...), 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := smb2.DecodeSymlinkError(tt.data, tt.contexts)
			if err != nil || *got != s {
				t.Fatalf("got %+v %v", got, err)
			}
		})
	}
	for name, tt := range map[string]struct {
		data     []byte
		contexts uint8
	}{
		"ShortErrorContext": {le.AppendUint32(nil, 100), 1},
		"BadTag":            {append(data[:4:4], make([]byte, 20)...), 0},
		"NamesPastEnd":      {data[:len(data)-2], 0},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := smb2.DecodeSymlinkError(tt.data, tt.contexts); err == nil {
				t.Fatal("decoded")
			}
		})
	}
	t.Run("SymLinkLength", func(t *testing.T) {
		// MS-SMB2 2.2.2.2.1: the length excludes the SymLinkLength field.
		if got := le.Uint32(data); got != uint32(len(data)-4) {
			t.Fatalf("SymLinkLength = %d, want %d", got, len(data)-4)
		}
	})
}

func TestFiletime(t *testing.T) {
	// MS-DTYP 2.3.3: 1970-01-01 is 116444736000000000 intervals after 1601.
	epoch := time.Unix(0, 0).UTC()
	if f := smb2.NewFiletime(epoch); f != 116444736000000000 {
		t.Fatalf("NewFiletime(epoch) = %d", f)
	}
	ts := time.Date(2024, 2, 29, 12, 34, 56, 789012300, time.UTC)
	if got := smb2.NewFiletime(ts).Time(); !got.Equal(ts) {
		t.Fatalf("round trip = %v", got)
	}
	// Past 2262 a nanosecond count overflows int64.
	far := time.Unix(15032385535, 0).UTC()
	if f := smb2.NewFiletime(far); f != 266768591350000000 || !f.Time().Equal(far) {
		t.Fatalf("NewFiletime(%v) = %d, back %v", far, f, f.Time())
	}
	old := time.Date(1601, 1, 1, 0, 0, 0, 100, time.UTC)
	if f := smb2.NewFiletime(old); f != 1 || !f.Time().Equal(old) {
		t.Fatalf("NewFiletime(%v) = %d, back %v", old, f, f.Time())
	}
	if smb2.NewFiletime(time.Time{}) != 0 || !smb2.Filetime(0).Time().IsZero() {
		t.Fatal("zero time does not map to 0")
	}
}

func TestFileInfo(t *testing.T) {
	basic := smb2.FileBasicInfo{CreationTime: 1, LastAccessTime: 2, LastWriteTime: 3, ChangeTime: 4, FileAttributes: smb2.FileAttributeArchive}
	std := smb2.FileStandardInfo{AllocationSize: 4096, EndOfFile: 10, NumberOfLinks: 1, DeletePending: true, Directory: true}
	all := smb2.FileAllInfo{Basic: basic, Standard: std, IndexNumber: 5, EaSize: 6, AccessFlags: 7, Position: 8, Mode: 9, Alignment: 10, Name: `\dir\f`}
	netOpen := smb2.FileNetworkOpenInfo{CreationTime: 1, LastAccessTime: 2, LastWriteTime: 3, ChangeTime: 4, AllocationSize: 5, EndOfFile: 6, FileAttributes: 7}
	rename := smb2.FileRenameInfo{ReplaceIfExists: true, RootDirectory: 0, FileName: `new\name`}
	fsSize := smb2.FsSizeInfo{TotalAllocationUnits: 1, CallerAvailableUnits: 2, ActualAvailableUnits: 3, SectorsPerAllocationUnit: 4, BytesPerSector: 512}
	vol := smb2.FsVolumeInfo{CreationTime: 1, SerialNumber: 2, Label: "vol"}
	attr := smb2.FsAttributeInfo{Attributes: smb2.FileCaseSensitiveSearch | smb2.FileNamedStreams, MaximumComponentNameLength: 255, Name: "NTFS"}

	tests := []struct {
		name    string
		enc     []byte
		size    int // fixed size per MS-FSCC
		decode  func([]byte) (any, error)
		want    any
		tolerNm bool // a truncated trailing name is accepted
	}{
		// The trailing Reserved field is not required on decode.
		{"NetworkOpen", netOpen.Encode()[:52], 52, func(b []byte) (any, error) { return smb2.DecodeFileNetworkOpenInfo(b) }, &netOpen, false},
		{"Basic", basic.Encode(), 40, func(b []byte) (any, error) { return smb2.DecodeFileBasicInfo(b) }, &basic, false},
		{"Standard", std.Encode(), 24, func(b []byte) (any, error) { return smb2.DecodeFileStandardInfo(b) }, &std, false},
		{"All", all.Encode(), 100, func(b []byte) (any, error) { return smb2.DecodeFileAllInfo(b) }, &all, true},
		{"Rename", rename.Encode(), 20, func(b []byte) (any, error) { return smb2.DecodeFileRenameInfo(b) }, &rename, false},
		{"FsFullSize", fsSize.EncodeFull(), 32, func(b []byte) (any, error) { return smb2.DecodeFsFullSizeInfo(b) }, &fsSize, false},
		{"FsVolume", vol.Encode(), 18, func(b []byte) (any, error) { return smb2.DecodeFsVolumeInfo(b) }, &vol, true},
		{"FsAttribute", attr.Encode(), 12, func(b []byte) (any, error) { return smb2.DecodeFsAttributeInfo(b) }, &attr, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.decode(tt.enc)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v %v", got, err)
			}
			if _, err := tt.decode(tt.enc[:tt.size-1]); err == nil {
				t.Fatal("decoded a truncated fixed part")
			}
			if len(tt.enc) > tt.size {
				_, err := tt.decode(tt.enc[:len(tt.enc)-2])
				if tt.tolerNm != (err == nil) {
					t.Fatalf("truncated name: err = %v", err)
				}
			}
		})
	}
	t.Run("NetworkOpenLayout", func(t *testing.T) {
		if b := netOpen.Encode(); len(b) != 56 || le.Uint32(b[48:]) != 7 {
			t.Fatalf("FileNetworkOpenInfo = %x", b)
		}
	})
	t.Run("FsSize", func(t *testing.T) {
		b := fsSize.EncodeSize()
		// MS-FSCC 2.5.8: total, available, sectors per unit, bytes per sector.
		if len(b) != 24 || le.Uint64(b) != 1 || le.Uint64(b[8:]) != 2 || le.Uint32(b[16:]) != 4 || le.Uint32(b[20:]) != 512 {
			t.Fatalf("FsSize = %x", b)
		}
	})
	t.Run("StandardLayout", func(t *testing.T) {
		b := std.Encode()
		if b[20] != 1 || b[21] != 1 {
			t.Fatalf("DeletePending/Directory bytes = %x", b[20:])
		}
	})
}

func TestDirEntries(t *testing.T) {
	entries := []smb2.DirEntry{
		{FileIndex: 1, CreationTime: 2, LastAccessTime: 3, LastWriteTime: 4, ChangeTime: 5, EndOfFile: 6, AllocationSize: 7,
			FileAttributes: smb2.FileAttributeDirectory, EaSize: 8, ShortName: "SHORT~1", FileID: 9, Name: "."},
		{FileIndex: 2, Name: "a longer file name.txt", ShortName: "ALONGE~1.TXT", FileID: 10, EaSize: 1},
	}
	strip := func(class uint8, es []smb2.DirEntry) []smb2.DirEntry {
		out := make([]smb2.DirEntry, len(es))
		for i, e := range es {
			switch class {
			case smb2.FileNamesInformation:
				e = smb2.DirEntry{FileIndex: e.FileIndex, Name: e.Name}
			case smb2.FileDirectoryInformation:
				e.EaSize, e.ShortName, e.FileID = 0, "", 0
			case smb2.FileFullDirectoryInformation:
				e.ShortName, e.FileID = "", 0
			case smb2.FileBothDirectoryInformation:
				e.FileID = 0
			case smb2.FileIdFullDirectoryInformation:
				e.ShortName = ""
			}
			out[i] = e
		}
		return out
	}
	for _, tt := range []struct {
		name  string
		class uint8
		fixed int // MS-FSCC 2.4.10, 2.4.14, 2.4.8, 2.4.18, 2.4.17, 2.4.28
	}{
		{"Directory", smb2.FileDirectoryInformation, 64},
		{"FullDirectory", smb2.FileFullDirectoryInformation, 68},
		{"BothDirectory", smb2.FileBothDirectoryInformation, 94},
		{"IdFullDirectory", smb2.FileIdFullDirectoryInformation, 80},
		{"IdBothDirectory", smb2.FileIdBothDirectoryInformation, 104},
		{"Names", smb2.FileNamesInformation, 12},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, n := smb2.EncodeDirEntries(tt.class, entries, 1<<16)
			if n != 2 {
				t.Fatalf("encoded %d entries", n)
			}
			next := int(le.Uint32(b))
			if next != (tt.fixed+2+7)&^7 || le.Uint32(b[next:]) != 0 {
				t.Fatalf("NextEntryOffset = %d", next)
			}
			got, err := smb2.DecodeDirEntries(tt.class, b)
			if err != nil || !reflect.DeepEqual(got, strip(tt.class, entries)) {
				t.Fatalf("got %+v %v", got, err)
			}
			if _, err := smb2.DecodeDirEntries(tt.class, b[:len(b)-1]); err == nil {
				t.Fatal("decoded a truncated name")
			}
			bad := bytes.Clone(b)
			le.PutUint32(bad, uint32(tt.fixed-1))
			if _, err := smb2.DecodeDirEntries(tt.class, bad); err == nil {
				t.Fatal("accepted NextEntryOffset inside the fixed part")
			}
			if _, n := smb2.EncodeDirEntries(tt.class, entries, next+tt.fixed); n != 1 {
				t.Fatalf("max not honoured: %d entries", n)
			}
		})
	}
	t.Run("LongShortName", func(t *testing.T) {
		b, _ := smb2.EncodeDirEntries(smb2.FileBothDirectoryInformation, []smb2.DirEntry{{ShortName: "FOURTEENCHARSX"}}, 1<<16)
		got, err := smb2.DecodeDirEntries(smb2.FileBothDirectoryInformation, b)
		if err != nil || b[68] != 24 || got[0].ShortName != "FOURTEENCHAR" {
			t.Fatalf("short name length %d, got %+v %v", b[68], got, err)
		}
	})
	t.Run("UnknownClass", func(t *testing.T) {
		if _, err := smb2.DecodeDirEntries(smb2.FileBasicInformation, nil); !errors.Is(err, smb2.ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestEntryLists(t *testing.T) {
	streams := []smb2.StreamInfo{{Name: "::$DATA", Size: 10, AllocationSize: 4096}, {Name: ":ads:$DATA", Size: 1}}
	eas := []smb2.EA{{Name: "user.a", Value: []byte("12"), Flags: 0x80}, {Name: "b"}}
	events := []smb2.NotifyEvent{{Action: smb2.FileActionRenamedOldName, Name: "old"}, {Action: smb2.FileActionRenamedNewName, Name: "new"}}
	tests := []struct {
		name   string
		enc    []byte
		align  int
		decode func([]byte) (any, error)
		want   any
		badNxt bool // decoder rejects a NextEntryOffset below the fixed size
	}{
		{"Streams", smb2.EncodeStreams(streams), 8, func(b []byte) (any, error) { return smb2.DecodeStreams(b) }, streams, true},
		{"EAs", smb2.EncodeEAs(eas), 4, func(b []byte) (any, error) { return smb2.DecodeEAs(b) }, eas, false},
		{"Notify", smb2.EncodeNotify(events), 4, func(b []byte) (any, error) { return smb2.DecodeNotify(b) }, events, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := int(le.Uint32(tt.enc))
			if next == 0 || next%tt.align != 0 {
				t.Fatalf("NextEntryOffset = %d", next)
			}
			got, err := tt.decode(tt.enc)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v %v", got, err)
			}
			if _, err := tt.decode(tt.enc[:len(tt.enc)-1]); err == nil {
				t.Fatal("decoded a truncated entry")
			}
			if tt.badNxt {
				bad := bytes.Clone(tt.enc)
				le.PutUint32(bad, 8)
				if _, err := tt.decode(bad); err == nil {
					t.Fatal("accepted a short NextEntryOffset")
				}
			}
		})
	}
	t.Run("EALayout", func(t *testing.T) {
		// MS-FSCC 2.4.15: flags, name length, value length, name, NUL, value.
		if b := smb2.EncodeEAs(eas[:1]); !bytes.Equal(b, append([]byte{0, 0, 0, 0, 0x80, 6, 2, 0}, "user.a\x0012"...)) {
			t.Fatalf("EA = %x", b)
		}
	})
}

func TestValidateNegotiate(t *testing.T) {
	v := smb2.ValidateNegotiateInfo{Capabilities: 1, GUID: guid, SecurityMode: 2, Dialects: []smb2.Dialect{smb2.SMB300, smb2.SMB302}}
	b := v.EncodeRequest()
	// MS-SMB2 2.2.31.4.
	if len(b) != 28 || le.Uint16(b[22:]) != 2 || le.Uint16(b[24:]) != 0x300 {
		t.Fatalf("request = %x", b)
	}
	got, err := smb2.DecodeValidateNegotiateRequest(b)
	if err != nil || !reflect.DeepEqual(*got, v) {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := smb2.DecodeValidateNegotiateRequest(b[:27]); err == nil {
		t.Fatal("decoded truncated request")
	}
	v.Dialects = v.Dialects[1:]
	r := v.EncodeResponse()
	if len(r) != 24 || le.Uint16(r[22:]) != 0x302 {
		t.Fatalf("response = %x", r)
	}
	got, err = smb2.DecodeValidateNegotiateResponse(r)
	if err != nil || !reflect.DeepEqual(*got, v) {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := smb2.DecodeValidateNegotiateResponse(r[:23]); err == nil {
		t.Fatal("decoded truncated response")
	}
}

func TestCopychunk(t *testing.T) {
	c := smb2.CopychunkRequest{SourceKey: [24]byte{1}, Chunks: []smb2.Chunk{{1, 2, 3}, {4, 5, 6}}}
	b := c.Encode()
	// MS-SMB2 2.2.31.1: 24-byte key, count, reserved, 24-byte chunks.
	if len(b) != 32+48 || le.Uint32(b[24:]) != 2 || le.Uint32(b[32+16:]) != 3 {
		t.Fatalf("request = %x", b)
	}
	got, err := smb2.DecodeCopychunkRequest(b)
	if err != nil || !reflect.DeepEqual(*got, c) {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := smb2.DecodeCopychunkRequest(b[:len(b)-1]); err == nil {
		t.Fatal("decoded truncated request")
	}
	r := smb2.CopychunkResponse{ChunksWritten: 1, ChunkBytesWritten: 2, TotalBytesWritten: 3}
	rb := r.Encode()
	gr, err := smb2.DecodeCopychunkResponse(rb)
	if err != nil || *gr != r || len(rb) != 12 {
		t.Fatalf("got %+v %v", gr, err)
	}
	if _, err := smb2.DecodeCopychunkResponse(rb[:11]); err == nil {
		t.Fatal("decoded truncated response")
	}
}

func TestSymlinkReparse(t *testing.T) {
	for _, s := range []smb2.SymlinkReparse{
		{SubstituteName: `\??\C:\t`, PrintName: `C:\t`},
		{SubstituteName: `rel`, PrintName: `rel`, Relative: true},
	} {
		b := s.Encode()
		// MS-FSCC 2.1.2.4: ReparseDataLength covers everything after Reserved.
		if le.Uint32(b) != smb2.ReparseTagSymlink || int(le.Uint16(b[4:])) != len(b)-8 {
			t.Fatalf("reparse = %x", b)
		}
		got, err := smb2.DecodeSymlinkReparse(b)
		if err != nil || *got != s {
			t.Fatalf("got %+v %v", got, err)
		}
		if _, err := smb2.DecodeSymlinkReparse(b[:len(b)-1]); err == nil {
			t.Fatal("decoded truncated names")
		}
	}
	if _, err := smb2.DecodeSymlinkReparse(le.AppendUint32(nil, smb2.ReparseTagMountPoint)); err == nil {
		t.Fatal("decoded a mount point as a symlink")
	}
}

func TestInterfaces(t *testing.T) {
	ifs := []smb2.NetworkInterface{
		{IfIndex: 1, Capability: 1, LinkSpeed: 1e9, Family: 2, IP: []byte{192, 0, 2, 1}},
		{IfIndex: 2, Capability: 2, LinkSpeed: 1e10, Family: 23, IP: []byte{0x20, 1, 0xd, 0xb8, 15: 1}},
	}
	b := smb2.EncodeInterfaces(ifs)
	// MS-SMB2 2.2.32.5: 152-byte entries; SOCKADDR_IN puts the address at
	// 4, SOCKADDR_IN6 at 8.
	if len(b) != 304 || le.Uint32(b) != 152 || le.Uint32(b[152:]) != 0 || b[24+4] != 192 || b[152+24+8] != 0x20 {
		t.Fatalf("interfaces = %x", b)
	}
	got, err := smb2.DecodeInterfaces(b)
	if err != nil || !reflect.DeepEqual(got, ifs) {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := smb2.DecodeInterfaces(b[:303]); err == nil {
		t.Fatal("decoded truncated entry")
	}
}

func TestSnapshots(t *testing.T) {
	tokens := []string{"@GMT-2024.01.01-00.00.00", "@GMT-2024.01.02-00.00.00"}
	b := smb2.EncodeSnapshots(tokens, 1<<16)
	// MS-SMB2 2.2.32.2: each token NUL-terminated, then a final NUL.
	need := 2*(2*25) + 2
	if le.Uint32(b) != 2 || le.Uint32(b[4:]) != 2 || int(le.Uint32(b[8:])) != need || len(b) != 12+need {
		t.Fatalf("snapshots = %x", b[:12])
	}
	got, total, gotNeed, err := smb2.DecodeSnapshots(b)
	if err != nil || !reflect.DeepEqual(got, tokens) || total != 2 || gotNeed != need {
		t.Fatalf("got %v %d %d %v", got, total, gotNeed, err)
	}
	small := smb2.EncodeSnapshots(tokens, 16)
	if len(small) != 16 || le.Uint32(small[4:]) != 0 || int(le.Uint32(small[8:])) != need {
		t.Fatalf("size-only answer = %x", small)
	}
	got, total, gotNeed, err = smb2.DecodeSnapshots(small)
	if err != nil || got != nil || total != 2 || gotNeed != need {
		t.Fatalf("got %v %d %d %v", got, total, gotNeed, err)
	}
	// No snapshots: 14 bytes padded to 16 like the size-only answer,
	// which Samba's client requires.
	for max, want := range map[int]int{16: 16, 1 << 16: 16, 14: 14} {
		none := smb2.EncodeSnapshots(nil, max)
		if len(none) != want || le.Uint32(none) != 0 || le.Uint32(none[8:]) != 2 {
			t.Fatalf("empty answer for %d = %x", max, none)
		}
		if got, total, _, err := smb2.DecodeSnapshots(none); err != nil || len(got) != 0 || total != 0 {
			t.Fatalf("got %v %d %v", got, total, err)
		}
	}
	if _, _, _, err := smb2.DecodeSnapshots(b[:11]); err == nil {
		t.Fatal("decoded truncated header")
	}
	// A token without its terminator ends at the buffer end.
	cut := bytes.Clone(b[:12+10])
	le.PutUint32(cut[8:], 10)
	if got, _, _, err := smb2.DecodeSnapshots(cut); err != nil || len(got) != 1 || got[0] != "@GMT-" {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestRanges(t *testing.T) {
	rs := []smb2.Range{{0, 4096}, {1 << 20, 512}}
	b := smb2.EncodeRanges(rs)
	if len(b) != 32 || le.Uint64(b[16:]) != 1<<20 {
		t.Fatalf("ranges = %x", b)
	}
	got, err := smb2.DecodeRanges(b)
	if err != nil || !reflect.DeepEqual(got, rs) {
		t.Fatalf("got %v %v", got, err)
	}
	if _, err := smb2.DecodeRanges(b[:31]); !errors.Is(err, smb2.ErrMalformed) {
		t.Fatalf("err = %v", err)
	}
}

func TestDFSReferral(t *testing.T) {
	t.Run("Request", func(t *testing.T) {
		b := smb2.EncodeDFSReferralRequest(`\srv\dfs`)
		// MS-DFSC 2.2.2: MaxReferralLevel then a NUL-terminated name.
		if le.Uint16(b) != 4 || !bytes.HasSuffix(b, []byte{0, 0}) {
			t.Fatalf("request = %x", b)
		}
		lvl, path, err := smb2.DecodeDFSReferralRequest(b)
		if err != nil || lvl != 4 || path != `\srv\dfs` {
			t.Fatalf("got %d %q %v", lvl, path, err)
		}
		if _, _, err := smb2.DecodeDFSReferralRequest([]byte{4}); !errors.Is(err, smb2.ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	refs := []smb2.DFSReferral{
		{Version: 3, ServerType: 1, TTL: 300, Path: `\srv\dfs`, Target: `\srv\share`},
		{Version: 3, ServerType: 0, TTL: 600, Path: `\srv\dfs`, Target: `\other\share`},
	}
	t.Run("ResponseV3", func(t *testing.T) {
		b := smb2.EncodeDFSReferralResponse(8, refs)
		// MS-DFSC 2.2.4: PathConsumed in bytes; 2.2.5.3: 34-byte V3 entries.
		if le.Uint16(b) != 16 || le.Uint16(b[2:]) != 2 || le.Uint16(b[8:]) != 3 || le.Uint16(b[10:]) != 34 {
			t.Fatalf("response = %x", b[:12])
		}
		consumed, got, err := smb2.DecodeDFSReferralResponse(b)
		if err != nil || consumed != 8 || !reflect.DeepEqual(got, refs) {
			t.Fatalf("got %d %+v %v", consumed, got, err)
		}
	})
	t.Run("ResponseV2", func(t *testing.T) {
		// MS-DFSC 2.2.5.2: Proximity sits before TimeToLive.
		b := le.AppendUint16(nil, 0)
		b = le.AppendUint16(b, 1)
		b = le.AppendUint32(b, 0)
		b = le.AppendUint16(b, 2)
		b = le.AppendUint16(b, 22)
		b = le.AppendUint16(b, 1)
		b = le.AppendUint16(b, 0)
		b = le.AppendUint32(b, 99)
		b = le.AppendUint32(b, 300)
		b = le.AppendUint16(b, 22)
		b = le.AppendUint16(b, 22)
		b = le.AppendUint16(b, 1000) // past the end: empty target
		b = append(b, smb2.EncodeUTF16(`\a`)...)
		_, got, err := smb2.DecodeDFSReferralResponse(append(b, 0, 0))
		want := []smb2.DFSReferral{{Version: 2, ServerType: 1, TTL: 300, Path: `\a`}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("NameListReferral", func(t *testing.T) {
		b := smb2.EncodeDFSReferralResponse(0, []smb2.DFSReferral{{Version: 3, Flags: 2, TTL: 1}})
		_, got, err := smb2.DecodeDFSReferralResponse(b)
		if err != nil || got[0].Path != "" || got[0].Flags != 2 {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("NameLists", func(t *testing.T) {
		// Samba AD's DC referral for \GOSMBAD: SpecialName then one
		// ExpandedName, MS-DFSC 2.2.5.3.2.
		samba, _ := hex.DecodeString("000001000000000003002200000002005802000022000100320000000000000000000000" +
			"00000000000047004f0053004d004200410044000000" + "5c0044004300" + "0000")
		lists := []smb2.DFSReferral{
			{Version: 3, Flags: 2, TTL: 600, Path: `\corp`, Names: []string{`\dc1`, `\dc2`}},
			{Version: 3, Flags: 2, TTL: 600, Path: `\corp.test`},
		}
		for _, tt := range []struct {
			name string
			in   []byte
			want []smb2.DFSReferral
		}{
			{"RoundTrip", smb2.EncodeDFSReferralResponse(0, lists), lists},
			{"Samba", samba, []smb2.DFSReferral{{Version: 3, Flags: 2, TTL: 600, Path: "GOSMBAD", Names: []string{`\DC`}}}},
			{"Unterminated", samba[:len(samba)-2], []smb2.DFSReferral{{Version: 3, Flags: 2, TTL: 600, Path: "GOSMBAD", Names: []string{`\DC`}}}},
			{"Truncated", samba[:len(samba)-6], []smb2.DFSReferral{{Version: 3, Flags: 2, TTL: 600, Path: "GOSMBAD", Names: []string{`\`}}}},
		} {
			t.Run(tt.name, func(t *testing.T) {
				_, got, err := smb2.DecodeDFSReferralResponse(tt.in)
				if err != nil || !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("got %+v %v", got, err)
				}
			})
		}
	})
	t.Run("BadVersion", func(t *testing.T) {
		b := smb2.EncodeDFSReferralResponse(0, refs)
		le.PutUint16(b[8:], 1)
		if _, _, err := smb2.DecodeDFSReferralResponse(b); !errors.Is(err, smb2.ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("Truncated", func(t *testing.T) {
		if _, _, err := smb2.DecodeDFSReferralResponse(smb2.EncodeDFSReferralResponse(0, refs)[:12]); err == nil {
			t.Fatal("decoded truncated entry")
		}
	})
}

func TestUTF16(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   []byte
		want string
	}{
		{"Plain", []byte{'a', 0, 'b', 0}, "ab"},
		{"Terminated", []byte{'a', 0, 0, 0, 'b', 0}, "a"},
		{"OddTrailingByte", []byte{'a', 0, 'b'}, "a"},
		{"Surrogates", smb2.EncodeUTF16("\U0001F600"), "\U0001F600"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := smb2.DecodeUTF16(tt.in); got != tt.want {
				t.Fatalf("got %q", got)
			}
		})
	}
	if b := smb2.EncodeUTF16("é"); !bytes.Equal(b, []byte{0xe9, 0}) {
		t.Fatalf("EncodeUTF16 = %x", b)
	}
}

func TestStrings(t *testing.T) {
	for _, tt := range []struct {
		got, want string
	}{
		{smb2.Negotiate.String(), "NEGOTIATE"},
		{smb2.OplockBreak.String(), "OPLOCK_BREAK"},
		{smb2.ServerToClientNotification.String(), "SERVER_TO_CLIENT_NOTIFICATION"},
		{smb2.Command(0x13).String(), "SERVER_TO_CLIENT_NOTIFICATION"},
		{smb2.Command(0x14).String(), "UNKNOWN"},
		{smb2.SMB202.String(), "2.0.2"},
		{smb2.SMB210.String(), "2.1"},
		{smb2.SMB300.String(), "3.0"},
		{smb2.SMB302.String(), "3.0.2"},
		{smb2.SMB311.String(), "3.1.1"},
		{smb2.SMB2Wild.String(), "2.???"},
		{smb2.SMB1Magic.String(), "unknown"},
		{smb2.StatusAccessDenied.Error(), "STATUS_ACCESS_DENIED"},
		{smb2.Status(0xC0FFEE00).Error(), "NTSTATUS 0xc0ffee00"},
	} {
		if tt.got != tt.want {
			t.Errorf("got %q, want %q", tt.got, tt.want)
		}
	}
}

func TestStatus(t *testing.T) {
	// MS-ERREF 2.3.1 values.
	for _, tt := range []struct {
		name string
		s    smb2.Status
		want uint32
		err  bool
	}{
		{"Success", smb2.StatusSuccess, 0x00000000, false},
		{"Pending", smb2.StatusPending, 0x00000103, false},
		{"BufferOverflow", smb2.StatusBufferOverflow, 0x80000005, false},
		{"StoppedOnSymlink", smb2.StatusStoppedOnSymlink, 0x8000002D, false},
		{"MoreProcessingRequired", smb2.StatusMoreProcessingRequired, 0xC0000016, true},
		{"ObjectNameNotFound", smb2.StatusObjectNameNotFound, 0xC0000034, true},
		{"NotADirectory", smb2.StatusNotADirectory, 0xC0000103, true},
		{"NetworkSessionExpired", smb2.StatusNetworkSessionExpired, 0xC000035C, true},
		{"InvalidLockRange", smb2.StatusInvalidLockRange, 0xC00001A1, true},
		{"SecurityStreamIsInconsistent", smb2.StatusSecurityStreamIsInconsistent, 0xC00001A0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.s.IsError() != tt.err {
				t.Fatalf("IsError = %v", tt.s.IsError())
			}
			if uint32(tt.s) != tt.want {
				t.Fatalf("%s is 0x%08x, MS-ERREF says 0x%08x", tt.s.Error(), uint32(tt.s), tt.want)
			}
		})
	}
}

func TestNFSReparse(t *testing.T) {
	r := smb2.NFSReparse{Type: smb2.NFSSpecFileChr, Data: []byte{1, 0, 0, 0, 2, 0, 0, 0}}
	b := r.Encode()
	want := []byte{0x14, 0, 0, 0x80, 16, 0, 0, 0, 0x43, 0x48, 0x52, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0}
	if !bytes.Equal(b, want) {
		t.Fatalf("encoded %x", b)
	}
	got, err := smb2.DecodeNFSReparse(b)
	if err != nil || got.Type != r.Type || !bytes.Equal(got.Data, r.Data) {
		t.Fatalf("got %+v %v", got, err)
	}
	for name, b := range map[string][]byte{
		"BadTag":      append([]byte{0xc, 0, 0, 0xa0}, b[4:]...),
		"LengthShort": {0x14, 0, 0, 0x80, 4, 0, 0, 0, 1, 2, 3, 4},
		"PastEnd":     b[:len(b)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := smb2.DecodeNFSReparse(b); !errors.Is(err, smb2.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
