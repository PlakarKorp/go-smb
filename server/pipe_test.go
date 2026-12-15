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
	"testing"

	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
)

func pipeReq(name string) *smb2.CreateRequest {
	return &smb2.CreateRequest{ImpersonationLevel: smb2.Impersonation, DesiredAccess: smb2.GenericRead | smb2.GenericWrite,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite, CreateDisposition: smb2.FileOpen, Name: name}
}

func connectIPC(t *testing.T, addr string) *client {
	t.Helper()
	c := dial(t, addr)
	want(t, c.negotiate(c.negReq()), 0)
	want(t, c.login(ntlmUser(testUser, testPass)), 0)
	want(t, c.treeConnect("IPC$"), 0)
	return c
}

// rpcType returns the PDU type of the first PDU in b.
func rpcType(t *testing.T, b []byte) uint8 {
	t.Helper()
	h, _, err := dcerpc.ParseHeader(b)
	if err != nil {
		t.Fatalf("rpc: %v", err)
	}
	return h.Type
}

func TestPipe(t *testing.T) {
	_, addr := newServer(t, func(s *server.Server) {
		for i := range 60 {
			s.Shares = append(s.Shares, &server.Share{Name: "share-with-a-long-name-" + string(rune('a'+i%26)) + string(rune('a'+i/26)),
				Comment: "a comment long enough to make the share list span several fragments"})
		}
	})
	bind := func(iface dcerpc.SyntaxID, transfer ...dcerpc.SyntaxID) []byte {
		return (&dcerpc.Bind{CallID: 1, Abstract: iface, Transfer: transfer}).Encode(dcerpc.PTypeBind)
	}
	feature := dcerpc.SyntaxID{UUID: dcerpc.BindTimeFeatures}

	t.Run("unknown pipe", func(t *testing.T) {
		c := connectIPC(t, addr)
		st, _ := c.open(pipeReq(`\pipe\nope`))
		want(t, st, smb2.StatusObjectNameNotFound)
	})

	tests := []struct {
		name  string
		in    [][]byte
		ptype uint8
	}{
		{"bind", [][]byte{bind(dcerpc.SRVSVC, dcerpc.NDR20)}, dcerpc.PTypeBindAck},
		{"bind wrong transfer", [][]byte{bind(dcerpc.SRVSVC, dcerpc.SyntaxID{UUID: dcerpc.ParseUUID("01234567-0000-0000-0000-000000000000")})}, dcerpc.PTypeBindAck},
		{"bind wrong interface with features", [][]byte{bind(dcerpc.WKSSVC, feature)}, dcerpc.PTypeBindAck},
		{"alter context", [][]byte{(&dcerpc.Bind{CallID: 1, Abstract: dcerpc.SRVSVC, Transfer: []dcerpc.SyntaxID{dcerpc.NDR20}}).Encode(dcerpc.PTypeAlterCtx)}, dcerpc.PTypeAlterCtxRsp},
		{"bad bind body", [][]byte{truncPDU(bind(dcerpc.SRVSVC), 20)}, dcerpc.PTypeFault},
		{"call unbound", [][]byte{dcerpc.EncodeRequest(2, 7, dcerpc.OpNetrShareEnum, nil)}, dcerpc.PTypeFault},
		{"bad request body", [][]byte{truncPDU(dcerpc.EncodeRequest(2, 0, 0, nil), 18)}, dcerpc.PTypeFault},
		{"unknown pdu", [][]byte{func() []byte {
			b := bind(dcerpc.SRVSVC, dcerpc.NDR20)
			b[2] = 99
			return b
		}()}, dcerpc.PTypeFault},
		{"share enum", [][]byte{bind(dcerpc.SRVSVC, dcerpc.NDR20),
			dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareEnum, dcerpc.EncodeShareEnumRequest(`\\x`))}, dcerpc.PTypeResponse},
		{"share enum bad stub", [][]byte{bind(dcerpc.SRVSVC, dcerpc.NDR20),
			dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareEnum, []byte{1})}, dcerpc.PTypeFault},
		{"share get info", [][]byte{bind(dcerpc.SRVSVC, dcerpc.NDR20),
			dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareGetInfo, dcerpc.EncodeShareGetInfoRequest(`\\x`, "DATA", 1))}, dcerpc.PTypeResponse},
		{"share get info unknown", [][]byte{bind(dcerpc.SRVSVC, dcerpc.NDR20),
			dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareGetInfo, dcerpc.EncodeShareGetInfoRequest(`\\x`, "nope", 1))}, dcerpc.PTypeResponse},
		{"share get info bad stub", [][]byte{bind(dcerpc.SRVSVC, dcerpc.NDR20),
			dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareGetInfo, []byte{1})}, dcerpc.PTypeFault},
		{"server get info", [][]byte{bind(dcerpc.SRVSVC, dcerpc.NDR20),
			dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrServerGetInfo, dcerpc.EncodeServerGetInfoRequest(`\\x`))}, dcerpc.PTypeResponse},
		{"unknown opnum", [][]byte{bind(dcerpc.SRVSVC, dcerpc.NDR20), dcerpc.EncodeRequest(2, 0, 99, nil)}, dcerpc.PTypeFault},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connectIPC(t, addr)
			fid := c.mustOpen(pipeReq(`srvsvc`))
			var out []byte
			for _, in := range tt.in {
				h, resp := c.ioctl(fid, smb2.FSCTLPipeTransceive, in, 1<<16)
				if h.Status != 0 && h.Status != smb2.StatusBufferOverflow {
					t.Fatalf("transceive: %v", h.Status)
				}
				ir, err := smb2.DecodeIoctlResponse(resp)
				if err != nil {
					t.Fatal(err)
				}
				out = ir.Output
			}
			if got := rpcType(t, out); got != tt.ptype {
				t.Fatalf("pdu type %d, want %d", got, tt.ptype)
			}
		})
	}

	t.Run("write then read", func(t *testing.T) {
		c := connectIPC(t, addr)
		fid := c.mustOpen(pipeReq(`\pipe\srvsvc`))
		read := func(n uint32) (smb2.Status, int) {
			h, resp := c.call(smb2.Read, (&smb2.ReadRequest{FileID: fid, Length: n}).Encode())
			if h.Status != 0 && h.Status != smb2.StatusBufferOverflow {
				return h.Status, 0
			}
			rr, err := smb2.DecodeReadResponse(resp)
			if err != nil {
				t.Fatal(err)
			}
			return h.Status, len(rr.Data)
		}
		want(t, c.writeAt(fid, 0, bind(dcerpc.SRVSVC, dcerpc.NDR20)), 0)
		want(t, c.writeAt(fid, 0, dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareEnum, dcerpc.EncodeShareEnumRequest(`\\x`))), 0)
		h, resp := c.queryInfo(fid, smb2.InfoFile, smb2.FileStandardInformation, 100)
		want(t, h.Status, 0)
		br, _ := smb2.DecodeBufferResponse(resp)
		si, err := smb2.DecodeFileStandardInfo(br.Buffer)
		if err != nil || si.EndOfFile == 0 {
			t.Fatalf("standard info %v %+v", err, si)
		}
		h, _ = c.queryInfo(fid, smb2.InfoFile, smb2.FileBasicInformation, 100)
		want(t, h.Status, smb2.StatusInvalidInfoClass)
		h, _ = c.ioctl(fid, smb2.FSCTLPipePeek, nil, 100)
		want(t, h.Status, 0)
		st, n := read(10)
		want(t, st, smb2.StatusBufferOverflow)
		if n != 10 {
			t.Fatalf("read %d", n)
		}
		for st == smb2.StatusBufferOverflow {
			st, _ = read(1 << 16)
		}
		want(t, st, 0)
		want(t, c.writeAt(fid, 0, []byte{5, 0, 0}), smb2.StatusInvalidParameter)
		h, _ = c.ioctl(fid, smb2.FSCTLPipeTransceive, []byte{5, 0}, 100)
		want(t, h.Status, smb2.StatusInvalidParameter)
		h, _ = c.ioctl(fid, smb2.FSCTLSrvRequestResumeKey, nil, 100)
		want(t, h.Status, smb2.StatusInvalidDeviceRequest)
		want(t, c.setInfo(fid, smb2.InfoFile, smb2.FilePositionInformation, make([]byte, 8)), smb2.StatusNotSupported)
		want(t, c.status(smb2.Lock, (&smb2.LockRequest{FileID: fid, Locks: []smb2.LockElement{{Length: 1, Flags: smb2.LockFlagExclusive}}}).Encode()),
			smb2.StatusInvalidDeviceRequest)
		want(t, c.status(smb2.Close, (&smb2.CloseRequest{Flags: smb2.CloseFlagPostQueryAttrib, FileID: fid}).Encode()), 0)
	})

	t.Run("output limit", func(t *testing.T) {
		c := connectIPC(t, addr)
		fid := c.mustOpen(pipeReq(`srvsvc`))
		want(t, c.writeAt(fid, 0, bind(dcerpc.SRVSVC, dcerpc.NDR20)), 0)
		req := dcerpc.EncodeRequest(2, 0, dcerpc.OpNetrShareEnum, dcerpc.EncodeShareEnumRequest(`\\x`))
		var batch []byte
		for len(batch) < 64<<10 {
			batch = append(batch, req...)
		}
		st := smb2.Status(0)
		for range 64 {
			if st = c.writeAt(fid, 0, batch); st != 0 {
				break
			}
		}
		want(t, st, smb2.StatusInvalidParameter)
	})
}

// A READ on an empty pipe waits for output, as a client posting its READ
// before its WRITE expects; closing the pipe or cancelling ends it.
func TestPipeReadWaits(t *testing.T) {
	_, addr := newServer(t, nil)
	bind := (&dcerpc.Bind{CallID: 1, Abstract: dcerpc.SRVSVC, Transfer: []dcerpc.SyntaxID{dcerpc.NDR20}}).Encode(dcerpc.PTypeBind)
	start := func(t *testing.T) (*client, smb2.FileID, uint64) {
		c := connectIPC(t, addr)
		fid := c.mustOpen(pipeReq("srvsvc"))
		msg := c.build(smb2.Read, (&smb2.ReadRequest{FileID: fid, Length: 1024}).Encode())
		c.write(msg)
		id := hdr(t, msg).MessageID
		c.lastAsync = c.interim(id)
		return c, fid, id
	}
	t.Run("output arrives", func(t *testing.T) {
		c, fid, id := start(t)
		want(t, c.writeAt(fid, 0, bind), 0)
		h, resp := c.recv(id)
		want(t, h.Status, 0)
		rr, err := smb2.DecodeReadResponse(resp)
		if err != nil || rpcType(t, rr.Data) != dcerpc.PTypeBindAck {
			t.Fatal(err)
		}
	})
	t.Run("pipe closed", func(t *testing.T) {
		c, fid, id := start(t)
		want(t, c.closeFile(fid), 0)
		h, _ := c.recv(id)
		want(t, h.Status, smb2.StatusPipeBroken)
	})
	t.Run("cancelled", func(t *testing.T) {
		c, _, id := start(t)
		c.write(c.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) {
			h.Flags, h.AsyncID, h.MessageID, h.CreditCharge = smb2.FlagAsyncCommand, c.lastAsync, id, 0
		}))
		h, _ := c.recv(id)
		want(t, h.Status, smb2.StatusCancelled)
	})
}

// truncPDU cuts a PDU to n bytes and fixes its frag_length.
func truncPDU(b []byte, n int) []byte {
	b = append([]byte(nil), b[:n]...)
	le.PutUint16(b[8:], uint16(n))
	return b
}

// Pipe names are case-insensitive like every other name on IPC$.
func TestPipeNameCase(t *testing.T) {
	_, addr := newServer(t, nil)
	c := connectIPC(t, addr)
	c.mustOpen(pipeReq(`\PIPE\srvsvc`))
}
