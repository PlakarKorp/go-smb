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

package server

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/smb2"
)

const (
	maxFrag       = 4280
	maxPipeOutput = 1 << 20
	nerrNetName   = 2310
)

// pipe is a named pipe on IPC$ running DCE/RPC.
type pipe struct {
	srv    *Server
	sess   *session
	name   string
	ifaces []dcerpc.SyntaxID

	mu         sync.Mutex
	bound      map[uint16]dcerpc.SyntaxID
	out        []byte
	handles    map[dcerpc.PolicyHandle]any
	lastHandle uint32
	ready      chan struct{}
	closed     bool
}

// pipes are the pipes served and the interfaces each binds to; dssetup
// lives on the lsarpc pipe, which Windows also calls lsass.
var pipes = map[string][]dcerpc.SyntaxID{
	"srvsvc": {dcerpc.SRVSVC},
	"wkssvc": {dcerpc.WKSSVC},
	"lsarpc": {dcerpc.LSARPC, dcerpc.DSSETUP},
	"lsass":  {dcerpc.LSARPC, dcerpc.DSSETUP},
	"samr":   {dcerpc.SAMR},
}

func (c *conn) openPipe(r *request, req *smb2.CreateRequest) reply {
	name := strings.TrimPrefix(strings.ToLower(strings.Trim(req.Name, `\`)), `pipe\`)
	ifaces, ok := pipes[name]
	if !ok {
		return fail(smb2.StatusObjectNameNotFound)
	}
	o := &open{tree: r.tree, sess: r.sess, name: name, access: mapAccess(req.DesiredAccess, false), user: r.sess.user,
		pipe: &pipe{srv: c.srv, sess: r.sess, name: name, ifaces: ifaces, bound: map[uint16]dcerpc.SyntaxID{},
			handles: map[dcerpc.PolicyHandle]any{}}}
	st := &c.srv.state
	st.mu.Lock()
	o.id = st.id()
	le.PutUint64(o.fid[:8], o.id)
	le.PutUint64(o.fid[8:], o.id)
	st.opens[o.id] = o
	st.mu.Unlock()
	resp := &smb2.CreateResponse{CreateAction: smb2.FileOpened, FileAttributes: smb2.FileAttributeNormal, FileID: o.fid}
	fid := o.fid
	return reply{body: resp.Encode(), fileID: &fid}
}

func (p *pipe) write(r *request, req *smb2.WriteRequest) reply {
	if err := p.process(req.Data); err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	return ok((&smb2.WriteResponse{Count: uint32(len(req.Data))}).Encode())
}

// read returns pending output or, as named pipes do, waits for some: a
// client may post its READ before the WRITE it answers.
func (p *pipe) read(r *request, req *smb2.ReadRequest) reply {
	rep, ready := p.readNow(req.Length)
	if ready == nil {
		return rep
	}
	return r.goAsync(func(ctx context.Context) reply {
		for {
			select {
			case <-ctx.Done():
				return fail(smb2.StatusCancelled)
			case <-ready:
			}
			if rep, ready = p.readNow(req.Length); ready == nil {
				return rep
			}
		}
	})
}

// readNow returns the reply to a read or, on an empty pipe, a channel
// ready once output is queued or the pipe closes.
func (p *pipe) readNow(n uint32) (reply, <-chan struct{}) {
	data, st, ready := p.next(n)
	switch st {
	case smb2.StatusPipeEmpty:
		return reply{}, ready
	case 0, smb2.StatusBufferOverflow:
		return reply{status: st, body: (&smb2.ReadResponse{Data: data}).Encode()}, nil
	}
	return fail(st), nil
}

// wake readies the readers waiting; p.mu is held.
func (p *pipe) wake() {
	if p.ready != nil {
		close(p.ready)
		p.ready = nil
	}
}

// close fails the reads waiting on the pipe.
func (p *pipe) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.wake()
}

func (p *pipe) transceive(in []byte, max uint32) ([]byte, smb2.Status) {
	if err := p.process(in); err != nil {
		return nil, smb2.StatusInvalidParameter
	}
	return p.take(max)
}

func (p *pipe) peek() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := le.AppendUint32(nil, 3) // FILE_PIPE_CONNECTED_STATE
	b = le.AppendUint32(b, uint32(len(p.out)))
	b = le.AppendUint32(b, 1)
	return le.AppendUint32(b, uint32(len(p.out)))
}

// take returns up to n bytes of pending output, signalling more with
// STATUS_BUFFER_OVERFLOW as message-mode pipes do.
func (p *pipe) take(n uint32) ([]byte, smb2.Status) {
	data, st, _ := p.next(n)
	return data, st
}

// next is take that, on an empty pipe, also returns the channel wake
// closes, so a reader cannot miss output queued after it looked.
func (p *pipe) next(n uint32) ([]byte, smb2.Status, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case len(p.out) == 0 && p.closed:
		return nil, smb2.StatusPipeBroken, nil
	case len(p.out) == 0:
		if p.ready == nil {
			p.ready = make(chan struct{})
		}
		return nil, smb2.StatusPipeEmpty, p.ready
	}
	k := min(int(n), len(p.out))
	data := append([]byte(nil), p.out[:k]...)
	p.out = p.out[k:]
	if len(p.out) > 0 {
		return data, smb2.StatusBufferOverflow, nil
	}
	return data, 0, nil
}

func (p *pipe) queryInfo(req *smb2.QueryInfoRequest) reply {
	if req.FileInfoClass != smb2.FileStandardInformation {
		return fail(smb2.StatusInvalidInfoClass)
	}
	p.mu.Lock()
	n := uint64(len(p.out))
	p.mu.Unlock()
	return ok((&smb2.BufferResponse{Buffer: (&smb2.FileStandardInfo{AllocationSize: 4096, EndOfFile: n, NumberOfLinks: 1, DeletePending: true}).Encode()}).Encode())
}

// process runs the PDUs in data and queues their responses.
func (p *pipe) process(data []byte) error {
	for len(data) > 0 {
		h, body, err := dcerpc.ParseHeader(data)
		if err != nil {
			return err
		}
		n := dcerpc.FragLength(data)
		data = data[n:]
		var out []byte
		switch h.Type {
		case dcerpc.PTypeBind, dcerpc.PTypeAlterCtx:
			out = p.bind(h, body)
		case dcerpc.PTypeRequest:
			out = p.call(h, body)
		default:
			out = dcerpc.EncodeFault(h.CallID, 0, dcerpc.FaultProtoError)
		}
		p.mu.Lock()
		if len(p.out)+len(out) > maxPipeOutput {
			p.mu.Unlock()
			return dcerpc.ErrMalformed
		}
		p.out = append(p.out, out...)
		p.wake()
		p.mu.Unlock()
	}
	return nil
}

func (p *pipe) bind(h dcerpc.Header, body []byte) []byte {
	assoc, ctxs, err := dcerpc.ParseBind(body)
	if err != nil {
		return dcerpc.EncodeFault(h.CallID, 0, dcerpc.FaultProtoError)
	}
	if assoc == 0 {
		assoc = 0x1234
	}
	var results []dcerpc.BindResult
	for _, c := range ctxs {
		res := dcerpc.BindResult{Result: 2, Reason: 1}
		if slices.Contains(p.ifaces, c.Abstract) {
			for _, t := range c.Transfer {
				if t == dcerpc.NDR20 {
					res = dcerpc.BindResult{Result: 0, Transfer: dcerpc.NDR20}
					p.mu.Lock()
					p.bound[c.ID] = c.Abstract
					p.mu.Unlock()
					break
				}
			}
			if res.Result != 0 {
				res.Reason = 2
			}
		}
		for _, t := range c.Transfer {
			if t.UUID == dcerpc.BindTimeFeatures {
				res = dcerpc.BindResult{Result: 3, Reason: 0}
			}
		}
		results = append(results, res)
	}
	ptype, port := uint8(dcerpc.PTypeBindAck), `\PIPE\`+p.name
	if h.Type == dcerpc.PTypeAlterCtx {
		ptype, port = dcerpc.PTypeAlterCtxRsp, ""
	}
	return dcerpc.EncodeBindAck(ptype, h.CallID, assoc, port, results)
}

func (p *pipe) call(h dcerpc.Header, body []byte) []byte {
	ctxID, opnum, stub, err := dcerpc.ParseRequest(body)
	if err != nil {
		return dcerpc.EncodeFault(h.CallID, 0, dcerpc.FaultProtoError)
	}
	p.mu.Lock()
	iface, bound := p.bound[ctxID]
	p.mu.Unlock()
	if !bound {
		return dcerpc.EncodeFault(h.CallID, ctxID, dcerpc.FaultUnkIf)
	}
	var resp []byte
	fault := uint32(dcerpc.FaultOpRangeError)
	switch iface {
	case dcerpc.SRVSVC:
		resp, fault = p.srvsvc(opnum, stub)
	case dcerpc.LSARPC:
		resp, fault = p.lsarpc(opnum, stub)
	case dcerpc.DSSETUP:
		resp, fault = p.dssetup(opnum, stub)
	case dcerpc.SAMR:
		resp, fault = p.samr(opnum, stub)
	}
	if fault != 0 {
		return dcerpc.EncodeFault(h.CallID, ctxID, fault)
	}
	var out []byte
	for _, frag := range dcerpc.EncodeResponse(h.CallID, ctxID, resp, maxFrag) {
		out = append(out, frag...)
	}
	return out
}

// srvsvc answers a srvsvc call, or names the fault to answer it with.
func (p *pipe) srvsvc(opnum uint16, stub []byte) ([]byte, uint32) {
	switch opnum {
	case dcerpc.OpNetrShareEnum:
		level, err := dcerpc.ParseShareEnumRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		if level != 0 && level != 1 {
			level = 1
		}
		return dcerpc.EncodeShareEnumResponse(level, p.srv.shareInfos()), 0
	case dcerpc.OpNetrShareGetInfo:
		name, level, err := dcerpc.ParseShareGetInfoRequest(stub)
		if err != nil {
			return nil, dcerpc.FaultProtoError
		}
		for _, s := range p.srv.shareInfos() {
			if strings.EqualFold(s.Name, name) {
				return dcerpc.EncodeShareGetInfoResponse(level, &s, 0), 0
			}
		}
		return dcerpc.EncodeShareGetInfoResponse(level, nil, nerrNetName), 0
	case dcerpc.OpNetrServerGetInfo:
		return dcerpc.EncodeServerGetInfoResponse(&dcerpc.ServerInfo{PlatformID: 500, Name: strings.ToUpper(p.srv.Name),
			VersionMajor: 10, VersionMinor: 0, Type: 0x00009003, Comment: "go-smb"}), 0
	}
	return nil, dcerpc.FaultOpRangeError
}

func (s *Server) shareInfos() []dcerpc.ShareInfo {
	var out []dcerpc.ShareInfo
	for _, sh := range s.Shares {
		out = append(out, dcerpc.ShareInfo{Name: sh.Name, Type: dcerpc.STypeDisktree, Comment: sh.Comment})
	}
	return append(out, dcerpc.ShareInfo{Name: "IPC$", Type: dcerpc.STypeIPC | dcerpc.STypeSpecial, Comment: "IPC Service"})
}
