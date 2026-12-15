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
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/PlakarKorp/go-smb/smb2"
)

func readResp(s string) []byte { return (&smb2.ReadResponse{Data: []byte(s)}).Encode() }

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errBoom }

func snapshots(tokens ...string) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		req, _ := smb2.DecodeIoctlRequest(msg)
		f.reply(h, smb2.StatusSuccess, ioctlOut(smb2.EncodeSnapshots(tokens, int(req.MaxOutputResponse))))
	}
}

func TestFile(t *testing.T) {
	denied := fail(smb2.StatusAccessDenied)
	resumeKey := ok(ioctlOut(make([]byte, 24)))
	copied := func(n uint32) responder {
		return ok(ioctlOut((&smb2.CopychunkResponse{TotalBytesWritten: n}).Encode()))
	}
	copyTo := func(ctx context.Context, f *File) (any, error) { return f.CopyTo(ctx, f, 0, 100, 10) }
	ctl := func(m map[uint32]responder) script { return script{smb2.Ioctl: ioctls(m)} }
	pipe := ok(treeResp(smb2.ShareTypePipe, 0))
	gmt := "@GMT-2024.01.02-03.04.05"

	runOps(t, []opCase{
		{name: "create malformed", sc: script{smb2.Create: ok([]byte{1})}, err: smb2.ErrMalformed,
			run: func(ctx context.Context, sh *Share) (any, error) { return only2(sh.Open(ctx, "f")) }},
		{name: "reopen refused", sc: script{smb2.Create: seq(ok((&smb2.CreateResponse{}).Encode()), denied)},
			err: smb2.StatusAccessDenied, run: onFile(func(ctx context.Context, f *File) (any, error) {
				return only2(f.sh.Reopen(ctx, f))
			})},
		{name: "reopen malformed", sc: script{smb2.Create: seq(ok((&smb2.CreateResponse{}).Encode()), ok([]byte{1}))},
			err: smb2.ErrMalformed, run: onFile(func(ctx context.Context, f *File) (any, error) {
				return only2(f.sh.Reopen(ctx, f))
			})},
		{name: "read at negative offset", err: fs.ErrInvalid, run: onFile(func(ctx context.Context, f *File) (any, error) {
			return f.ReadAt(make([]byte, 1), -1)
		}), want: 0},
		{name: "read refused", sc: script{smb2.Read: denied}, err: smb2.StatusAccessDenied, want: 0,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.ReadAt(make([]byte, 1), 0) })},
		{name: "read malformed", sc: script{smb2.Read: ok([]byte{1})}, err: smb2.ErrMalformed, want: 0,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.ReadAt(make([]byte, 1), 0) })},
		{name: "short read on a pipe", sc: script{smb2.TreeConnect: pipe, smb2.Read: ok(readResp("abc"))}, want: 3,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.ReadAt(make([]byte, 10), 0) })},
		{name: "write at negative offset", err: fs.ErrInvalid, want: 0,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.WriteAt([]byte("x"), -1) })},
		{name: "write malformed", sc: script{smb2.Write: ok([]byte{1})}, err: smb2.ErrMalformed, want: 0,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.WriteAt([]byte("x"), 0) })},
		{name: "short write", sc: script{smb2.Write: ok((&smb2.WriteResponse{Count: 1}).Encode())}, err: io.ErrShortWrite,
			want: 1, run: onFile(func(ctx context.Context, f *File) (any, error) { return f.WriteAt([]byte("xyz"), 0) })},
		{name: "append without stat", sc: script{smb2.QueryInfo: denied}, err: smb2.StatusAccessDenied, want: 0,
			run: func(ctx context.Context, sh *Share) (any, error) {
				f, err := sh.OpenFile(ctx, "f", os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					return nil, err
				}
				return f.Write([]byte("x"))
			}},
		{name: "seek end without stat", sc: script{smb2.QueryInfo: denied}, err: smb2.StatusAccessDenied, want: int64(0),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.Seek(0, io.SeekEnd) })},
		{name: "read from", want: int64(5),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.ReadFrom(strings.NewReader("hello")) })},
		{name: "read from: write refused", sc: script{smb2.Write: denied}, err: smb2.StatusAccessDenied, want: int64(0),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.ReadFrom(strings.NewReader("hello")) })},
		{name: "read from: reader fails", err: errBoom, want: int64(0),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.ReadFrom(iotest.ErrReader(errBoom)) })},
		{name: "write to: writer fails", sc: script{smb2.Read: ok(readResp("abc"))}, err: errBoom, want: int64(0),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.WriteTo(failWriter{}) })},
		{name: "write to: read refused", sc: script{smb2.Read: denied}, err: smb2.StatusAccessDenied, want: int64(0),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.WriteTo(io.Discard) })},
		{name: "query info malformed", sc: script{smb2.QueryInfo: ok([]byte{1})}, err: smb2.ErrMalformed,
			run: onFile(func(ctx context.Context, f *File) (any, error) {
				return only2(f.QueryInfo(ctx, smb2.InfoFile, smb2.FileAllInformation, 0, nil, 4096))
			})},
		{name: "stat refused", sc: script{smb2.QueryInfo: denied}, err: smb2.StatusAccessDenied,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.Stat()) })},
		{name: "stat malformed", sc: script{smb2.QueryInfo: ok(buffer([]byte{1}))}, err: smb2.ErrMalformed,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.Stat()) })},
		{name: "truncate negative", err: fs.ErrInvalid,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only(f.Truncate(-1)) })},
		{name: "no EAs", sc: script{smb2.QueryInfo: fail(smb2.StatusNoEasOnFile)}, want: []smb2.EA(nil),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.EAs(ctx) })},
		{name: "EAs refused", sc: script{smb2.QueryInfo: denied}, err: smb2.StatusAccessDenied,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.EAs(ctx)) })},
		{name: "streams refused", sc: script{smb2.QueryInfo: denied}, err: smb2.StatusAccessDenied,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.Streams(ctx)) })},
		{name: "notify enum dir", sc: script{smb2.ChangeNotify: fail(smb2.StatusNotifyEnumDir)}, want: []smb2.NotifyEvent(nil),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.Notify(ctx, 0, true) })},
		{name: "notify malformed", sc: script{smb2.ChangeNotify: ok([]byte{1})}, err: smb2.ErrMalformed,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.Notify(ctx, 0, false)) })},
		{name: "transact", want: "abcdef", sc: script{
			smb2.Ioctl: reply(smb2.StatusBufferOverflow, ioctlOut([]byte("ab"))),
			smb2.Read:  seq(reply(smb2.StatusBufferOverflow, readResp("cd")), ok(readResp("ef")))},
			run: onFile(func(ctx context.Context, f *File) (any, error) {
				b, err := f.Transact(ctx, []byte("in"))
				return string(b), err
			})},
		{name: "transact refused", sc: script{smb2.Ioctl: denied}, err: smb2.StatusAccessDenied, run: transact},
		{name: "transact malformed", sc: script{smb2.Ioctl: ok([]byte{1})}, err: smb2.ErrMalformed, run: transact},
		{name: "transact rest refused", err: smb2.StatusAccessDenied, run: transact, sc: script{
			smb2.Ioctl: reply(smb2.StatusBufferOverflow, ioctlOut([]byte("ab"))), smb2.Read: denied}},
		{name: "transact rest malformed", err: smb2.ErrMalformed, run: transact, sc: script{
			smb2.Ioctl: reply(smb2.StatusBufferOverflow, ioctlOut([]byte("ab"))), smb2.Read: ok([]byte{1})}},
		{name: "copy without resume key", sc: ctl(map[uint32]responder{smb2.FSCTLSrvRequestResumeKey: denied}),
			err: smb2.StatusAccessDenied, run: onFile(copyTo), want: int64(0)},
		{name: "copy with short resume key", sc: ctl(map[uint32]responder{smb2.FSCTLSrvRequestResumeKey: ok(ioctlOut([]byte{1}))}),
			err: smb2.ErrMalformed, run: onFile(copyTo), want: int64(0)},
		{name: "copy after shrinking chunks", run: onFile(copyTo), want: int64(10), sc: ctl(map[uint32]responder{
			smb2.FSCTLSrvRequestResumeKey: resumeKey,
			smb2.FSCTLSrvCopychunkWrite:   seq(fail(smb2.StatusInvalidParameter), copied(10))})},
		{name: "copy refused", err: smb2.StatusAccessDenied, run: onFile(copyTo), want: int64(0), sc: ctl(map[uint32]responder{
			smb2.FSCTLSrvRequestResumeKey: resumeKey, smb2.FSCTLSrvCopychunkWrite: denied})},
		{name: "copy malformed", err: smb2.ErrMalformed, run: onFile(copyTo), want: int64(0), sc: ctl(map[uint32]responder{
			smb2.FSCTLSrvRequestResumeKey: resumeKey, smb2.FSCTLSrvCopychunkWrite: ok(ioctlOut([]byte{1}))})},
		{name: "copy makes no progress", err: io.ErrShortWrite, run: onFile(copyTo), want: int64(0), sc: ctl(map[uint32]responder{
			smb2.FSCTLSrvRequestResumeKey: resumeKey, smb2.FSCTLSrvCopychunkWrite: copied(0)})},
		{name: "clear sparse", sc: ctl(map[uint32]responder{smb2.FSCTLSetSparse: ok(ioctlOut(nil))}),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only(f.SetSparse(ctx, false)) })},
		{name: "allocated ranges refused", err: smb2.StatusNotSupported,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.AllocatedRanges(ctx, 0, 10)) })},
		{name: "snapshots", want: []string{gmt}, sc: ctl(map[uint32]responder{smb2.FSCTLSrvEnumerateSnapshots: snapshots(gmt)}),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.Snapshots(ctx) })},
		{name: "no snapshots", want: []string(nil), sc: ctl(map[uint32]responder{smb2.FSCTLSrvEnumerateSnapshots: snapshots()}),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return f.Snapshots(ctx) })},
		{name: "snapshots refused", err: smb2.StatusNotSupported,
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.Snapshots(ctx)) })},
		{name: "snapshots refused once sized", err: smb2.StatusAccessDenied, sc: ctl(map[uint32]responder{
			smb2.FSCTLSrvEnumerateSnapshots: seq(snapshots(gmt), denied)}),
			run: onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.Snapshots(ctx)) })},
		{name: "lease break ack refused", err: smb2.StatusNotSupported,
			run: func(ctx context.Context, sh *Share) (any, error) {
				return only(sh.AckLeaseBreak(ctx, smb2.GUID{1}, smb2.LeaseReadCaching))
			}},
	}, fakeShare)
}

func transact(ctx context.Context, sh *Share) (any, error) {
	return onFile(func(ctx context.Context, f *File) (any, error) { return only2(f.Transact(ctx, []byte("in"))) })(ctx, sh)
}

func TestCreateRequest(t *testing.T) {
	names := func(r *smb2.CreateRequest) []string {
		var out []string
		for _, c := range r.Contexts {
			out = append(out, c.Name)
		}
		return out
	}
	open := func(flag int, perm fs.FileMode) func(context.Context, *Share) error {
		return func(ctx context.Context, sh *Share) error { _, err := sh.OpenFile(ctx, "f", flag, perm); return err }
	}
	tests := []struct {
		name  string
		sc    script
		run   func(ctx context.Context, sh *Share) error
		check func(r *smb2.CreateRequest) bool
	}{
		{name: "durable v1 with extras",
			run: func(ctx context.Context, sh *Share) error {
				_, err := sh.Create(ctx, "f", &OpenOptions{Durable: true, SecurityDescriptor: []byte{1},
					EAs: []smb2.EA{{Name: "a", Value: []byte("b")}}, AllocationSize: 4096, Timewarp: 1})
				return err
			},
			check: func(r *smb2.CreateRequest) bool {
				n := names(r)
				return slices.Contains(n, smb2.CreateDurableHandleRequest) && slices.Contains(n, smb2.CreateSdBuffer) &&
					slices.Contains(n, smb2.CreateEaBuffer) && slices.Contains(n, smb2.CreateAllocationSize) &&
					slices.Contains(n, smb2.CreateTimewarpToken)
			}},
		{name: "persistent", sc: script{smb2.Negotiate: negotiate(smb2.SMB300, 0), smb2.SessionSetup: setup(smb2.SessionFlagIsGuest)},
			run: func(ctx context.Context, sh *Share) error {
				_, err := sh.Create(ctx, "f", &OpenOptions{Persistent: true})
				return err
			},
			check: func(r *smb2.CreateRequest) bool {
				d, ok := smb2.FindContext(r.Contexts, smb2.CreateDurableHandleRequestV2)
				return ok && len(d) >= 8 && le.Uint32(d[4:]) == 2
			}},
		{name: "reopen v1",
			run: func(ctx context.Context, sh *Share) error {
				f, err := sh.Open(ctx, "f")
				if err != nil {
					return err
				}
				_, err = sh.Reopen(ctx, f)
				return err
			},
			check: func(r *smb2.CreateRequest) bool {
				return slices.Equal(names(r), []string{smb2.CreateDurableHandleReconnect})
			}},
		{name: "truncate", run: open(os.O_WRONLY|os.O_TRUNC, 0),
			check: func(r *smb2.CreateRequest) bool { return r.CreateDisposition == smb2.FileOverwrite }},
		{name: "sync", run: open(os.O_RDWR|os.O_SYNC, 0),
			check: func(r *smb2.CreateRequest) bool { return r.CreateOptions&smb2.FileWriteThrough != 0 }},
		{name: "read-only", run: open(os.O_RDWR|os.O_CREATE, 0o444),
			check: func(r *smb2.CreateRequest) bool { return r.FileAttributes == smb2.FileAttributeReadonly }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reqs := make(chan *smb2.CreateRequest, 4)
			sc := with(tc.sc)
			sc[smb2.Create] = func(f *fake, h *smb2.Header, msg []byte) {
				r, _ := smb2.DecodeCreateRequest(msg)
				reqs <- r
				f.reply(h, smb2.StatusSuccess, (&smb2.CreateResponse{FileID: fakeFID}).Encode())
			}
			if err := tc.run(ctxT(t), fakeShare(t, sc)); err != nil {
				t.Fatal(err)
			}
			var last *smb2.CreateRequest
			for len(reqs) > 0 {
				last = <-reqs
			}
			if !tc.check(last) {
				t.Fatalf("unexpected request %+v", last)
			}
		})
	}
}
