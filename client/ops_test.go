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
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
)

// creates answers CREATE with the status st picks for the request.
func creates(st func(r *smb2.CreateRequest) smb2.Status) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		r, err := smb2.DecodeCreateRequest(msg)
		if err != nil {
			f.reply(h, smb2.StatusInvalidParameter, nil)
			return
		}
		if s := st(r); s != smb2.StatusSuccess {
			f.reply(h, s, nil)
			return
		}
		f.reply(h, smb2.StatusSuccess, (&smb2.CreateResponse{FileID: fakeFID}).Encode())
	}
}

// listing answers QUERY_DIRECTORY with names once, in the requested class,
// unless refuse says the class is not supported.
func listing(refuse func(class uint8) bool, names ...string) responder {
	done := false
	return func(f *fake, h *smb2.Header, msg []byte) {
		r, _ := smb2.DecodeQueryDirectoryRequest(msg)
		switch {
		case refuse(r.FileInformationClass):
			f.reply(h, smb2.StatusInvalidInfoClass, nil)
		case done:
			f.reply(h, smb2.StatusNoMoreFiles, nil)
		default:
			var es []smb2.DirEntry
			for _, n := range names {
				es = append(es, smb2.DirEntry{Name: n})
			}
			b, _ := smb2.EncodeDirEntries(r.FileInformationClass, es, 64<<10)
			done = true
			f.reply(h, smb2.StatusSuccess, buffer(b))
		}
	}
}

// basicAttrs captures the attributes of the next FileBasicInformation set.
func basicAttrs(ch chan<- uint32) responder {
	return func(f *fake, h *smb2.Header, msg []byte) {
		if r, err := smb2.DecodeSetInfoRequest(msg); err == nil && r.FileInfoClass == smb2.FileBasicInformation {
			if bi, err := smb2.DecodeFileBasicInfo(r.Buffer); err == nil {
				ch <- bi.FileAttributes
			}
		}
		f.reply(h, smb2.StatusSuccess, smb2.EncodeSetInfoResponse())
	}
}

func TestPathOps(t *testing.T) {
	denied := fail(smb2.StatusAccessDenied)
	dir := ok(allInfo(smb2.FileAttributeDirectory, 0))
	attrs := make(chan uint32, 1)
	classes := make(chan uint8, 4)

	runOps(t, []opCase{
		{name: "stat root", sc: script{smb2.QueryInfo: dir}, want: ".",
			run: func(ctx context.Context, sh *Share) (any, error) {
				fi, err := sh.Stat(ctx, ".")
				if err != nil {
					return nil, err
				}
				return fi.Name(), nil
			}},
		{name: "stat after the connection dropped", sc: script{smb2.Create: hangup}, err: ErrClosed,
			run: func(ctx context.Context, sh *Share) (any, error) {
				_ = sh.Mkdir(ctx, "a", 0)
				return only2(sh.Stat(ctx, "b"))
			}},
		{name: "stat malformed response", sc: script{smb2.QueryInfo: ok([]byte{1})}, err: smb2.ErrMalformed, run: stat},
		{name: "stat malformed info", sc: script{smb2.QueryInfo: ok(buffer([]byte{1}))}, err: smb2.ErrMalformed, run: stat},
		{name: "stat denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission, run: stat},
		{name: "mkdir read-only", sc: script{smb2.Create: creates(func(r *smb2.CreateRequest) smb2.Status {
			if r.FileAttributes&smb2.FileAttributeReadonly == 0 {
				return smb2.StatusInvalidParameter
			}
			return smb2.StatusSuccess
		})}, run: func(ctx context.Context, sh *Share) (any, error) { return only(sh.Mkdir(ctx, "d", 0o555)) }},
		{name: "mkdirall root", run: func(ctx context.Context, sh *Share) (any, error) { return only(sh.MkdirAll(ctx, "/", 0)) }},
		{name: "mkdirall race", sc: script{smb2.Create: creates(func(r *smb2.CreateRequest) smb2.Status {
			if r.CreateDisposition == smb2.FileCreate {
				return smb2.StatusObjectNameCollision
			}
			return smb2.StatusObjectNameNotFound
		})}, run: func(ctx context.Context, sh *Share) (any, error) { return only(sh.MkdirAll(ctx, "d", 0)) }},
		{name: "removeall denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission, run: removeAll},
		{name: "removeall cannot list", err: fs.ErrPermission, run: removeAll, sc: script{smb2.QueryInfo: dir,
			smb2.Create: creates(func(r *smb2.CreateRequest) smb2.Status {
				if r.CreateOptions&smb2.FileDirectoryFile != 0 {
					return smb2.StatusAccessDenied
				}
				return smb2.StatusSuccess
			})}},
		{name: "removeall child denied", err: fs.ErrPermission, run: removeAll, sc: script{smb2.QueryInfo: dir,
			smb2.QueryDirectory: listing(func(uint8) bool { return false }, ".", "x"),
			smb2.Create: creates(func(r *smb2.CreateRequest) smb2.Status {
				if r.Name == `d\x` {
					return smb2.StatusAccessDenied
				}
				return smb2.StatusSuccess
			})}},
		{name: "rename denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission,
			run: func(ctx context.Context, sh *Share) (any, error) { return only(sh.Rename(ctx, "a", "b")) }},
		{name: "link denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission,
			run: func(ctx context.Context, sh *Share) (any, error) { return only(sh.Link(ctx, "a", "b")) }},
		{name: "chtimes denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission,
			run: func(ctx context.Context, sh *Share) (any, error) {
				return only(sh.Chtimes(ctx, "a", time.Unix(0, 0), time.Unix(0, 0)))
			}},
		{name: "chmod without stat", sc: script{smb2.Create: denied}, err: fs.ErrPermission,
			run: func(ctx context.Context, sh *Share) (any, error) { return only(sh.Chmod(ctx, "a", 0o644)) }},
		{name: "chmod clears read-only", want: smb2.FileAttributeNormal,
			sc: script{smb2.QueryInfo: ok(allInfo(smb2.FileAttributeReadonly, 0)), smb2.SetInfo: basicAttrs(attrs)},
			run: func(ctx context.Context, sh *Share) (any, error) {
				if err := sh.Chmod(ctx, "a", 0o644); err != nil {
					return nil, err
				}
				return <-attrs, nil
			}},
		{name: "truncate denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission,
			run: func(ctx context.Context, sh *Share) (any, error) { return only(sh.Truncate(ctx, "a", 0)) }},
		{name: "readfile denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission,
			run: func(ctx context.Context, sh *Share) (any, error) { return only2(sh.ReadFile(ctx, "a")) }},
		{name: "writefile denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission,
			run: func(ctx context.Context, sh *Share) (any, error) { return only(sh.WriteFile(ctx, "a", nil, 0o644)) }},
		{name: "symlink refused and undone", err: smb2.StatusNotSupported, want: smb2.FileDispositionInformation,
			sc: script{smb2.SetInfo: func(f *fake, h *smb2.Header, msg []byte) {
				r, _ := smb2.DecodeSetInfoRequest(msg)
				classes <- r.FileInfoClass
				f.reply(h, smb2.StatusSuccess, smb2.EncodeSetInfoResponse())
			}},
			run: func(ctx context.Context, sh *Share) (any, error) {
				err := sh.Symlink(ctx, "target", "link")
				return <-classes, err
			}},
		{name: "readlink denied", sc: script{smb2.Create: denied}, err: fs.ErrPermission, run: readlink},
		{name: "readlink malformed", sc: script{smb2.Ioctl: ok(ioctlOut([]byte{1}))}, err: smb2.ErrMalformed, run: readlink},
		{name: "statfs malformed", sc: script{smb2.QueryInfo: ok([]byte{1})}, err: smb2.ErrMalformed,
			run: func(ctx context.Context, sh *Share) (any, error) { return only2(sh.Statfs(ctx, "")) }},
		{name: "fsinfo denied", sc: script{smb2.Create: denied}, err: smb2.StatusAccessDenied, run: fsInfo},
		{name: "fsinfo malformed", sc: script{smb2.QueryInfo: ok([]byte{1})}, err: smb2.ErrMalformed, run: fsInfo},
		{name: "readdir denied", sc: script{smb2.QueryDirectory: denied}, err: smb2.StatusAccessDenied, run: readDir},
		{name: "readdir falls back to an older class", want: []string{"x"}, run: readDir, sc: script{
			smb2.QueryDirectory: listing(func(c uint8) bool { return c == smb2.FileIdBothDirectoryInformation }, "x")}},
		{name: "readdir without a class", err: smb2.StatusInvalidInfoClass, run: readDir, sc: script{
			smb2.QueryDirectory: listing(func(uint8) bool { return true })}},
		{name: "readdir malformed", sc: script{smb2.QueryDirectory: ok([]byte{1})}, err: smb2.ErrMalformed, run: readDir},
		{name: "readdir malformed entries", sc: script{smb2.QueryDirectory: ok(buffer([]byte{1, 2, 3}))},
			err: smb2.ErrMalformed, run: readDir},
		{name: "fs open missing", sc: script{smb2.Create: fail(smb2.StatusObjectNameNotFound)}, err: fs.ErrNotExist,
			run: func(ctx context.Context, sh *Share) (any, error) { return only2(sh.DirFS(ctx).Open("x")) }},
		{name: "fs stat invalid", err: fs.ErrInvalid,
			run: func(ctx context.Context, sh *Share) (any, error) { return only2(fs.Stat(sh.DirFS(ctx), "../x")) }},
		{name: "fs readdir invalid", err: fs.ErrInvalid,
			run: func(ctx context.Context, sh *Share) (any, error) { return only2(fs.ReadDir(sh.DirFS(ctx), "/x")) }},
	}, fakeShare)
}

func TestMapErrMessage(t *testing.T) {
	_, err := fakeShare(t, with(script{smb2.Create: fail(smb2.StatusAccessDenied)})).Stat(ctxT(t), "f")
	if !strings.Contains(err.Error(), smb2.StatusAccessDenied.Error()) {
		t.Fatalf("error %q does not name the status", err)
	}
}

func stat(ctx context.Context, sh *Share) (any, error) { return only2(sh.Stat(ctx, "f")) }

func removeAll(ctx context.Context, sh *Share) (any, error) { return only(sh.RemoveAll(ctx, "d")) }

func readlink(ctx context.Context, sh *Share) (any, error) { return only2(sh.Readlink(ctx, "l")) }

func fsInfo(ctx context.Context, sh *Share) (any, error) {
	return only2(sh.FsInfo(ctx, smb2.FileFsFullSizeInformation))
}

func readDir(ctx context.Context, sh *Share) (any, error) {
	es, err := sh.ReadDir(ctx, "d")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names, nil
}
