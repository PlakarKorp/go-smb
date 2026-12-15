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

package e2e

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/smb2"
)

// apiSuite covers the parts of the client API the protocol subtests do not
// need: accessors, io interfaces, fs.FS and error mapping.
func apiSuite(t *testing.T, tg *target) {
	t.Run("session", func(t *testing.T) {
		ctx := ctxT(t)
		s := dial(t, tg, &client.Dialer{})
		if s.IsGuest() || s.IsAnonymous() {
			t.Fatal("authenticated session flagged guest or anonymous")
		}
		if len(s.SessionKey()) != 16 || len(s.ApplicationKey()) != 16 {
			t.Fatalf("keys %x %x", s.SessionKey(), s.ApplicationKey())
		}
		if err := s.SetDeadline(time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		// A second session on the same connection: logging it off keeps
		// the connection.
		s2, err := s.NewSession(ctx, &client.Dialer{Auth: tg.authenticator()})
		if err != nil {
			t.Fatal(err)
		}
		if err := s2.Echo(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s2.Logoff(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.Echo(ctx); err != nil {
			t.Fatal("first session lost with the second:", err)
		}
		// Multichannel is optional: a refusal is fine, a broken bind is not.
		ch, err := s.Bind(ctx, &client.Dialer{Auth: tg.authenticator()}, tg.addr)
		switch {
		case errors.Is(err, smb2.StatusRequestNotAccepted):
			t.Log("server refuses multichannel")
		case err != nil:
			t.Fatal("bind:", err)
		default:
			if err := mount(t, ch, tg.share).Umount(ctx); err != nil {
				t.Fatal(err)
			}
			if err := ch.Close(); err != nil {
				t.Fatal(err)
			}
		}
		info, err := s.ShareInfo(ctx, tg.share)
		if err != nil || !strings.EqualFold(info.Name, tg.share) {
			t.Fatal(info, err)
		}
		if _, err := s.Referrals(ctx, `\\server\`+tg.share); err == nil {
			t.Fatal("referral from a server without DFS")
		}
	})

	t.Run("share", func(t *testing.T) {
		ctx := ctxT(t)
		sh := mount(t, dial(t, tg, &client.Dialer{}), tg.share)
		if !strings.HasSuffix(strings.ToLower(sh.Name()), `\`+strings.ToLower(tg.share)) || sh.Type() != smb2.ShareTypeDisk {
			t.Fatalf("%q type %d", sh.Name(), sh.Type())
		}
		if sh.MaximalAccess()&smb2.FileWriteData == 0 || sh.Encrypted() {
			t.Fatalf("access %#x encrypted %v", sh.MaximalAccess(), sh.Encrypted())
		}
		_ = sh.Flags() // no flag is required of a plain share
		_ = sh.Capabilities()
		out, err := sh.Ioctl(ctx, smb2.FSCTLQueryNetworkInterfaceInfo, nil, 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		if ifs, err := smb2.DecodeInterfaces(out); err != nil || len(ifs) == 0 {
			t.Fatal(ifs, err)
		}
		vol, err := sh.FsInfo(ctx, smb2.FileFsVolumeInformation)
		if err != nil || len(vol) < 18 {
			t.Fatal(vol, err)
		}
	})

	t.Run("file", func(t *testing.T) {
		ctx := ctxT(t)
		sh := mount(t, dial(t, tg, &client.Dialer{}), tg.share)
		dir := scratch(t, sh)
		f, err := sh.Create(ctx, dir+"/f", &client.OpenOptions{DesiredAccess: smb2.GenericAll,
			CreateDisposition: smb2.FileCreate, ShareAccess: smb2.FileShareRead})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if f.Name() != dir+"/f" || f.FileID() == (smb2.FileID{}) || f.CreateAction() != smb2.FileCreated ||
			f.MaximalAccess() == 0 || f.OplockLevel() != smb2.OplockLevelNone {
			t.Fatalf("%q %v action %d access %#x oplock %d", f.Name(), f.FileID(), f.CreateAction(), f.MaximalAccess(), f.OplockLevel())
		}
		data := bytes.Repeat([]byte("0123456789"), 300000) // several max-size writes
		if n, err := io.Copy(f, bytes.NewReader(data)); err != nil || n != int64(len(data)) {
			t.Fatal(n, err)
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			off    int64
			whence int
			want   int64
		}{{0, io.SeekStart, 0}, {-10, io.SeekEnd, int64(len(data)) - 10}, {5, io.SeekCurrent, int64(len(data)) - 5}} {
			if got, err := f.Seek(c.off, c.whence); err != nil || got != c.want {
				t.Fatalf("seek(%d, %d) = %d, %v", c.off, c.whence, got, err)
			}
		}
		for _, bad := range []struct{ off, whence int64 }{{0, 7}, {-1, io.SeekStart}} {
			if _, err := f.Seek(bad.off, int(bad.whence)); !errors.Is(err, fs.ErrInvalid) {
				t.Fatalf("seek(%d, %d): %v", bad.off, bad.whence, err)
			}
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if n, err := io.Copy(&out, f); err != nil || !bytes.Equal(out.Bytes(), data) {
			t.Fatal(n, err)
		}

		mtime := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
		if err := f.SetBasicInfo(ctx, &smb2.FileBasicInfo{LastWriteTime: smb2.NewFiletime(mtime), FileAttributes: smb2.FileAttributeHidden}); err != nil {
			t.Fatal(err)
		}
		fi, err := sh.Stat(ctx, dir+"/f")
		if err != nil {
			t.Fatal(err)
		}
		attrs := fi.(*client.FileInfo).Attributes()
		if attrs&smb2.FileAttributeHidden == 0 || !fi.ModTime().Equal(mtime) || fi.Sys() == nil {
			t.Fatalf("attrs %#x mtime %v", attrs, fi.ModTime())
		}
		sd, err := f.SecurityDescriptor(ctx, smb2.DACLSecurityInformation)
		if err != nil {
			t.Fatal(err)
		}
		// sd holds the DACL alone; setting it must keep the owner.
		if err := f.SetSecurityDescriptor(ctx, smb2.DACLSecurityInformation, sd); err != nil {
			t.Fatal(err)
		}
		owner, err := f.SecurityDescriptor(ctx, smb2.OwnerSecurityInformation)
		if err != nil || len(owner) < 20 || binary.LittleEndian.Uint32(owner[4:]) == 0 {
			t.Fatalf("owner lost to a DACL update: %x %v", owner, err)
		}
		if binary.LittleEndian.Uint32(sd[4:]) != 0 || binary.LittleEndian.Uint32(sd[16:]) == 0 {
			t.Fatalf("DACL query returned %x", sd)
		}
		_, _ = f.Quota(ctx) // servers without quotas refuse; the request must still be well formed
	})

	t.Run("oplock", func(t *testing.T) {
		ctx := ctxT(t)
		breaks := make(chan *smb2.OplockBreakMsg, 2)
		sh := mount(t, dial(t, tg, &client.Dialer{Breaks: func(b any) {
			if ob, ok := b.(*smb2.OplockBreakMsg); ok {
				breaks <- ob
			}
		}}), tg.share)
		dir := scratch(t, sh)
		f, err := sh.Create(ctx, dir+"/o", &client.OpenOptions{DesiredAccess: smb2.GenericRead | smb2.GenericWrite,
			ShareAccess: smb2.FileShareRead | smb2.FileShareWrite, CreateDisposition: smb2.FileCreate, OplockLevel: smb2.OplockLevelBatch})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if f.OplockLevel() != smb2.OplockLevelBatch {
			t.Fatalf("oplock %d", f.OplockLevel())
		}
		sh2 := mount(t, dial(t, tg, &client.Dialer{}), tg.share)
		opened := make(chan error, 1)
		go func() {
			g, err := sh2.OpenFile(ctx, dir+"/o", os.O_RDONLY, 0)
			if err == nil {
				err = g.Close()
			}
			opened <- err
		}()
		select {
		case b := <-breaks:
			if b.OplockLevel != smb2.OplockLevelII || b.FileID != f.FileID() {
				t.Fatalf("break to %d", b.OplockLevel)
			}
			if err := f.AckBreak(ctx, smb2.OplockLevelII); err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("no oplock break")
		}
		if err := <-opened; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("dirfs", func(t *testing.T) {
		ctx := ctxT(t)
		sh := mount(t, dial(t, tg, &client.Dialer{}), tg.share)
		dir := scratch(t, sh)
		for name, data := range map[string]string{"a": "alpha", "d/b": "beta", "d/e/c": "gamma"} {
			if err := sh.MkdirAll(ctx, path.Join(dir, path.Dir(name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := sh.WriteFile(ctx, dir+"/"+name, []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		sub, err := fs.Sub(sh.DirFS(ctx), dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := fstest.TestFS(sub, "a", "d/b", "d/e/c"); err != nil {
			t.Fatal(err)
		}
		if _, err := fs.ReadFile(sh.DirFS(ctx), "../x"); !errors.Is(err, fs.ErrInvalid) {
			t.Fatal("invalid path:", err)
		}
		if _, err := fs.Stat(sh.DirFS(ctx), dir+"/nope"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	})

	t.Run("errors", func(t *testing.T) {
		ctx := ctxT(t)
		sh := mount(t, dial(t, tg, &client.Dialer{}), tg.share)
		dir := scratch(t, sh)
		if err := sh.WriteFile(ctx, dir+"/f", nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := sh.Mkdir(ctx, dir+"/f", 0o755); !errors.Is(err, fs.ErrExist) {
			t.Fatal("mkdir over a file:", err)
		}
		if err := sh.MkdirAll(ctx, dir+"/f/sub", 0o755); err == nil {
			t.Fatal("mkdir under a file")
		}
		if err := sh.RemoveAll(ctx, dir+"/missing"); err != nil {
			t.Fatal("removeall of nothing:", err)
		}
		if _, err := sh.Readlink(ctx, dir+"/f"); err == nil {
			t.Fatal("readlink of a regular file")
		}
		if err := sh.Symlink(ctx, "f", dir+"/f"); !errors.Is(err, fs.ErrExist) {
			t.Fatal("symlink over a file:", err)
		}
		if _, err := sh.ReadDir(ctx, dir+"/missing"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		if _, err := sh.Statfs(ctx, dir+"/missing"); err == nil {
			t.Fatal("statfs of nothing")
		}
	})
}
