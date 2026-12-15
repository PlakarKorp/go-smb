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
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/smb2"
)

// target describes a server the suite runs against.
type target struct {
	addr  string
	user  string
	pass  string
	share string
	// features the server lacks
	noSymlink, noLink, noStreams, noEAs, noSnapshots bool
	// opaqueSymlinks: symlinks made with FSCTL_SET_REPARSE_POINT are stored
	// as reparse data and not followed (Samba).
	opaqueSymlinks bool
	noCompression  bool
	auth           client.Authenticator // NTLM with user and pass when nil
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func (tg *target) authenticator() client.Authenticator {
	if tg.auth != nil {
		return tg.auth
	}
	return &client.NTLM{User: tg.user, Password: tg.pass}
}

func dial(t *testing.T, tg *target, d *client.Dialer) *client.Session {
	t.Helper()
	if d.Auth == nil {
		d.Auth = tg.authenticator()
	}
	s, err := d.Dial(ctxT(t), tg.addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = s.Logoff(context.Background()) })
	return s
}

func mount(t *testing.T, s *client.Session, name string) *client.Share {
	t.Helper()
	sh, err := s.Mount(ctxT(t), name)
	if err != nil {
		t.Fatalf("mount %s: %v", name, err)
	}
	return sh
}

// scratch returns a fresh directory on the share, removed afterwards.
func scratch(t *testing.T, sh *client.Share) string {
	t.Helper()
	ctx := ctxT(t)
	name := "t-" + strings.NewReplacer("/", "-", " ", "_").Replace(t.Name())
	_ = sh.RemoveAll(ctx, name)
	if err := sh.Mkdir(ctx, name, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { _ = sh.RemoveAll(context.Background(), name) })
	return name
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

var dialects = []struct {
	name string
	d    smb2.Dialect
}{{"2.0.2", smb2.SMB202}, {"2.1", smb2.SMB210}, {"3.0", smb2.SMB300}, {"3.0.2", smb2.SMB302}, {"3.1.1", smb2.SMB311}}

// runSuite exercises the client feature set against tg.
func runSuite(t *testing.T, tg *target) {
	t.Run("api", func(t *testing.T) { apiSuite(t, tg) })
	t.Run("dialects", func(t *testing.T) {
		for _, d := range dialects {
			t.Run(d.name, func(t *testing.T) {
				s := dial(t, tg, &client.Dialer{Dialects: []smb2.Dialect{d.d}})
				if s.Dialect() != d.d {
					t.Fatalf("dialect %x", s.Dialect())
				}
				sh := mount(t, s, tg.share)
				dir := scratch(t, sh)
				data := random(200 << 10)
				ctx := ctxT(t)
				if err := sh.WriteFile(ctx, dir+"/f", data, 0o644); err != nil {
					t.Fatal(err)
				}
				got, err := sh.ReadFile(ctx, dir+"/f")
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("read back: %v", err)
				}
				if err := s.Echo(ctx); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
	t.Run("ciphers", func(t *testing.T) {
		for _, c := range []uint16{smb2.AES128CCM, smb2.AES128GCM, smb2.AES256CCM, smb2.AES256GCM} {
			s := dial(t, tg, &client.Dialer{Ciphers: []uint16{c}, RequireEncryption: true})
			if s.Cipher() != c || !s.Encrypted() {
				t.Fatalf("cipher %d encrypted %v", s.Cipher(), s.Encrypted())
			}
			sh := mount(t, s, tg.share)
			if _, err := sh.ReadDir(ctxT(t), "."); err != nil {
				t.Fatal(err)
			}
		}
		s := dial(t, tg, &client.Dialer{Dialects: []smb2.Dialect{smb2.SMB300}, RequireEncryption: true})
		if _, err := mount(t, s, tg.share).ReadDir(ctxT(t), "."); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("signing", func(t *testing.T) {
		for _, a := range []uint16{smb2.AESGMAC, smb2.AESCMAC, smb2.HMACSHA256} {
			s := dial(t, tg, &client.Dialer{SigningAlgorithms: []uint16{a}, RequireSigning: true})
			if s.SigningAlgorithm() != a || !s.Signed() {
				t.Fatalf("signing %d signed %v", s.SigningAlgorithm(), s.Signed())
			}
			if _, err := mount(t, s, tg.share).ReadDir(ctxT(t), "."); err != nil {
				t.Fatal(err)
			}
		}
		for _, d := range []smb2.Dialect{smb2.SMB210, smb2.SMB300} {
			s := dial(t, tg, &client.Dialer{Dialects: []smb2.Dialect{d}, RequireSigning: true})
			if _, err := mount(t, s, tg.share).ReadDir(ctxT(t), "."); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("compression", func(t *testing.T) {
		if tg.noCompression {
			t.Skip("server does not compress")
		}
		for _, alg := range []uint16{smb2.CompressionLZ77, smb2.CompressionLZ77Huff, smb2.CompressionLZNT1} {
			for _, enc := range []bool{false, true} {
				s := dial(t, tg, &client.Dialer{Compression: []uint16{alg, smb2.CompressionPatternV1}, RequireEncryption: enc})
				sh := mount(t, s, tg.share)
				dir := scratch(t, sh)
				data := append(bytes.Repeat([]byte("compressible text "), 100000), make([]byte, 1<<20)...)
				data = append(data, random(1<<20)...)
				ctx := ctxT(t)
				if err := sh.WriteFile(ctx, dir+"/z", data, 0o644); err != nil {
					t.Fatalf("alg %d: %v", alg, err)
				}
				got, err := sh.ReadFile(ctx, dir+"/z")
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("alg %d read back: %v", alg, err)
				}
			}
		}
	})
	t.Run("credits", func(t *testing.T) {
		// Each failed stat is a CREATE+QUERY_INFO+CLOSE compound whose last
		// two requests fail without running; their message IDs must still
		// be spent, or the credit window closes.
		s := dial(t, tg, &client.Dialer{})
		sh := mount(t, s, tg.share)
		ctx := ctxT(t)
		for i := range 5000 {
			if _, err := sh.Stat(ctx, "no-such-file"); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("stat %d: %v", i, err)
			}
		}
		if _, err := sh.ReadDir(ctx, "."); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("leases", func(t *testing.T) {
		ctx := ctxT(t)
		breaks := make(chan *smb2.LeaseBreakNotification, 4)
		s1 := dial(t, tg, &client.Dialer{Breaks: func(b any) {
			if lb, ok := b.(*smb2.LeaseBreakNotification); ok {
				breaks <- lb
			}
		}})
		sh1 := mount(t, s1, tg.share)
		dir := scratch(t, sh1)
		key := smb2.GUID(random(16))
		f, err := sh1.Create(ctx, dir+"/l", &client.OpenOptions{DesiredAccess: smb2.GenericRead | smb2.GenericWrite,
			ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete, CreateDisposition: smb2.FileOverwriteIf,
			Lease: smb2.LeaseReadCaching | smb2.LeaseWriteCaching | smb2.LeaseHandleCaching, LeaseKey: key})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if f.Lease() != smb2.LeaseReadCaching|smb2.LeaseWriteCaching|smb2.LeaseHandleCaching {
			t.Fatalf("lease %#x", f.Lease())
		}
		expect := func(from uint32, to ...uint32) {
			t.Helper()
			select {
			case lb := <-breaks:
				if lb.CurrentLeaseState != from || !slices.Contains(to, lb.NewLeaseState) || lb.LeaseKey != key {
					t.Fatalf("break %#x -> %#x, want %#x -> %#x", lb.CurrentLeaseState, lb.NewLeaseState, from, to)
				}
				if lb.Flags&smb2.LeaseBreakAckRequired != 0 {
					if err := sh1.AckLeaseBreak(ctx, key, lb.NewLeaseState); err != nil {
						t.Fatal(err)
					}
				}
			case <-ctx.Done():
				t.Fatalf("no break %#x -> %#x", from, to)
			}
		}

		// A second opener costs the write caching; its first write the read
		// caching, MS-FSA 2.1.5.
		sh2 := mount(t, dial(t, tg, &client.Dialer{}), tg.share)
		opened := make(chan *client.File, 1)
		go func() {
			g, err := sh2.OpenFile(ctx, dir+"/l", os.O_RDWR, 0)
			if err != nil {
				t.Error(err)
			}
			opened <- g
		}()
		expect(0x7, 0x3)
		g := <-opened
		if g == nil {
			t.FailNow()
		}
		defer func() { _ = g.Close() }()
		if _, err := g.WriteAt([]byte("x"), 0); err != nil {
			t.Fatal(err)
		}
		expect(0x3, 0x2, 0x0) // Samba drops the handle caching too
	})
	t.Run("badpassword", func(t *testing.T) {
		_, err := (&client.Dialer{Auth: &client.NTLM{User: tg.user, Password: "wrong"}}).Dial(ctxT(t), tg.addr)
		if !errors.Is(err, smb2.StatusLogonFailure) {
			t.Fatalf("got %v", err)
		}
	})

	s := dial(t, tg, &client.Dialer{})
	sh := mount(t, s, tg.share)

	t.Run("files", func(t *testing.T) {
		ctx := ctxT(t)
		dir := scratch(t, sh)
		big := random(16 << 20)
		if err := sh.WriteFile(ctx, dir+"/big", big, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := sh.ReadFile(ctx, dir+"/big")
		if err != nil || !bytes.Equal(got, big) {
			t.Fatalf("big: %v", err)
		}
		st, err := sh.Stat(ctx, dir+"/big")
		if err != nil || st.Size() != int64(len(big)) || st.IsDir() {
			t.Fatalf("stat: %v %v", st, err)
		}
		if err := sh.Truncate(ctx, dir+"/big", 10); err != nil {
			t.Fatal(err)
		}
		if st, _ := sh.Stat(ctx, dir+"/big"); st.Size() != 10 {
			t.Fatalf("truncate: %d", st.Size())
		}
		if err := sh.Rename(ctx, dir+"/big", dir+"/small"); err != nil {
			t.Fatal(err)
		}
		if _, err := sh.Stat(ctx, dir+"/big"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("old name: %v", err)
		}
		mt := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
		if err := sh.Chtimes(ctx, dir+"/small", mt, mt); err != nil {
			t.Fatal(err)
		}
		if st, _ := sh.Stat(ctx, dir+"/small"); !st.ModTime().Equal(mt) {
			t.Fatalf("mtime %v", st.ModTime())
		}
		if err := sh.Chmod(ctx, dir+"/small", 0o444); err != nil {
			t.Fatal(err)
		}
		if st, _ := sh.Stat(ctx, dir+"/small"); st.Mode().Perm()&0o200 != 0 {
			t.Fatalf("mode %v", st.Mode())
		}
		if err := sh.Remove(ctx, dir+"/small"); err != nil {
			t.Fatalf("remove read-only: %v", err)
		}
		if err := sh.MkdirAll(ctx, dir+"/a/b/c", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := sh.WriteFile(ctx, dir+"/a/b/c/x.txt", []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := sh.WriteFile(ctx, dir+"/a/y.TXT", []byte("y"), 0o644); err != nil {
			t.Fatal(err)
		}
		m, err := sh.Glob(ctx, dir+"/a/y.*")
		if err != nil || len(m) != 1 {
			t.Fatalf("glob %v %v", m, err)
		}
		var walked []string
		err = sh.WalkDir(ctx, dir, func(p string, d fs.DirEntry, err error) error {
			walked = append(walked, p)
			return err
		})
		if err != nil || len(walked) != 6 {
			t.Fatalf("walk %v %v", walked, err)
		}
		if err := sh.Remove(ctx, dir+"/a"); err == nil {
			t.Fatal("removed a non-empty directory")
		}
		if err := sh.RemoveAll(ctx, dir+"/a"); err != nil {
			t.Fatal(err)
		}
		f, err := sh.OpenFile(ctx, dir+"/app", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte("ab"))
		_, _ = f.Write([]byte("cd"))
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if b, _ := sh.ReadFile(ctx, dir+"/app"); string(b) != "abcd" {
			t.Fatalf("append: %q", b)
		}
		if _, err := sh.OpenFile(ctx, dir+"/app", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("excl: %v", err)
		}
		if st, err := sh.Statfs(ctx, "."); err != nil || st.TotalAllocationUnits == 0 {
			t.Fatalf("statfs %v %v", st, err)
		}
	})
	t.Run("links", func(t *testing.T) {
		ctx := ctxT(t)
		dir := scratch(t, sh)
		if err := sh.WriteFile(ctx, dir+"/f", []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		if !tg.noLink {
			if err := sh.Link(ctx, dir+"/f", dir+"/hard"); err != nil {
				t.Fatal(err)
			}
			if b, _ := sh.ReadFile(ctx, dir+"/hard"); string(b) != "data" {
				t.Fatalf("hard link %q", b)
			}
		}
		if !tg.noSymlink {
			if err := sh.Symlink(ctx, "f", dir+"/sym"); err != nil {
				t.Fatal(err)
			}
			got, err := sh.Readlink(ctx, dir+"/sym")
			if err != nil || got != "f" {
				t.Fatalf("readlink %q %v", got, err)
			}
			if st, err := sh.Lstat(ctx, dir+"/sym"); err != nil || st.Mode()&fs.ModeSymlink == 0 {
				t.Fatalf("lstat %v %v", st, err)
			}
			if b, _ := sh.ReadFile(ctx, dir+"/sym"); !tg.opaqueSymlinks && string(b) != "data" {
				t.Fatalf("through symlink %q", b)
			}
		}
	})
	t.Run("metadata", func(t *testing.T) {
		ctx := ctxT(t)
		dir := scratch(t, sh)
		if err := sh.WriteFile(ctx, dir+"/f", []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := sh.OpenFile(ctx, dir+"/f", os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if !tg.noEAs {
			if err := f.SetEAs(ctx, []smb2.EA{{Name: "COLOR", Value: []byte("blue")}}); err != nil {
				t.Fatal(err)
			}
			eas, err := f.EAs(ctx)
			if err != nil || !slices.ContainsFunc(eas, func(e smb2.EA) bool { return strings.EqualFold(e.Name, "color") && string(e.Value) == "blue" }) {
				t.Fatalf("eas %v %v", eas, err)
			}
		}
		if sd, err := f.SecurityDescriptor(ctx, smb2.OwnerSecurityInformation|smb2.GroupSecurityInformation|smb2.DACLSecurityInformation); err != nil || len(sd) < 20 {
			t.Fatalf("sd %v", err)
		}
		if !tg.noStreams {
			if err := sh.WriteFile(ctx, dir+"/f:extra", []byte("stream"), 0o644); err != nil {
				t.Fatal(err)
			}
			if b, err := sh.ReadFile(ctx, dir+"/f:extra"); err != nil || string(b) != "stream" {
				t.Fatalf("stream %q %v", b, err)
			}
			ss, err := f.Streams(ctx)
			if err != nil || !slices.ContainsFunc(ss, func(s smb2.StreamInfo) bool { return s.Name == ":extra:$DATA" && s.Size == 6 }) {
				t.Fatalf("streams %v %v", ss, err)
			}
		}
	})
	t.Run("locks", func(t *testing.T) {
		ctx := ctxT(t)
		dir := scratch(t, sh)
		if err := sh.WriteFile(ctx, dir+"/f", random(4096), 0o644); err != nil {
			t.Fatal(err)
		}
		a, err := sh.OpenFile(ctx, dir+"/f", os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = a.Close() }()
		b, err := sh.OpenFile(ctx, dir+"/f", os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = b.Close() }()
		if err := a.Lock(ctx, 0, 100, true, false); err != nil {
			t.Fatal(err)
		}
		if err := b.Lock(ctx, 50, 10, true, false); !errors.Is(err, smb2.StatusLockNotGranted) && !errors.Is(err, smb2.StatusFileLockConflict) {
			t.Fatalf("conflict: %v", err)
		}
		if _, err := b.WriteAt([]byte("x"), 10); err == nil {
			t.Fatal("write into a locked range")
		}
		done := make(chan error, 1)
		pctx, queued := client.Pending(ctx)
		go func() { done <- b.Lock(pctx, 50, 10, true, true) }()
		select {
		case <-queued:
		case err := <-done:
			t.Fatal("blocking lock returned before the unlock:", err)
		}
		if err := a.Unlock(ctx, 0, 100); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("blocking lock: %v", err)
		}
	})
	t.Run("copychunk", func(t *testing.T) {
		ctx := ctxT(t)
		dir := scratch(t, sh)
		data := random(3 << 20)
		if err := sh.WriteFile(ctx, dir+"/src", data, 0o644); err != nil {
			t.Fatal(err)
		}
		src, err := sh.Open(ctx, dir+"/src")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = src.Close() }()
		dst, err := sh.OpenFile(ctx, dir+"/dst", os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		n, err := src.CopyTo(ctx, dst, 0, 0, int64(len(data)))
		if err != nil || n != int64(len(data)) {
			t.Fatalf("copy %d %v", n, err)
		}
		_ = dst.Close()
		if got, _ := sh.ReadFile(ctx, dir+"/dst"); !bytes.Equal(got, data) {
			t.Fatal("copy mismatch")
		}
	})
	t.Run("notify", func(t *testing.T) {
		ctx := ctxT(t)
		dir := scratch(t, sh)
		d, err := sh.Create(ctx, dir, &client.OpenOptions{DesiredAccess: smb2.FileListDirectory | smb2.FileReadAttributes,
			CreateDisposition: smb2.FileOpen, CreateOptions: smb2.FileDirectoryFile,
			ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		got := make(chan []smb2.NotifyEvent, 1)
		pctx, armed := client.Pending(ctx)
		go func() {
			ev, err := d.Notify(pctx, smb2.FileNotifyChangeFileName, false)
			if err != nil {
				t.Error(err)
			}
			got <- ev
		}()
		select {
		case <-armed:
		case ev := <-got:
			t.Fatal("notify returned before any change:", ev)
		}
		if err := sh.WriteFile(ctx, dir+"/new", nil, 0o644); err != nil {
			t.Fatal(err)
		}
		select {
		case ev := <-got:
			if len(ev) == 0 || ev[0].Name != "new" || ev[0].Action != smb2.FileActionAdded {
				t.Fatalf("events %+v", ev)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no notification")
		}
		cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		if _, err := d.Notify(cctx, smb2.FileNotifyChangeFileName, false); err == nil {
			t.Fatal("cancelled notify succeeded")
		}
		if err := s.Echo(ctx); err != nil {
			t.Fatalf("echo after cancel: %v", err)
		}
	})
	t.Run("durable", func(t *testing.T) {
		ctx := ctxT(t)
		// A durable v2 handle is reclaimed by the same client GUID.
		guid := smb2.GUID(random(16))
		s1 := dial(t, tg, &client.Dialer{ClientGUID: guid})
		sh1 := mount(t, s1, tg.share)
		dir := scratch(t, sh)
		f, err := sh1.Create(ctx, dir+"/d", &client.OpenOptions{DesiredAccess: smb2.GenericRead | smb2.GenericWrite,
			CreateDisposition: smb2.FileCreate, ShareAccess: smb2.FileShareRead,
			Lease: smb2.LeaseReadCaching | smb2.LeaseHandleCaching | smb2.LeaseWriteCaching, Durable: true})
		if err != nil {
			t.Fatal(err)
		}
		if f.Lease() != smb2.LeaseReadCaching|smb2.LeaseHandleCaching|smb2.LeaseWriteCaching || !f.Durable() {
			t.Fatalf("lease %x durable %v", f.Lease(), f.Durable())
		}
		if _, err := f.Write([]byte("persist")); err != nil {
			t.Fatal(err)
		}
		s2 := dial(t, tg, &client.Dialer{ClientGUID: guid})
		sh2 := mount(t, s2, tg.share)
		_ = s1.Close()
		// The server notices the dropped connection on its own schedule,
		// which nothing on the wire reveals: retry until it has.
		var nf *client.File
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for range 50 {
			if nf, err = sh2.Reopen(ctx, f); err == nil {
				break
			}
			<-tick.C
		}
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		b := make([]byte, 7)
		if _, err := nf.ReadAt(b, 0); err != nil || string(b) != "persist" {
			t.Fatalf("read %q %v", b, err)
		}
		if err := nf.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ranges", func(t *testing.T) {
		ctx := ctxT(t)
		dir := scratch(t, sh)
		f, err := sh.OpenFile(ctx, dir+"/sparse", os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if err := f.SetSparse(ctx, true); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt(bytes.Repeat([]byte{1}, 8192), 0); err != nil {
			t.Fatal(err)
		}
		if err := f.ZeroRange(ctx, 0, 4096); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1)
		if _, err := f.ReadAt(b, 100); err != nil || b[0] != 0 {
			t.Fatalf("zeroed %v %v", b, err)
		}
		if rs, err := f.AllocatedRanges(ctx, 0, 8192); err != nil || len(rs) == 0 {
			t.Fatalf("ranges %v %v", rs, err)
		}
	})
	t.Run("rpc", func(t *testing.T) {
		shares, err := s.ListShares(ctxT(t))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, x := range shares {
			found = found || strings.EqualFold(x.Name, tg.share)
		}
		if !found {
			t.Fatalf("share %s not listed in %v", tg.share, shares)
		}
		if _, err := s.ServerInfo(ctxT(t)); err != nil {
			t.Fatal(err)
		}
		if ifs, err := s.Interfaces(ctxT(t)); err != nil || len(ifs) == 0 {
			t.Fatalf("interfaces %v %v", ifs, err)
		}
	})
}
