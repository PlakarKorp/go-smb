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
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/internal/channel"
	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

// TestSelfFeatures covers server configurations a third-party server
// cannot be asked for: guest and null sessions, restricted, read-only and
// encrypted shares, previous versions, multichannel and policies.
func TestSelfFeatures(t *testing.T) {
	users := func(user, _ string) ([]byte, bool) {
		switch strings.ToLower(user) {
		case "alice", "bob":
			return ntlm.NTHash("pw-" + strings.ToLower(user)), true
		}
		return nil, false
	}
	pub, snap := memfs.New(), memfs.New()
	srv := &server.Server{Accounts: users, Guest: true, Anonymous: true, Multichannel: true, Logf: t.Logf,
		Shares: []*server.Share{
			{Name: "data", FS: memfs.New()},
			{Name: "pub", FS: pub, Guest: true, ReadOnly: true},
			{Name: "alice", FS: memfs.New(), Users: []string{"alice"}},
			{Name: "enc", FS: memfs.New(), Encrypt: true},
			{Name: "snap", FS: snap},
		}}
	addr := serve(t, srv)
	alice := &client.NTLM{User: "alice", Password: "pw-alice"}
	bob := &client.NTLM{User: "bob", Password: "pw-bob"}
	dialAs := func(t *testing.T, auth client.Authenticator, dialects ...smb2.Dialect) (*client.Session, error) {
		s, err := (&client.Dialer{Auth: auth, Dialects: dialects}).Dial(ctxT(t), addr)
		if err == nil {
			t.Cleanup(func() { _ = s.Close() })
		}
		return s, err
	}
	must := func(t *testing.T, auth client.Authenticator, dialects ...smb2.Dialect) *client.Session {
		t.Helper()
		s, err := dialAs(t, auth, dialects...)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	put := func(t *testing.T, m *memfs.FS, name, data string) {
		t.Helper()
		f, err := m.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte(data), 0); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("anonymous", func(t *testing.T) {
		ctx := ctxT(t)
		put(t, pub, "readme", "hi")
		s := must(t, client.Anonymous{})
		if !s.IsAnonymous() || s.SessionKey() != nil {
			t.Fatal("not a null session")
		}
		sh := mount(t, s, "pub")
		if b, err := sh.ReadFile(ctx, "readme"); err != nil || string(b) != "hi" {
			t.Fatal(b, err)
		}
		if err := sh.WriteFile(ctx, "x", nil, 0o644); !errors.Is(err, fs.ErrPermission) {
			t.Fatal("write on a read-only share:", err)
		}
		if err := sh.Remove(ctx, "readme"); !errors.Is(err, fs.ErrPermission) {
			t.Fatal("remove on a read-only share:", err)
		}
		for _, name := range []string{"data", "alice"} {
			if _, err := s.Mount(ctx, name); !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("anonymous mount of %s: %v", name, err)
			}
		}
		if _, err := s.Bind(ctx, &client.Dialer{Auth: client.Anonymous{}}, addr); !errors.Is(err, client.ErrNoMultichannel) {
			t.Fatal("bind of a null session:", err)
		}
	})

	t.Run("guest", func(t *testing.T) {
		s := must(t, &client.NTLM{User: "mallory", Password: "x"})
		if !s.IsGuest() {
			t.Fatal("unknown user not mapped to guest")
		}
		mount(t, s, "pub")
		if _, err := s.Mount(ctxT(t), "data"); err == nil {
			t.Fatal("guest mounted a non-guest share")
		}
	})

	t.Run("users", func(t *testing.T) {
		mount(t, must(t, alice), "alice")
		if _, err := must(t, bob).Mount(ctxT(t), "alice"); !errors.Is(err, fs.ErrPermission) {
			t.Fatal("bob mounted alice's share:", err)
		}
	})

	t.Run("encrypted share", func(t *testing.T) {
		ctx := ctxT(t)
		for _, d := range []smb2.Dialect{smb2.SMB300, smb2.SMB311} {
			sh := mount(t, must(t, alice, d), "enc")
			if !sh.Encrypted() {
				t.Fatalf("%v: share not encrypted", d)
			}
			if err := sh.WriteFile(ctx, "f", []byte("sealed"), 0o644); err != nil {
				t.Fatal(err)
			}
			if b, err := sh.ReadFile(ctx, "f"); err != nil || string(b) != "sealed" {
				t.Fatal(b, err)
			}
		}
		if _, err := must(t, alice, smb2.SMB210).Mount(ctx, "enc"); err == nil {
			t.Fatal("SMB 2.1 mounted an encrypted share")
		}
	})

	t.Run("previous versions", func(t *testing.T) {
		ctx := ctxT(t)
		when := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
		put(t, snap, "doc", "old")
		snap.Snapshot(when)
		put(t, snap, "doc", "new")
		sh := mount(t, must(t, alice), "snap")
		f, err := sh.OpenFile(ctx, "doc", 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := f.Snapshots(ctx)
		_ = f.Close()
		token := when.Format("@GMT-2006.01.02-15.04.05")
		if err != nil || len(tokens) != 1 || tokens[0] != token {
			t.Fatal(tokens, err)
		}
		old, err := sh.Create(ctx, "doc", &client.OpenOptions{DesiredAccess: smb2.GenericRead,
			CreateDisposition: smb2.FileOpen, ShareAccess: smb2.FileShareRead, Timewarp: smb2.NewFiletime(when)})
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 16)
		n, _ := old.ReadAt(b, 0)
		_ = old.Close()
		if string(b[:n]) != "old" {
			t.Fatalf("timewarp read %q", b[:n])
		}
		if b, err := sh.ReadFile(ctx, token+"/doc"); err != nil || string(b) != "old" {
			t.Fatalf("token path read %q, %v", b, err)
		}
		if err := sh.WriteFile(ctx, token+"/doc", []byte("x"), 0o644); err == nil {
			t.Fatal("wrote into a previous version")
		}
		if _, err := sh.ReadFile(ctx, "@GMT-2000.01.01-00.00.00/doc"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("unknown version:", err)
		}
	})

	t.Run("multichannel", func(t *testing.T) {
		ctx := ctxT(t)
		for _, d := range []smb2.Dialect{smb2.SMB300, smb2.SMB302, smb2.SMB311} {
			t.Run(d.String(), func(t *testing.T) {
				s := must(t, alice, d)
				sh := mount(t, s, "data")
				name := "mc-" + d.String()
				if err := sh.WriteFile(ctx, name, []byte("both"), 0o644); err != nil {
					t.Fatal(err)
				}
				ch, err := s.Bind(ctx, &client.Dialer{Auth: alice}, addr)
				if err != nil {
					t.Fatal(err)
				}
				if b, err := mount(t, ch, "data").ReadFile(ctx, name); err != nil || string(b) != "both" {
					t.Fatal(b, err)
				}
				if err := ch.Close(); err != nil {
					t.Fatal(err)
				}
				if err := s.Echo(ctx); err != nil {
					t.Fatal("session lost with its channel:", err)
				}
				if _, err := s.Bind(ctx, &client.Dialer{Auth: bob}, addr); err == nil {
					t.Fatal("bob bound alice's session")
				}
			})
		}
		s := must(t, alice, smb2.SMB210)
		if _, err := s.Bind(ctx, &client.Dialer{Auth: alice}, addr); !errors.Is(err, client.ErrNoMultichannel) {
			t.Fatal("bind on SMB 2.1:", err)
		}
	})

	t.Run("previous session", func(t *testing.T) {
		ctx := ctxT(t)
		old := must(t, alice)
		if _, err := (&client.Dialer{Auth: bob, PreviousSessionID: old.ID()}).Dial(ctx, addr); err != nil {
			t.Fatal(err)
		}
		mount(t, old, "data") // another user's reconnect leaves it alone
		if _, err := (&client.Dialer{Auth: alice, PreviousSessionID: old.ID()}).Dial(ctx, addr); err != nil {
			t.Fatal(err)
		}
		if _, err := old.Mount(ctx, "data"); err == nil {
			t.Fatal("previous session survived the reconnect")
		}
	})

	t.Run("policies", func(t *testing.T) {
		ctx := ctxT(t)
		strict := serve(t, &server.Server{Accounts: users, RequireSigning: true, EncryptData: true, RejectUnencrypted: true,
			Dialects: []smb2.Dialect{smb2.SMB210, smb2.SMB311}, Ciphers: []uint16{smb2.AES256GCM},
			SigningAlgorithms: []uint16{smb2.AESCMAC}, Shares: []*server.Share{{Name: "data", FS: memfs.New()}}})
		s, err := (&client.Dialer{Auth: alice}).Dial(ctx, strict)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		if s.Dialect() != smb2.SMB311 || s.Cipher() != smb2.AES256GCM || s.SigningAlgorithm() != smb2.AESCMAC || !s.Encrypted() {
			t.Fatalf("%v cipher %d signing %d encrypted %v", s.Dialect(), s.Cipher(), s.SigningAlgorithm(), s.Encrypted())
		}
		if err := mount(t, s, "data").WriteFile(ctx, "f", []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := (&client.Dialer{Auth: alice, Dialects: []smb2.Dialect{smb2.SMB210}}).Dial(ctx, strict); err == nil {
			t.Fatal("unencrypted session accepted")
		}
		if _, err := (&client.Dialer{Auth: alice, Dialects: []smb2.Dialect{smb2.SMB300}}).Dial(ctx, strict); err == nil {
			t.Fatal("dialect outside the server's list accepted")
		}
	})

	t.Run("smb1 upgrade", func(t *testing.T) {
		for _, c := range []struct {
			name    string
			offered []string
			want    smb2.Dialect
		}{
			{"wildcard", []string{"NT LM 0.12", "SMB 2.002", "SMB 2.???"}, smb2.SMB2Wild},
			{"2.0.2", []string{"NT LM 0.12", "SMB 2.002"}, smb2.SMB202},
			{"smb1 only", []string{"NT LM 0.12"}, 0},
		} {
			t.Run(c.name, func(t *testing.T) {
				nc, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = nc.Close() }()
				req := append([]byte{0xff, 'S', 'M', 'B', 0x72}, make([]byte, 27)...)
				var names []byte
				for _, d := range c.offered {
					names = append(append(append(names, 2), d...), 0)
				}
				req = append(req, 0, byte(len(names)), byte(len(names)>>8))
				if err := channel.WriteFrame(nc, append(req, names...)); err != nil {
					t.Fatal(err)
				}
				resp, err := channel.ReadFrame(nc)
				if c.want == 0 {
					if err == nil {
						t.Fatal("answered a client without SMB2")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				neg, err := smb2.DecodeNegotiateResponse(resp)
				if err != nil || neg.DialectRevision != c.want {
					t.Fatal(neg, err)
				}
			})
		}
	})

	t.Run("shutdown", func(t *testing.T) {
		ctx := ctxT(t)
		if err := (&server.Server{}).ListenAndServe("127.0.0.1:-1"); err == nil {
			t.Fatal("listened on a bad address")
		}
		srv := &server.Server{Accounts: users, Shares: []*server.Share{{Name: "data", FS: memfs.New()}}}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(l) }()
		s, err := (&client.Dialer{Auth: alice}).Dial(ctx, l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		// The session stays open, so Shutdown waits for ctx, then closes it.
		sctx, cancel := context.WithCancel(ctx)
		cancel()
		if err := srv.Shutdown(sctx); !errors.Is(err, context.Canceled) {
			t.Fatal("shutdown:", err)
		}
		if err := <-served; !errors.Is(err, server.ErrServerClosed) {
			t.Fatal("serve:", err)
		}
		if err := s.Echo(ctx); err == nil {
			t.Fatal("session survived shutdown")
		}
		if err := srv.Serve(l); !errors.Is(err, server.ErrServerClosed) {
			t.Fatal("serve after shutdown:", err)
		}
	})
}
