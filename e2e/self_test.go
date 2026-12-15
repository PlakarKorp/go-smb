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
	"net"
	"strings"
	"testing"

	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
	"github.com/PlakarKorp/go-smb/vfs/osfs"
)

func serve(t *testing.T, srv *server.Server) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(l) // ends with ErrServerClosed
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
	return l.Addr().String()
}

func accounts(user, domain string) ([]byte, bool) {
	if strings.EqualFold(user, "testuser") {
		return ntlm.NTHash("testpass"), true
	}
	return nil, false
}

func TestSelfMemfs(t *testing.T) {
	srv := &server.Server{Accounts: accounts, Guest: true, Multichannel: true, Logf: t.Logf,
		Compression: []uint16{smb2.CompressionLZ77, smb2.CompressionLZ77Huff, smb2.CompressionLZNT1, smb2.CompressionPatternV1},
		Shares:      []*server.Share{{Name: "data", FS: memfs.New()}}}
	runSuite(t, &target{addr: serve(t, srv), user: "testuser", pass: "testpass", share: "data"})
}

func TestSelfOsfs(t *testing.T) {
	root, err := osfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var fsys vfs.FS = root
	srv := &server.Server{Accounts: accounts, Logf: t.Logf, Shares: []*server.Share{{Name: "data", FS: fsys}}}
	runSuite(t, &target{addr: serve(t, srv), user: "testuser", pass: "testpass", share: "data", noCompression: true})
}
