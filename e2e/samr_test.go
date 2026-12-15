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
	"os"
	"slices"
	"testing"

	"github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/dcerpc"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

// TestSAMR enumerates the account domain the same way against our server
// and, when SMB_E2E_SAMBA is set, the e2e/samba container.
func TestSAMR(t *testing.T) {
	srv := &server.Server{Accounts: accounts, Logf: t.Logf, Shares: []*server.Share{{Name: "data", FS: memfs.New(), Users: []string{"testuser"}}}}
	targets := map[string]string{"self": serve(t, srv)}
	if addr := os.Getenv("SMB_E2E_SAMBA"); addr != "" {
		targets["samba"] = addr
	}
	for name, addr := range targets {
		t.Run(name, func(t *testing.T) {
			ctx := ctxT(t)
			s := dial(t, &target{addr: addr, user: "testuser", pass: "testpass"}, &client.Dialer{})
			m, err := s.OpenSAMR(ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := m.Close(ctx); err != nil {
					t.Error(err)
				}
			})
			domains, err := m.Domains(ctx)
			if err != nil || len(domains) != 2 || !slices.Contains(domains, "Builtin") {
				t.Fatal(domains, err)
			}
			if sid, err := m.LookupDomain(ctx, "Builtin"); err != nil || sid != "S-1-5-32" {
				t.Fatal(sid, err)
			}
			account := domains[0]
			if account == "Builtin" {
				account = domains[1]
			}
			sid, err := m.LookupDomain(ctx, account)
			if err != nil {
				t.Fatal(err)
			}
			d, err := m.OpenDomain(ctx, sid)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := d.Close(ctx); err != nil {
					t.Error(err)
				}
			})
			if _, err := d.Info(ctx, 2); err != nil {
				t.Fatal(err)
			}
			users, err := d.Users(ctx)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(users, func(e dcerpc.SamEntry) bool { return e.Name == "testuser" })
			if i < 0 {
				t.Fatalf("testuser not in %v", users)
			}
			rid := users[i].RID
			rids, types, err := d.LookupNames(ctx, []string{"testuser"})
			if err != nil || rids[0] != rid || types[0] != dcerpc.SidTypeUser {
				t.Fatal(rids, types, err)
			}
			if names, _, err := d.LookupRIDs(ctx, []uint32{rid}); err != nil || names[0] != "testuser" {
				t.Fatal(names, err)
			}
			if info, err := d.UserInfo(ctx, rid, 21); err != nil || info.Name != "testuser" || info.RID != rid {
				t.Fatal(info, err)
			}
			groups, err := d.UserGroups(ctx, rid)
			if err != nil || !slices.ContainsFunc(groups, func(g dcerpc.RIDAttr) bool { return g.RID == 513 }) {
				t.Fatal(groups, err)
			}
		})
	}
}
