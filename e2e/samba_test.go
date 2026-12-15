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
	"testing"
)

// TestSamba runs the suite against the e2e/samba container:
//
//	docker build -t go-smb-samba:e2e e2e/samba
//	docker run -d --name go-smb-samba -p 14450:445 go-smb-samba:e2e
//	SMB_E2E_SAMBA=127.0.0.1:14450 go test ./e2e -run TestSamba
func TestSamba(t *testing.T) {
	addr := os.Getenv("SMB_E2E_SAMBA")
	if addr == "" {
		t.Skip("SMB_E2E_SAMBA not set")
	}
	runSuite(t, &target{addr: addr, user: "testuser", pass: "testpass", share: "data", noSnapshots: true, opaqueSymlinks: true, noCompression: true})
}

// TestNAS runs the suite against a real server; the password comes from
// the environment, never the command line.
func TestNAS(t *testing.T) {
	addr, user, pass, share := os.Getenv("SMB_E2E_NAS"), os.Getenv("SMB_E2E_NAS_USER"), os.Getenv("SMB_E2E_NAS_PASSWORD"), os.Getenv("SMB_E2E_NAS_SHARE")
	if addr == "" || user == "" || pass == "" || share == "" {
		t.Skip("SMB_E2E_NAS, SMB_E2E_NAS_USER, SMB_E2E_NAS_PASSWORD and SMB_E2E_NAS_SHARE not set")
	}
	runSuite(t, &target{addr: addr, user: user, pass: pass, share: share, noSnapshots: true, opaqueSymlinks: true, noCompression: true})
}
