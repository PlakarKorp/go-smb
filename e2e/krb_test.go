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
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"

	"github.com/PlakarKorp/go-smb/krb"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/spnego"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

const testRealm = "GOSMB.TEST"

// mintKDC issues service tickets straight from the service keytab, as a
// KDC would.
type mintKDC struct {
	kt   *keytab.Keytab
	user string
}

func (k mintKDC) GetServiceTicket(spn string) (messages.Ticket, types.EncryptionKey, error) {
	now := time.Now().UTC()
	return messages.NewTicket(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, k.user), testRealm,
		types.NewPrincipalName(nametype.KRB_NT_SRV_INST, spn), testRealm, types.NewKrbFlags(), k.kt,
		etypeID.AES256_CTS_HMAC_SHA1_96, 1, now, now, now.Add(time.Hour), now.Add(time.Hour))
}

func serviceKeytab(t *testing.T, spn string) *keytab.Keytab {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(spn, testRealm, "service secret", time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	return kt
}

func TestSelfKerberos(t *testing.T) {
	kt := serviceKeytab(t, "cifs/127.0.0.1")
	acc := &krb.Acceptor{Keytab: kt}
	srv := &server.Server{Accounts: accounts, Logf: t.Logf, Mechs: []func() spnego.Mech{acc.Mech},
		Shares: []*server.Share{{Name: "data", FS: memfs.New(), Users: []string{"testuser"}}}}
	auth := &krb.Client{Source: mintKDC{kt: kt, user: "testuser"}, Realm: testRealm, User: "testuser"}
	runSuite(t, &target{addr: serve(t, srv), user: "testuser", pass: "testpass", share: "data", noCompression: true, auth: auth})
}

// TestKDC runs the suite over Kerberos against a real KDC: the e2e/kdc
// image, with SMB_E2E_KDC its address and SMB_E2E_KDC_KEYTAB the keytab
// copied out of it.
func TestKDC(t *testing.T) {
	addr, ktPath := os.Getenv("SMB_E2E_KDC"), os.Getenv("SMB_E2E_KDC_KEYTAB")
	if addr == "" || ktPath == "" {
		t.Skip("SMB_E2E_KDC and SMB_E2E_KDC_KEYTAB not set")
	}
	kt, err := keytab.Load(ktPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.NewFromString(fmt.Sprintf("[libdefaults]\n default_realm = %s\n udp_preference_limit = 1\n"+
		"[realms]\n %s = {\n  kdc = %s\n }\n", testRealm, testRealm, addr))
	if err != nil {
		t.Fatal(err)
	}
	cl := client.NewWithPassword("testuser", testRealm, "testpass", cfg, client.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Destroy)
	acc := &krb.Acceptor{Keytab: kt}
	srv := &server.Server{Logf: t.Logf, Mechs: []func() spnego.Mech{acc.Mech},
		Shares: []*server.Share{{Name: "data", FS: memfs.New(), Users: []string{"testuser"}}}}
	runSuite(t, &target{addr: serve(t, srv), share: "data", noCompression: true, auth: krb.New(cl)})
}

// TestSambaAD runs the suite over Kerberos against the e2e/samba-ad
// domain controller:
//
//	docker build -t go-smb-samba-ad:e2e e2e/samba-ad
//	docker run -d --privileged --name go-smb-samba-ad --hostname dc -p 14470:445 -p 18890:88 go-smb-samba-ad:e2e
//	SMB_E2E_SAMBA_AD=127.0.0.1:14470 SMB_E2E_SAMBA_AD_KDC=127.0.0.1:18890 go test ./e2e -run TestSambaAD
func TestSambaAD(t *testing.T) {
	addr, kdc := os.Getenv("SMB_E2E_SAMBA_AD"), os.Getenv("SMB_E2E_SAMBA_AD_KDC")
	if addr == "" || kdc == "" {
		t.Skip("SMB_E2E_SAMBA_AD and SMB_E2E_SAMBA_AD_KDC not set")
	}
	const realm = "GOSMBAD.TEST"
	cfg, err := config.NewFromString(fmt.Sprintf("[libdefaults]\n default_realm = %s\n udp_preference_limit = 1\n"+
		"[realms]\n %s = {\n  kdc = %s\n }\n", realm, realm, kdc))
	if err != nil {
		t.Fatal(err)
	}
	cl := client.NewWithPassword("testuser", realm, "Testpass1!", cfg, client.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Destroy)
	auth := krb.New(cl)
	auth.SPN = "cifs/dc"
	runSuite(t, &target{addr: addr, user: "testuser", pass: "Testpass1!", share: "data", auth: auth,
		noSnapshots: true, opaqueSymlinks: true, noCompression: true})
}
