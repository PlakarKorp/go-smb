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

package krb_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	asn1 "github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"

	"github.com/PlakarKorp/go-smb/krb"
	"github.com/PlakarKorp/go-smb/spnego"
)

const realm = "GOSMB.TEST"

type kdc struct {
	kt    *keytab.Keytab
	etype int32
	err   error
	// issued, if set, receives the session key; tweak alters it.
	issued *types.EncryptionKey
	tweak  func(*types.EncryptionKey)
}

func (k kdc) GetServiceTicket(spn string) (messages.Ticket, types.EncryptionKey, error) {
	if k.err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, k.err
	}
	now := time.Now().UTC()
	tkt, key, err := messages.NewTicket(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"), realm,
		types.NewPrincipalName(nametype.KRB_NT_SRV_INST, spn), realm, types.NewKrbFlags(), k.kt,
		k.etype, 1, now, now, now.Add(time.Hour), now.Add(time.Hour))
	if k.issued != nil {
		*k.issued = key
	}
	if k.tweak != nil {
		k.tweak(&key)
	}
	return tkt, key, err
}

func newKeytab(t *testing.T, pass string, etype int32) *keytab.Keytab {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry("cifs/srv", realm, pass, time.Now(), 1, etype); err != nil {
		t.Fatal(err)
	}
	return kt
}

func initiator(t *testing.T, src krb.TicketSource) spnego.Mech {
	t.Helper()
	mechs, err := (&krb.Client{Source: src, Realm: realm, User: "alice"}).Mechs("srv:445")
	if err != nil || len(mechs) != 1 {
		t.Fatal(mechs, err)
	}
	return mechs[0]
}

func TestSPNEGOExchange(t *testing.T) {
	// gokrb5's NewTicket mints short session keys for the RFC 8009 etypes,
	// so they cannot be tested this way.
	for _, et := range []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC} {
		kt := newKeytab(t, "secret", et)
		acc := &krb.Acceptor{Keytab: kt}
		ini := &spnego.Initiator{Mechs: []spnego.Mech{initiator(t, kdc{kt: kt, etype: et})}}
		sa := &spnego.Acceptor{Mechs: []func() spnego.Mech{acc.Mech}}

		tok, _, err := ini.Step(sa.InitToken())
		if err != nil {
			t.Fatal(et, err)
		}
		var cdone, sdone bool
		for range 4 {
			if tok, sdone, err = sa.Step(tok); err != nil {
				t.Fatal(et, "acceptor:", err)
			}
			if tok, cdone, err = ini.Step(tok); err != nil {
				t.Fatal(et, "initiator:", err)
			}
			if cdone && sdone {
				break
			}
		}
		if !cdone || !sdone {
			t.Fatalf("etype %d: not established", et)
		}
		ck, sk := ini.SessionKey(), sa.Mech().SessionKey()
		if len(ck) == 0 || !bytes.Equal(ck, sk) {
			t.Fatalf("etype %d: keys differ", et)
		}
		id, ok := sa.Mech().(interface{ Principal() (string, string) })
		if !ok {
			t.Fatal("acceptor names no principal")
		}
		if u, r := id.Principal(); u != "alice" || r != realm {
			t.Fatal(u, r)
		}
	}
}

// exchange runs the raw mechanism: AP-REQ, then AP-REP.
func exchange(t *testing.T, ini, acc spnego.Mech) {
	t.Helper()
	req, done, err := ini.Step(nil)
	if err != nil || done {
		t.Fatal(done, err)
	}
	rep, done, err := acc.Step(req)
	if err != nil || !done {
		t.Fatal(done, err)
	}
	if _, done, err = ini.Step(rep); err != nil || !done {
		t.Fatal(done, err)
	}
}

func TestMIC(t *testing.T) {
	kt := newKeytab(t, "secret", etypeID.AES256_CTS_HMAC_SHA1_96)
	ini, acc := initiator(t, kdc{kt: kt, etype: etypeID.AES256_CTS_HMAC_SHA1_96}), (&krb.Acceptor{Keytab: kt}).Mech()
	if ini.SessionKey() != nil || acc.SessionKey() != nil {
		t.Fatal("key before establishment")
	}
	exchange(t, ini, acc)
	msg := []byte("mechTypes")
	if !acc.VerifyMIC(msg, ini.MIC(msg)) || !ini.VerifyMIC(msg, acc.MIC(msg)) {
		t.Fatal("MIC rejected")
	}
	if acc.VerifyMIC([]byte("other"), ini.MIC(msg)) || ini.VerifyMIC(msg, ini.MIC(msg)) || acc.VerifyMIC(msg, []byte{1}) {
		t.Fatal("bad MIC accepted")
	}
	if _, _, err := acc.Step(nil); !errors.Is(err, krb.ErrToken) {
		t.Fatal("step after done:", err)
	}
}

func TestReplay(t *testing.T) {
	kt := newKeytab(t, "secret", etypeID.AES256_CTS_HMAC_SHA1_96)
	a := &krb.Acceptor{Keytab: kt, MaxSkew: time.Minute}
	req, _, err := initiator(t, kdc{kt: kt, etype: etypeID.AES256_CTS_HMAC_SHA1_96}).Step(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Mech().Step(req); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Mech().Step(req); !errors.Is(err, krb.ErrReplay) {
		t.Fatal("replay accepted:", err)
	}
}

func TestRejects(t *testing.T) {
	kt := newKeytab(t, "secret", etypeID.AES256_CTS_HMAC_SHA1_96)
	other := newKeytab(t, "another", etypeID.AES256_CTS_HMAC_SHA1_96)
	good := kdc{kt: kt, etype: etypeID.AES256_CTS_HMAC_SHA1_96}

	t.Run("wrong service key", func(t *testing.T) {
		req, _, _ := initiator(t, good).Step(nil)
		if _, _, err := (&krb.Acceptor{Keytab: other}).Mech().Step(req); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("no ticket", func(t *testing.T) {
		if _, _, err := initiator(t, kdc{err: errors.New("kdc down")}).Step(nil); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("unknown etype", func(t *testing.T) {
		if _, _, err := initiator(t, kdc{kt: kt, etype: 99}).Step(nil); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("malformed", func(t *testing.T) {
		acc := (&krb.Acceptor{Keytab: kt}).Mech()
		for _, tok := range [][]byte{nil, {0x60, 0}, spnego.WrapGSS(spnego.OIDNTLMSSP, []byte{1, 0}),
			spnego.WrapGSS(spnego.OIDKerberos5, []byte{2, 0}), spnego.WrapGSS(spnego.OIDMSKerberos5, []byte{1, 0, 0})} {
			if _, _, err := acc.Step(tok); err == nil {
				t.Fatalf("accepted %x", tok)
			}
		}
	})
	t.Run("bad AP-REP", func(t *testing.T) {
		for _, tok := range [][]byte{
			spnego.WrapGSS(spnego.OIDKerberos5, []byte{1, 0}),
			spnego.WrapGSS(spnego.OIDKerberos5, []byte{2, 0, 5}),
			spnego.WrapGSS(spnego.OIDKerberos5, []byte{3, 0, 5}),
			{0x60},
		} {
			ini := initiator(t, good)
			if _, _, err := ini.Step(nil); err != nil {
				t.Fatal(err)
			}
			if _, _, err := ini.Step(tok); err == nil {
				t.Fatalf("accepted %x", tok)
			}
		}
	})
	t.Run("AP-REP for another authenticator", func(t *testing.T) {
		acc := (&krb.Acceptor{Keytab: kt}).Mech()
		ini1, ini2 := initiator(t, good), initiator(t, good)
		req1, _, _ := ini1.Step(nil)
		if _, _, err := ini2.Step(nil); err != nil {
			t.Fatal(err)
		}
		rep, _, err := acc.Step(req1)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ini2.Step(rep); err == nil {
			t.Fatal("accepted another context's AP-REP")
		}
	})
	t.Run("KRB-ERROR", func(t *testing.T) {
		ke := messages.NewKRBError(types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "cifs/srv"), realm, 41, "integrity")
		b, err := ke.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		ini := initiator(t, good)
		if _, _, err := ini.Step(nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ini.Step(spnego.WrapGSS(spnego.OIDKerberos5, append([]byte{3, 0}, b...))); !errors.Is(err, krb.ErrRejected) {
			t.Fatal(err)
		}
	})
}

func TestNew(t *testing.T) {
	cl := client.NewWithPassword("alice", realm, "secret", config.New())
	c := krb.New(cl)
	if c.User != "alice" || c.Realm != realm || c.Source == nil {
		t.Fatalf("%+v", c)
	}
	c.SPN = "cifs/elsewhere"
	m, err := c.Mechs("srv")
	if err != nil || !m[0].OID().Equal(spnego.OIDKerberos5) {
		t.Fatal(err)
	}
	if ini := m[0].(*krb.Initiator); ini.SPN != "cifs/elsewhere" {
		t.Fatal(ini.SPN)
	}
}

// authOf decrypts the authenticator of an initiator's AP-REQ.
func authOf(t *testing.T, tok []byte, key types.EncryptionKey) types.Authenticator {
	t.Helper()
	_, b, err := spnego.UnwrapGSS(tok)
	if err != nil {
		t.Fatal(err)
	}
	var req messages.APReq
	if err := req.Unmarshal(b[2:]); err != nil {
		t.Fatal(err)
	}
	if err := req.DecryptAuthenticator(key); err != nil {
		t.Fatal(err)
	}
	return req.Authenticator
}

// apRep seals plain as the encrypted part of an AP-REP token.
func apRep(t *testing.T, plain []byte, key types.EncryptionKey) []byte {
	t.Helper()
	enc, err := crypto.GetEncryptedData(plain, key, keyusage.AP_REP_ENCPART, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := asn1.Marshal(messages.APRep{PVNO: 5, MsgType: msgtype.KRB_AP_REP, EncPart: enc})
	if err != nil {
		t.Fatal(err)
	}
	return spnego.WrapGSS(spnego.OIDKerberos5, append([]byte{2, 0}, asn1tools.AddASNAppTag(b, asnAppTag.APREP)...))
}

func encPart(t *testing.T, p messages.EncAPRepPart) []byte {
	t.Helper()
	b, err := asn1.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return asn1tools.AddASNAppTag(b, asnAppTag.EncAPRepPart)
}

func TestCraftedAPRep(t *testing.T) {
	kt := newKeytab(t, "secret", etypeID.AES256_CTS_HMAC_SHA1_96)
	start := func() (spnego.Mech, types.Authenticator, types.EncryptionKey) {
		var key types.EncryptionKey
		ini := initiator(t, kdc{kt: kt, etype: etypeID.AES256_CTS_HMAC_SHA1_96, issued: &key})
		if m := ini.MIC([]byte("x")); m != nil {
			t.Fatal("MIC before establishment")
		}
		req, _, err := ini.Step(nil)
		if err != nil {
			t.Fatal(err)
		}
		return ini, authOf(t, req, key), key
	}

	t.Run("garbage", func(t *testing.T) {
		ini, _, key := start()
		if _, _, err := ini.Step(apRep(t, []byte("not asn.1"), key)); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("wrong cusec", func(t *testing.T) {
		ini, auth, key := start()
		p := messages.EncAPRepPart{CTime: auth.CTime.Truncate(time.Second), Cusec: auth.Cusec + 1}
		if _, _, err := ini.Step(apRep(t, encPart(t, p), key)); !errors.Is(err, krb.ErrMutual) {
			t.Fatal(err)
		}
	})
	t.Run("no acceptor subkey", func(t *testing.T) {
		ini, auth, key := start()
		p := messages.EncAPRepPart{CTime: auth.CTime.Truncate(time.Second), Cusec: auth.Cusec}
		if _, done, err := ini.Step(apRep(t, encPart(t, p), key)); err != nil || !done {
			t.Fatal(done, err)
		}
		if !bytes.Equal(ini.SessionKey(), auth.SubKey.KeyValue) {
			t.Fatal("session key is not the initiator subkey")
		}
	})
}

func TestCraftedAPReq(t *testing.T) {
	kt := newKeytab(t, "secret", etypeID.AES256_CTS_HMAC_SHA1_96)
	craft := func(sub types.EncryptionKey, mutual bool) ([]byte, types.EncryptionKey) {
		var key types.EncryptionKey
		tkt, _, err := kdc{kt: kt, etype: etypeID.AES256_CTS_HMAC_SHA1_96, issued: &key}.GetServiceTicket("cifs/srv")
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		auth := types.Authenticator{AVNO: 5, CRealm: realm, CName: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"),
			CTime: now, Cusec: now.Nanosecond() / 1000, SubKey: sub}
		req, err := messages.NewAPReq(tkt, key, auth)
		if err != nil {
			t.Fatal(err)
		}
		if mutual {
			types.SetFlag(&req.APOptions, flags.APOptionMutualRequired)
		}
		b, err := req.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return spnego.WrapGSS(spnego.OIDKerberos5, append([]byte{1, 0}, b...)), key
	}
	a := &krb.Acceptor{Keytab: kt}

	t.Run("no subkey, no mutual", func(t *testing.T) {
		tok, key := craft(types.EncryptionKey{}, false)
		m := a.Mech()
		out, done, err := m.Step(tok)
		if err != nil || !done || out != nil {
			t.Fatal(out, done, err)
		}
		if !bytes.Equal(m.SessionKey(), key.KeyValue) {
			t.Fatal("session key is not the ticket key")
		}
		if m.MIC([]byte("x")) == nil {
			t.Fatal("no MIC")
		}
	})
	t.Run("unknown subkey etype", func(t *testing.T) {
		tok, _ := craft(types.EncryptionKey{KeyType: 99, KeyValue: make([]byte, 16)}, true)
		if _, _, err := a.Mech().Step(tok); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestBadSessionKeys(t *testing.T) {
	kt := newKeytab(t, "secret", etypeID.AES256_CTS_HMAC_SHA1_96)
	for name, tweak := range map[string]func(*types.EncryptionKey){
		"unknown etype": func(k *types.EncryptionKey) { k.KeyType = 99 },
		"short key":     func(k *types.EncryptionKey) { k.KeyValue = k.KeyValue[:5] },
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := initiator(t, kdc{kt: kt, etype: etypeID.AES256_CTS_HMAC_SHA1_96, tweak: tweak}).Step(nil); err == nil {
				t.Fatal("no error")
			}
		})
	}
}
