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

package spnego

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PlakarKorp/go-smb/ntlm"
)

func lookup(user, _ string) ([]byte, bool) {
	if strings.EqualFold(user, "alice") {
		return ntlm.NTHash("secret"), true
	}
	return nil, false
}

func newAcceptor() *Acceptor {
	return &Acceptor{Mechs: []func() Mech{func() Mech {
		return &NTLMAcceptor{Server: &ntlm.Server{NbComputer: "SRV", NbDomain: "WG", Lookup: lookup}}
	}}}
}

func exchange(t *testing.T, ini *Initiator, acc *Acceptor) error {
	t.Helper()
	return exchangeFrom(t, ini, acc, acc.InitToken())
}

func exchangeFrom(t *testing.T, ini *Initiator, acc *Acceptor, hint []byte) error {
	t.Helper()
	tok, _, err := ini.Step(hint)
	if err != nil {
		return err
	}
	for range 4 {
		resp, accDone, err := acc.Step(tok)
		if err != nil {
			return err
		}
		var iniDone bool
		tok, iniDone, err = ini.Step(resp)
		if err != nil {
			return err
		}
		if iniDone && accDone {
			return nil
		}
	}
	return errors.New("no convergence")
}

func TestNTLMExchange(t *testing.T) {
	ini := &Initiator{Mechs: []Mech{NTLMInitiator{&ntlm.Client{User: "alice", Password: "secret"}}}}
	acc := newAcceptor()
	if err := exchange(t, ini, acc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ini.SessionKey(), acc.Mech().SessionKey()) || len(ini.SessionKey()) != 16 {
		t.Fatal("session keys differ")
	}
	if !ini.Mech().OID().Equal(OIDNTLMSSP) {
		t.Fatal("mech")
	}
}

func TestNTLMWrongPassword(t *testing.T) {
	ini := &Initiator{Mechs: []Mech{NTLMInitiator{&ntlm.Client{User: "alice", Password: "bad"}}}}
	if err := exchange(t, ini, newAcceptor()); !errors.Is(err, ntlm.ErrAuth) {
		t.Fatalf("got %v", err)
	}
}

func TestParseRoundTrip(t *testing.T) {
	init := &NegTokenInit{MechTypes: []asn1.ObjectIdentifier{OIDKerberos5, OIDNTLMSSP}, MechToken: []byte("tok"), MechListMIC: []byte("mic")}
	got, err := Parse(init.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	gi := got.(*NegTokenInit)
	if len(gi.MechTypes) != 2 || string(gi.MechToken) != "tok" || string(gi.MechListMIC) != "mic" {
		t.Fatalf("%+v", gi)
	}
	hint := &NegTokenInit{MechTypes: []asn1.ObjectIdentifier{OIDNTLMSSP}, HintName: HintName}
	got, err = Parse(hint.Marshal())
	if err != nil || got.(*NegTokenInit).HintName != HintName {
		t.Fatalf("%v %+v", err, got)
	}
	// Samba and Windows reject a hintName that is not a GeneralString.
	if !bytes.Contains(hint.Marshal(), append([]byte{asn1.TagGeneralString, byte(len(HintName))}, HintName...)) {
		t.Fatal("hintName is not a GeneralString")
	}
	resp := &NegTokenResp{NegState: AcceptIncomplete, SupportedMech: OIDNTLMSSP, ResponseToken: []byte("x")}
	got, err = Parse(resp.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	gr := got.(*NegTokenResp)
	if gr.NegState != AcceptIncomplete || !gr.SupportedMech.Equal(OIDNTLMSSP) || string(gr.ResponseToken) != "x" {
		t.Fatalf("%+v", gr)
	}
	got, _ = Parse((&NegTokenResp{NegState: -1}).Marshal())
	if got.(*NegTokenResp).NegState != -1 {
		t.Fatal("absent negState")
	}
}

type fakeMech struct {
	oid   asn1.ObjectIdentifier
	steps int
	err   error
	calls int
}

func (m *fakeMech) OID() asn1.ObjectIdentifier { return m.oid }

func (m *fakeMech) Step(in []byte) ([]byte, bool, error) {
	if m.err != nil {
		return nil, false, m.err
	}
	m.calls++
	return fmt.Appendf(nil, "%v#%d", m.oid, m.calls), m.calls >= m.steps, nil
}

func (m *fakeMech) SessionKey() []byte             { return []byte("key") }
func (m *fakeMech) MIC(msg []byte) []byte          { return append([]byte("mic:"), msg...) }
func (m *fakeMech) VerifyMIC(msg, mic []byte) bool { return bytes.Equal(mic, m.MIC(msg)) }

func ntlmInitiator(password string) Mech {
	return NTLMInitiator{&ntlm.Client{User: "alice", Password: password}}
}

func resp(t *testing.T, b []byte) *NegTokenResp {
	t.Helper()
	tok, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := tok.(*NegTokenResp)
	if !ok {
		t.Fatalf("got %T", tok)
	}
	return r
}

func TestInitiatorStep(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name  string
		mechs func() []Mech
		hint  []byte
		reply []byte
		want  error
		check func(t *testing.T, i *Initiator, out []byte)
	}{
		{name: "no mechanisms", mechs: func() []Mech { return nil }, want: ErrNoMech},
		{name: "no common mechanism", mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP}} },
			hint: (&NegTokenInit{MechTypes: []asn1.ObjectIdentifier{OIDKerberos5}}).Marshal(), want: ErrNoMech},
		{name: "first step fails", mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP, err: boom}} }, want: boom},
		{name: "unparsable hint ignored", mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 9}} },
			hint: []byte{0x60, 0xff}, reply: (&NegTokenResp{NegState: AcceptIncomplete, ResponseToken: []byte("c")}).Marshal(),
			check: func(t *testing.T, i *Initiator, out []byte) {
				if r := resp(t, out); string(r.ResponseToken) != "1.3.6.1.4.1.311.2.2.10#2" || r.MechListMIC != nil {
					t.Fatalf("%+v", r)
				}
			}},
		{name: "garbage reply", mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 9}} },
			reply: []byte("garbage"), want: ErrMalformed},
		{name: "init as reply", mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 9}} },
			reply: (&NegTokenInit{MechTypes: []asn1.ObjectIdentifier{OIDNTLMSSP}}).Marshal(), want: ErrMalformed},
		{name: "rejected", mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 9}} },
			reply: (&NegTokenResp{NegState: Reject}).Marshal(), want: ErrRejected},
		{name: "server picks another mechanism",
			mechs: func() []Mech {
				return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 9}, &fakeMech{oid: OIDKerberos5, steps: 9}}
			},
			reply: (&NegTokenResp{NegState: AcceptIncomplete, SupportedMech: OIDMSKerberos5}).Marshal(),
			check: func(t *testing.T, i *Initiator, out []byte) {
				if !i.Mech().OID().Equal(OIDKerberos5) {
					t.Fatalf("mech %v", i.Mech().OID())
				}
				if r := resp(t, out); string(r.ResponseToken) != "1.2.840.113554.1.2.2#1" || r.NegState != -1 {
					t.Fatalf("%+v", r)
				}
			}},
		{name: "server picks an unknown mechanism", mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 9}} },
			reply: (&NegTokenResp{NegState: AcceptIncomplete, SupportedMech: OIDNegoEx}).Marshal(), want: ErrNoMech},
		{name: "switched mechanism fails",
			mechs: func() []Mech {
				return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 9}, &fakeMech{oid: OIDKerberos5, err: boom}}
			},
			reply: (&NegTokenResp{NegState: AcceptIncomplete, SupportedMech: OIDKerberos5}).Marshal(), want: boom},
		{name: "mechanism step fails", mechs: func() []Mech { return []Mech{ntlmInitiator("secret")} },
			reply: (&NegTokenResp{NegState: AcceptIncomplete, ResponseToken: []byte("not a challenge")}).Marshal(), want: ntlm.ErrMalformed},
		{name: "bad mechListMIC", mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 2}} },
			reply: (&NegTokenResp{NegState: AcceptCompleted, ResponseToken: []byte("c"), MechListMIC: []byte("forged")}).Marshal(), want: ErrMechListMIC},
		{name: "completed",
			mechs: func() []Mech { return []Mech{&fakeMech{oid: OIDNTLMSSP, steps: 2}} },
			reply: (&NegTokenResp{NegState: AcceptCompleted, ResponseToken: []byte("c"),
				MechListMIC: append([]byte("mic:"), MarshalMechTypes([]asn1.ObjectIdentifier{OIDNTLMSSP})...)}).Marshal(),
			check: func(t *testing.T, i *Initiator, out []byte) {
				if out != nil || string(i.SessionKey()) != "key" {
					t.Fatalf("out %x key %q", out, i.SessionKey())
				}
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			i := &Initiator{Mechs: tt.mechs()}
			_, done, err := i.Step(tt.hint)
			if done {
				t.Fatal("done after the first step")
			}
			if err == nil && tt.reply != nil {
				var out []byte
				out, _, err = i.Step(tt.reply)
				if tt.check != nil && err == nil {
					tt.check(t, i, out)
				}
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
		})
	}
}

func TestAcceptorStep(t *testing.T) {
	ntlmInit := func() []byte {
		out, _, err := (&Initiator{Mechs: []Mech{ntlmInitiator("secret")}}).Step(nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	tests := []struct {
		name   string
		tokens func() [][]byte
		want   error
		reject bool
	}{
		{name: "garbage", tokens: func() [][]byte { return [][]byte{[]byte("garbage")} }, want: ErrMalformed},
		{name: "resp first", tokens: func() [][]byte { return [][]byte{(&NegTokenResp{NegState: -1}).Marshal()} }, want: ErrMalformed},
		{name: "second init", tokens: func() [][]byte { return [][]byte{ntlmInit(), ntlmInit()} }, want: ErrMalformed},
		{name: "no common mechanism", reject: true, want: ErrNoMech, tokens: func() [][]byte {
			return [][]byte{(&NegTokenInit{MechTypes: []asn1.ObjectIdentifier{OIDKerberos5}, MechToken: []byte("x")}).Marshal()}
		}},
		{name: "mechanism fails", reject: true, want: ntlm.ErrMalformed, tokens: func() [][]byte {
			return [][]byte{(&NegTokenInit{MechTypes: []asn1.ObjectIdentifier{OIDNTLMSSP}, MechToken: []byte("junk")}).Marshal()}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			acc := newAcceptor()
			var out []byte
			var err error
			for _, tok := range tt.tokens() {
				if out, _, err = acc.Step(tok); err != nil {
					break
				}
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if tt.reject && resp(t, out).NegState != Reject {
				t.Fatalf("reply %x is not a reject", out)
			}
		})
	}
	t.Run("session key before completion", func(t *testing.T) {
		acc := newAcceptor()
		if _, _, err := acc.Step(ntlmInit()); err != nil {
			t.Fatal(err)
		}
		if acc.Mech().SessionKey() != nil {
			t.Fatal("session key before authentication")
		}
	})
}

// The initiator's optimistic mechanism is not the acceptor's: RFC 4178 5
// has the acceptor name its choice and the initiator restart with it.
func TestMechanismSwitch(t *testing.T) {
	krb := &fakeMech{oid: OIDKerberos5, steps: 9}
	ini := &Initiator{Mechs: []Mech{krb, ntlmInitiator("secret")}}
	acc := newAcceptor()
	if err := exchangeFrom(t, ini, acc, nil); err != nil {
		t.Fatal(err)
	}
	if !ini.Mech().OID().Equal(OIDNTLMSSP) || krb.calls != 1 {
		t.Fatalf("mech %v, kerberos stepped %d times", ini.Mech().OID(), krb.calls)
	}
	if !bytes.Equal(ini.SessionKey(), acc.Mech().SessionKey()) {
		t.Fatal("session keys differ")
	}
}

func TestMechListMICTampered(t *testing.T) {
	forge := func(t *testing.T, b []byte) []byte {
		r := resp(t, b)
		if len(r.MechListMIC) == 0 {
			t.Fatal("no mechListMIC to tamper with")
		}
		r.MechListMIC[5] ^= 1
		return r.Marshal()
	}
	t.Run("from initiator", func(t *testing.T) {
		ini := &Initiator{Mechs: []Mech{ntlmInitiator("secret")}}
		acc := newAcceptor()
		tok, _, _ := ini.Step(acc.InitToken())
		ch, _, _ := acc.Step(tok)
		auth, _, err := ini.Step(ch)
		if err != nil {
			t.Fatal(err)
		}
		out, done, err := acc.Step(forge(t, auth))
		if !errors.Is(err, ErrMechListMIC) || done || resp(t, out).NegState != Reject {
			t.Fatalf("got %v, done %v", err, done)
		}
	})
	t.Run("from acceptor", func(t *testing.T) {
		ini := &Initiator{Mechs: []Mech{ntlmInitiator("secret")}}
		acc := newAcceptor()
		tok, _, _ := ini.Step(acc.InitToken())
		ch, _, _ := acc.Step(tok)
		auth, _, _ := ini.Step(ch)
		fin, _, err := acc.Step(auth)
		if err != nil {
			t.Fatal(err)
		}
		if _, done, err := ini.Step(forge(t, fin)); !errors.Is(err, ErrMechListMIC) || done {
			t.Fatalf("got %v, done %v", err, done)
		}
	})
}

func tlv(tag byte, parts ...[]byte) []byte {
	c := bytes.Join(parts, nil)
	return append([]byte{tag, byte(len(c))}, c...)
}

func TestParseMalformed(t *testing.T) {
	oid := MarshalMechTypes([]asn1.ObjectIdentifier{OIDNTLMSSP})
	octets := tlv(0x04, []byte("x"))
	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"garbage", []byte{0xff, 0x01}},
		{"trailing data", append((&NegTokenResp{NegState: 1}).Marshal(), 0)},
		{"universal class", tlv(0x30)},
		{"unknown choice", tlv(0xa2, tlv(0x30))},
		{"gss truncated", []byte{0x60, 0x05, 0x06}},
		{"gss other mechanism", WrapGSS(OIDNTLMSSP, tlv(0xa0, tlv(0x30)))},
		{"gss without oid", tlv(0x60, octets)},
		{"init not a sequence", tlv(0xa0, []byte{0xff})},
		{"init bad elements", tlv(0xa0, tlv(0x30, []byte{0xff, 0x05}))},
		{"init bad mechTypes", tlv(0xa0, tlv(0x30, tlv(0xa0, octets)))},
		{"init2 bad mechTypes", tlv(0xa0, tlv(0x30, tlv(0xa0, octets), tlv(0xa4, octets)))},
		{"init empty element 3", tlv(0xa0, tlv(0x30, tlv(0xa0, oid), tlv(0xa3)))},
		{"resp not a sequence", tlv(0xa1, octets)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Parse(tt.in); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}

func TestParseInit2Variants(t *testing.T) {
	mechs := tlv(0xa0, MarshalMechTypes([]asn1.ObjectIdentifier{OIDNTLMSSP}))
	tests := []struct {
		name     string
		in       []byte
		wantHint string
		wantMIC  string
	}{
		{"mechListMIC without hints", tlv(0xa0, tlv(0x30, mechs, tlv(0xa4, tlv(0x04, []byte("mic"))))), "", "mic"},
		{"untagged hintName", tlv(0xa0, tlv(0x30, mechs, tlv(0xa3, tlv(0x30, tlv(0x1b, []byte("h")))))), "h", ""},
		{"undecodable hintName", tlv(0xa0, tlv(0x30, mechs, tlv(0xa3, tlv(0x30, tlv(0xa0, []byte{0xff}))))), "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok, err := Parse(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			init, ok := tok.(*NegTokenInit)
			if !ok {
				t.Fatalf("got %T", tok)
			}
			if init.HintName != tt.wantHint || string(init.MechListMIC) != tt.wantMIC || len(init.MechTypes) != 1 {
				t.Fatalf("%+v", init)
			}
		})
	}
}

func TestParseWrongFieldTypes(t *testing.T) {
	octets := tlv(0x04, []byte("x"))
	for name, in := range map[string][]byte{
		"negState octets":      tlv(0xa1, tlv(0x30, tlv(0xa0, octets))),
		"supportedMech octets": tlv(0xa1, tlv(0x30, tlv(0xa1, octets))),
		"mechTypes octets":     tlv(0xa0, tlv(0x30, tlv(0xa0, octets))),
		"unknown field":        tlv(0xa1, tlv(0x30, tlv(0xa7, octets))),
		"untagged field":       tlv(0xa1, tlv(0x30, octets)),
		"not a sequence":       tlv(0xa1, octets),
		"empty field":          tlv(0xa1, tlv(0x30, tlv(0xa2, nil))),
		// Right types, bad contents.
		"empty negState": tlv(0xa1, tlv(0x30, tlv(0xa0, tlv(0x0a, nil)))),
		"bad mechTypes":  tlv(0xa0, tlv(0x30, tlv(0xa0, tlv(0x30, []byte{0x05})))),
		"bad init2 mechTypes": tlv(0xa0, tlv(0x30, append(tlv(0xa0, tlv(0x30, []byte{0x05})),
			tlv(0xa3, tlv(0x30, nil))...))),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Parse(in); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}
