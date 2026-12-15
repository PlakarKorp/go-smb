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
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/PlakarKorp/go-smb/ntlm"
)

// Mech is one GSS-API mechanism driven by SPNEGO, on either side.
type Mech interface {
	OID() asn1.ObjectIdentifier
	// Step consumes the peer's token (nil for the initiator's first call)
	// and returns the next token to send, and whether the context is
	// established.
	Step(in []byte) (out []byte, done bool, err error)
	SessionKey() []byte
	MIC(msg []byte) []byte
	VerifyMIC(msg, mic []byte) bool
}

// Errors.
var (
	ErrRejected    = errors.New("spnego: negotiation rejected")
	ErrNoMech      = errors.New("spnego: no common mechanism")
	ErrMechListMIC = errors.New("spnego: mechListMIC verification failed")
)

// HintName is the negHints value Windows sends in NegTokenInit2.
const HintName = "not_defined_in_RFC4178@please_ignore"

func sameMech(a, b asn1.ObjectIdentifier) bool {
	krb := func(o asn1.ObjectIdentifier) bool { return o.Equal(OIDKerberos5) || o.Equal(OIDMSKerberos5) }
	return a.Equal(b) || krb(a) && krb(b)
}

// Initiator drives the client side.
type Initiator struct {
	Mechs []Mech

	mech      Mech
	mechTypes []byte
	done      bool
}

// Step consumes the server's token: the NEGOTIATE response's NegTokenInit2
// (or nil) first, then each SESSION_SETUP response's NegTokenResp.
func (i *Initiator) Step(in []byte) ([]byte, bool, error) {
	if i.mechTypes == nil {
		return i.start(in)
	}
	tok, err := Parse(in)
	if err != nil {
		return nil, false, err
	}
	resp, ok := tok.(*NegTokenResp)
	if !ok {
		return nil, false, ErrMalformed
	}
	if resp.NegState == Reject {
		return nil, false, ErrRejected
	}
	if resp.SupportedMech != nil && !sameMech(resp.SupportedMech, i.mech.OID()) {
		// The server picked a mechanism other than our optimistic one.
		if err := i.choose(resp.SupportedMech); err != nil {
			return nil, false, err
		}
		out, _, err := i.mech.Step(nil)
		if err != nil {
			return nil, false, err
		}
		return (&NegTokenResp{NegState: -1, ResponseToken: out}).Marshal(), false, nil
	}

	var out []byte
	if !i.done {
		var err error
		out, i.done, err = i.mech.Step(resp.ResponseToken)
		if err != nil {
			return nil, false, err
		}
	}
	if len(resp.MechListMIC) > 0 && !i.mech.VerifyMIC(i.mechTypes, resp.MechListMIC) {
		return nil, false, ErrMechListMIC
	}
	if resp.NegState == AcceptCompleted && i.done {
		return nil, true, nil
	}
	r := &NegTokenResp{NegState: -1, ResponseToken: out}
	if i.done {
		r.MechListMIC = i.mech.MIC(i.mechTypes)
	}
	return r.Marshal(), false, nil
}

func (i *Initiator) choose(oid asn1.ObjectIdentifier) error {
	for _, m := range i.Mechs {
		if sameMech(m.OID(), oid) {
			i.mech = m
			return nil
		}
	}
	return ErrNoMech
}

func (i *Initiator) start(hint []byte) ([]byte, bool, error) {
	mechs := i.Mechs
	if len(hint) > 0 {
		if tok, err := Parse(hint); err == nil {
			if init, ok := tok.(*NegTokenInit); ok && len(init.MechTypes) > 0 {
				mechs = nil
				for _, m := range i.Mechs {
					for _, o := range init.MechTypes {
						if sameMech(m.OID(), o) {
							mechs = append(mechs, m)
							break
						}
					}
				}
			}
		}
	}
	if len(mechs) == 0 {
		return nil, false, ErrNoMech
	}
	i.Mechs = mechs
	i.mech = mechs[0]
	oids := make([]asn1.ObjectIdentifier, len(mechs))
	for j, m := range mechs {
		oids[j] = m.OID()
	}
	i.mechTypes = MarshalMechTypes(oids)
	out, done, err := i.mech.Step(nil)
	if err != nil {
		return nil, false, err
	}
	i.done = done
	return (&NegTokenInit{MechTypes: oids, MechToken: out}).Marshal(), false, nil
}

// SessionKey returns the established mechanism's session key.
func (i *Initiator) SessionKey() []byte { return i.mech.SessionKey() }

// Mech returns the chosen mechanism.
func (i *Initiator) Mech() Mech { return i.mech }

// Acceptor drives the server side.
type Acceptor struct {
	// Mechs creates a fresh mechanism per authentication, in preference order.
	Mechs []func() Mech

	mech      Mech
	mechTypes []byte
}

// InitToken returns the NegTokenInit2 a server puts in its NEGOTIATE response.
func (a *Acceptor) InitToken() []byte {
	var oids []asn1.ObjectIdentifier
	for _, f := range a.Mechs {
		oids = append(oids, f().OID())
	}
	return (&NegTokenInit{MechTypes: oids, HintName: HintName}).Marshal()
}

// Step consumes a client token and returns the reply, and whether the
// context is established.
func (a *Acceptor) Step(in []byte) ([]byte, bool, error) {
	tok, err := Parse(in)
	if err != nil {
		return nil, false, err
	}
	var token, mic []byte
	var supported asn1.ObjectIdentifier
	switch t := tok.(type) {
	case *NegTokenInit:
		if a.mech != nil {
			return nil, false, ErrMalformed
		}
		a.mechTypes = MarshalMechTypes(t.MechTypes)
		for idx, o := range t.MechTypes {
			for _, f := range a.Mechs {
				if m := f(); sameMech(m.OID(), o) {
					a.mech = m
					if idx == 0 {
						token = t.MechToken
					}
					break
				}
			}
			if a.mech != nil {
				break
			}
		}
		if a.mech == nil {
			return (&NegTokenResp{NegState: Reject}).Marshal(), false, ErrNoMech
		}
		supported = a.mech.OID()
		if token == nil {
			return (&NegTokenResp{NegState: AcceptIncomplete, SupportedMech: supported}).Marshal(), false, nil
		}
		mic = t.MechListMIC
	case *NegTokenResp:
		if a.mech == nil {
			return nil, false, ErrMalformed
		}
		token, mic = t.ResponseToken, t.MechListMIC
	}

	out, done, err := a.mech.Step(token)
	if err != nil {
		return (&NegTokenResp{NegState: Reject}).Marshal(), false, fmt.Errorf("spnego: %w", err)
	}
	if !done {
		return (&NegTokenResp{NegState: AcceptIncomplete, SupportedMech: supported, ResponseToken: out}).Marshal(), false, nil
	}
	r := &NegTokenResp{NegState: AcceptCompleted, SupportedMech: supported, ResponseToken: out}
	if len(mic) > 0 {
		if !a.mech.VerifyMIC(a.mechTypes, mic) {
			return (&NegTokenResp{NegState: Reject}).Marshal(), false, ErrMechListMIC
		}
		r.MechListMIC = a.mech.MIC(a.mechTypes)
	}
	return r.Marshal(), true, nil
}

// Mech returns the chosen mechanism.
func (a *Acceptor) Mech() Mech { return a.mech }

// NTLMInitiator adapts an ntlm.Client to Mech.
type NTLMInitiator struct{ *ntlm.Client }

// OID implements Mech.
func (NTLMInitiator) OID() asn1.ObjectIdentifier { return OIDNTLMSSP }

// Step implements Mech.
func (n NTLMInitiator) Step(in []byte) ([]byte, bool, error) {
	if in == nil {
		return n.Negotiate(), false, nil
	}
	out, err := n.Authenticate(in)
	return out, err == nil, err
}

// NTLMAcceptor adapts an ntlm.Server to Mech.
type NTLMAcceptor struct {
	*ntlm.Server
	Result *ntlm.Result
}

// OID implements Mech.
func (*NTLMAcceptor) OID() asn1.ObjectIdentifier { return OIDNTLMSSP }

// Step implements Mech.
func (n *NTLMAcceptor) Step(in []byte) ([]byte, bool, error) {
	if n.Result == nil && len(in) >= 12 && in[8] == 1 {
		out, err := n.Challenge(in)
		return out, false, err
	}
	res, err := n.Verify(in)
	if err != nil {
		return nil, false, err
	}
	n.Result = res
	return nil, true, nil
}

// SessionKey implements Mech.
func (n *NTLMAcceptor) SessionKey() []byte {
	if n.Result == nil {
		return nil
	}
	return n.Result.SessionKey
}
