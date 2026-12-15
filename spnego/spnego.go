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

// Package spnego implements the SPNEGO negotiation of RFC 4178 with the
// MS-SPNG extensions SMB relies on, for both initiator and acceptor.
package spnego

import (
	"encoding/asn1"
	"errors"
)

// Mechanism OIDs.
var (
	OIDSPNEGO      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}
	OIDNTLMSSP     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}
	OIDKerberos5   = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}
	OIDMSKerberos5 = asn1.ObjectIdentifier{1, 2, 840, 48018, 1, 2, 2}
	OIDKerberosU2U = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2, 3}
	OIDNegoEx      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 30}
)

// Negotiation states.
const (
	AcceptCompleted  = 0
	AcceptIncomplete = 1
	Reject           = 2
	RequestMIC       = 3
)

// ErrMalformed is returned for tokens that do not decode.
var ErrMalformed = errors.New("spnego: malformed token")

// NegTokenInit is RFC 4178 4.2.1, with the MS-SPNG negHints of NegTokenInit2.
type NegTokenInit struct {
	MechTypes   []asn1.ObjectIdentifier
	MechToken   []byte
	MechListMIC []byte
	HintName    string // NegTokenInit2 only.
}

// NegTokenResp is RFC 4178 4.2.2.
type NegTokenResp struct {
	NegState      int // -1 when absent.
	SupportedMech asn1.ObjectIdentifier
	ResponseToken []byte
	MechListMIC   []byte
}

// negHints holds hintName raw: encoding/asn1 handles no GeneralString,
// which Samba and Windows insist on.
type negHints struct {
	HintName asn1.RawValue `asn1:"optional"` // [0] GeneralString, built by hand
}

type initWire struct {
	MechTypes   []asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	ReqFlags    asn1.BitString          `asn1:"optional,explicit,tag:1"`
	MechToken   []byte                  `asn1:"optional,explicit,tag:2"`
	MechListMIC []byte                  `asn1:"optional,explicit,tag:3"`
}

type init2Wire struct {
	MechTypes   []asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	ReqFlags    asn1.BitString          `asn1:"optional,explicit,tag:1"`
	MechToken   []byte                  `asn1:"optional,explicit,tag:2"`
	NegHints    negHints                `asn1:"optional,explicit,tag:3"`
	MechListMIC []byte                  `asn1:"optional,explicit,tag:4"`
}

type respWire struct {
	NegState      asn1.Enumerated       `asn1:"optional,explicit,tag:0,default:-1"`
	SupportedMech asn1.ObjectIdentifier `asn1:"optional,explicit,tag:1"`
	ResponseToken []byte                `asn1:"optional,explicit,tag:2"`
	MechListMIC   []byte                `asn1:"optional,explicit,tag:3"`
}

// MarshalMechTypes returns the DER of a MechTypeList, which mechListMIC
// is computed over.
func MarshalMechTypes(mechs []asn1.ObjectIdentifier) []byte {
	b, _ := asn1.Marshal(mechs) // OIDs always marshal
	return b
}

func wrapChoice(tag int, inner []byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner})
	return b
}

// Marshal encodes the token as the initial GSS-API token of SPNEGO.
func (t *NegTokenInit) Marshal() []byte {
	var inner []byte
	if t.HintName != "" {
		gs, _ := asn1.Marshal(asn1.RawValue{Tag: asn1.TagGeneralString, Bytes: []byte(t.HintName)}) // raw values always marshal
		hint := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: gs}
		inner, _ = asn1.Marshal(init2Wire{MechTypes: t.MechTypes, MechToken: t.MechToken,
			NegHints: negHints{HintName: hint}, MechListMIC: t.MechListMIC})
	} else {
		inner, _ = asn1.Marshal(initWire{MechTypes: t.MechTypes, MechToken: t.MechToken, MechListMIC: t.MechListMIC})
	}
	return WrapGSS(OIDSPNEGO, wrapChoice(0, inner))
}

// Marshal encodes the token as a NegotiationToken.
func (t *NegTokenResp) Marshal() []byte {
	w := respWire{NegState: asn1.Enumerated(t.NegState), SupportedMech: t.SupportedMech,
		ResponseToken: t.ResponseToken, MechListMIC: t.MechListMIC}
	inner, _ := asn1.Marshal(w)
	return wrapChoice(1, inner)
}

// WrapGSS builds an InitialContextToken, RFC 2743 3.1.
func WrapGSS(mech asn1.ObjectIdentifier, token []byte) []byte {
	oid, _ := asn1.Marshal(mech)
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: 0, IsCompound: true,
		Bytes: append(oid, token...)})
	return b
}

// UnwrapGSS splits an InitialContextToken into its mechanism and token.
func UnwrapGSS(b []byte) (asn1.ObjectIdentifier, []byte, error) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(b, &raw)
	if err != nil || len(rest) > 0 || raw.Class != asn1.ClassApplication || raw.Tag != 0 {
		return nil, nil, ErrMalformed
	}
	var oid asn1.ObjectIdentifier
	tok, err := asn1.Unmarshal(raw.Bytes, &oid)
	if err != nil {
		return nil, nil, ErrMalformed
	}
	return oid, tok, nil
}

// Parse decodes a NegotiationToken, with or without the GSS-API wrapper.
// It returns a *NegTokenInit or a *NegTokenResp.
func Parse(b []byte) (any, error) {
	if len(b) > 0 && b[0] == 0x60 {
		oid, tok, err := UnwrapGSS(b)
		if err != nil || !oid.Equal(OIDSPNEGO) {
			return nil, ErrMalformed
		}
		b = tok
	}
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(b, &raw)
	if err != nil || len(rest) > 0 || raw.Class != asn1.ClassContextSpecific {
		return nil, ErrMalformed
	}
	switch raw.Tag {
	case 0:
		if isInit2(raw.Bytes) {
			if !fieldsOK(raw.Bytes, map[int]byte{0: 0x30, 1: 0x03, 2: 0x04, 3: 0x30, 4: 0x04}) {
				return nil, ErrMalformed
			}
			var w init2Wire
			if _, err := asn1.Unmarshal(raw.Bytes, &w); err != nil {
				return nil, ErrMalformed
			}
			return &NegTokenInit{MechTypes: w.MechTypes, MechToken: w.MechToken,
				MechListMIC: w.MechListMIC, HintName: hintString(w.NegHints.HintName)}, nil
		}
		if !fieldsOK(raw.Bytes, map[int]byte{0: 0x30, 1: 0x03, 2: 0x04, 3: 0x04}) {
			return nil, ErrMalformed
		}
		var w initWire
		if _, err := asn1.Unmarshal(raw.Bytes, &w); err != nil {
			return nil, ErrMalformed
		}
		return &NegTokenInit{MechTypes: w.MechTypes, MechToken: w.MechToken, MechListMIC: w.MechListMIC}, nil
	case 1:
		if !fieldsOK(raw.Bytes, map[int]byte{0: 0x0a, 1: 0x06, 2: 0x04, 3: 0x04}) {
			return nil, ErrMalformed
		}
		var w respWire
		if _, err := asn1.Unmarshal(raw.Bytes, &w); err != nil {
			return nil, ErrMalformed
		}
		return &NegTokenResp{NegState: int(w.NegState), SupportedMech: w.SupportedMech,
			ResponseToken: w.ResponseToken, MechListMIC: w.MechListMIC}, nil
	}
	return nil, ErrMalformed
}

// fieldsOK checks that each [n] EXPLICIT element of the SEQUENCE in b
// wraps the universal type want[n]: encoding/asn1 takes an optional field
// of the wrong type for an absent one.
func fieldsOK(b []byte, want map[int]byte) bool {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(b, &seq); err != nil || seq.Tag != asn1.TagSequence {
		return false
	}
	for rest := seq.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil || f.Class != asn1.ClassContextSpecific {
			return false
		}
		typ, ok := want[f.Tag]
		if !ok || len(f.Bytes) == 0 || f.Bytes[0] != typ {
			return false
		}
	}
	return true
}

// isInit2 tells NegTokenInit2 from NegTokenInit: in the former, element [3]
// holds the negHints SEQUENCE, in the latter the mechListMIC OCTET STRING.
// hintString returns the hintName, whether or not the decoder kept its
// explicit tag.
func hintString(v asn1.RawValue) string {
	if v.Class == asn1.ClassContextSpecific {
		var in asn1.RawValue
		if _, err := asn1.Unmarshal(v.Bytes, &in); err != nil {
			return ""
		}
		v = in
	}
	return string(v.Bytes)
}

func isInit2(seq []byte) bool {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(seq, &outer); err != nil {
		return false
	}
	rest := outer.Bytes
	for len(rest) > 0 {
		var el asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &el); err != nil {
			return false
		}
		if el.Class == asn1.ClassContextSpecific && el.Tag == 3 {
			return len(el.Bytes) > 0 && el.Bytes[0] == 0x30
		}
		if el.Tag == 4 {
			return true
		}
	}
	return false
}
