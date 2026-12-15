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

// Package krb provides the Kerberos 5 GSS-API mechanism, RFC 4121, for
// SPNEGO on both sides of an SMB session setup.
package krb

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	asn1 "github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"

	gasn1 "encoding/asn1"

	"github.com/PlakarKorp/go-smb/spnego"
)

// GSS-API token IDs, RFC 4121 4.1.
var (
	tokAPReq    = []byte{0x01, 0x00}
	tokAPRep    = []byte{0x02, 0x00}
	tokKRBError = []byte{0x03, 0x00}
)

// Errors.
var (
	ErrToken    = errors.New("krb: malformed token")
	ErrMutual   = errors.New("krb: AP-REP does not answer our authenticator")
	ErrReplay   = errors.New("krb: replayed authenticator")
	ErrNoKey    = errors.New("krb: no session key")
	ErrRejected = errors.New("krb: server returned KRB-ERROR")
)

// TicketSource hands out service tickets; gokrb5's *client.Client is one.
type TicketSource interface {
	GetServiceTicket(spn string) (messages.Ticket, types.EncryptionKey, error)
}

// Client authenticates SMB sessions with Kerberos. It implements the
// client package's Authenticator.
type Client struct {
	// Source issues the service tickets, typically a logged-in
	// *client.Client.
	Source TicketSource
	// Realm and User name the client principal.
	Realm, User string
	// SPN overrides the service principal, cifs/<server name> by default.
	SPN string
}

// New returns a Client drawing tickets from a gokrb5 client.
func New(cl *client.Client) *Client {
	return &Client{Source: cl, Realm: cl.Credentials.Realm(), User: cl.Credentials.UserName()}
}

// Mechs implements the client package's Authenticator.
func (c *Client) Mechs(serverName string) ([]spnego.Mech, error) {
	spn := c.SPN
	if spn == "" {
		host, _, _ := strings.Cut(serverName, ":")
		spn = "cifs/" + host
	}
	return []spnego.Mech{&Initiator{Source: c.Source, SPN: spn, Realm: c.Realm,
		CName: types.NewPrincipalName(1, c.User)}}, nil
}

// Initiator is the client side of the mechanism.
type Initiator struct {
	Source TicketSource
	SPN    string
	Realm  string
	CName  types.PrincipalName

	ticketKey types.EncryptionKey
	auth      types.Authenticator
	accSub    types.EncryptionKey
	done      bool
}

// OID implements spnego.Mech.
func (i *Initiator) OID() gasn1.ObjectIdentifier { return spnego.OIDKerberos5 }

// Step implements spnego.Mech: the first call returns the AP-REQ, the
// second checks the AP-REP.
func (i *Initiator) Step(in []byte) ([]byte, bool, error) {
	if i.auth.CName.NameString == nil {
		return i.apReq()
	}
	tok, err := unwrap(in)
	if err != nil {
		return nil, false, err
	}
	switch {
	case bytes.HasPrefix(tok, tokKRBError):
		var ke messages.KRBError
		if err := ke.Unmarshal(tok[2:]); err != nil {
			return nil, false, ErrRejected
		}
		return nil, false, fmt.Errorf("%w: %s", ErrRejected, ke.Error())
	case !bytes.HasPrefix(tok, tokAPRep):
		return nil, false, ErrToken
	}
	var rep messages.APRep
	if err := rep.Unmarshal(tok[2:]); err != nil {
		return nil, false, fmt.Errorf("krb: AP-REP: %w", err)
	}
	plain, err := crypto.DecryptEncPart(rep.EncPart, i.ticketKey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return nil, false, fmt.Errorf("krb: AP-REP: %w", err)
	}
	var part messages.EncAPRepPart
	if err := part.Unmarshal(plain); err != nil {
		return nil, false, fmt.Errorf("krb: AP-REP: %w", err)
	}
	if !part.CTime.Equal(i.auth.CTime.Truncate(time.Second)) || part.Cusec != i.auth.Cusec {
		return nil, false, ErrMutual
	}
	i.accSub, i.done = part.Subkey, true
	return nil, true, nil
}

func (i *Initiator) apReq() ([]byte, bool, error) {
	tkt, key, err := i.Source.GetServiceTicket(i.SPN)
	if err != nil {
		return nil, false, fmt.Errorf("krb: service ticket for %s: %w", i.SPN, err)
	}
	sub, seq, err := newSubkey(key.KeyType)
	if err != nil {
		return nil, false, err
	}
	now := time.Now().UTC()
	auth := types.Authenticator{AVNO: 5, CRealm: i.Realm, CName: i.CName, CTime: now, Cusec: now.Nanosecond() / 1000,
		SubKey: sub, SeqNumber: seq, Cksum: types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: gssChecksum()}}
	req, err := messages.NewAPReq(tkt, key, auth)
	if err != nil {
		return nil, false, fmt.Errorf("krb: AP-REQ: %w", err)
	}
	types.SetFlag(&req.APOptions, flags.APOptionMutualRequired)
	b, _ := req.Marshal() // cannot fail once NewAPReq encrypted it
	i.ticketKey, i.auth = key, auth
	return spnego.WrapGSS(spnego.OIDKerberos5, append(append([]byte(nil), tokAPReq...), b...)), false, nil
}

// gssChecksum is the 0x8003 authenticator checksum, RFC 4121 4.1.1, with
// no channel bindings.
func gssChecksum() []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b, 16)
	binary.LittleEndian.PutUint32(b[20:], uint32(gssapi.ContextFlagMutual|gssapi.ContextFlagInteg|gssapi.ContextFlagConf|gssapi.ContextFlagSequence))
	return b
}

// key is the acceptor's subkey, else ours, RFC 4121 2.
func (i *Initiator) key() types.EncryptionKey {
	if len(i.accSub.KeyValue) > 0 {
		return i.accSub
	}
	return i.auth.SubKey
}

// SessionKey implements spnego.Mech.
func (i *Initiator) SessionKey() []byte {
	if !i.done {
		return nil
	}
	return i.key().KeyValue
}

// MIC implements spnego.Mech.
func (i *Initiator) MIC(msg []byte) []byte {
	var f byte
	if len(i.accSub.KeyValue) > 0 {
		f = gssapi.MICTokenFlagAcceptorSubkey
	}
	return mic(msg, f, uint64(i.auth.SeqNumber), i.key(), keyusage.GSSAPI_INITIATOR_SIGN)
}

// VerifyMIC implements spnego.Mech.
func (i *Initiator) VerifyMIC(msg, tok []byte) bool {
	return verifyMIC(msg, tok, true, i.key(), keyusage.GSSAPI_ACCEPTOR_SIGN)
}

// Acceptor verifies AP-REQs against a keytab. Its Mech method makes the
// per-authentication mechanism the server package wants in its Mechs.
type Acceptor struct {
	Keytab *keytab.Keytab
	// MaxSkew bounds clock skew and the replay window, 5 minutes by
	// default.
	MaxSkew time.Duration

	mu   sync.Mutex
	seen map[string]time.Time
}

// Mech returns a fresh acceptor-side mechanism.
func (a *Acceptor) Mech() spnego.Mech { return &acceptor{a: a} }

func (a *Acceptor) skew() time.Duration {
	if a.MaxSkew > 0 {
		return a.MaxSkew
	}
	return 5 * time.Minute
}

// replay records an authenticator and reports whether it was seen within
// the skew window.
func (a *Acceptor) replay(auth types.Authenticator, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen = map[string]time.Time{}
	}
	maps.DeleteFunc(a.seen, func(_ string, t time.Time) bool { return now.Sub(t) > a.skew() })
	k := fmt.Sprintf("%s@%s/%d/%d", auth.CName.PrincipalNameString(), auth.CRealm, auth.CTime.Unix(), auth.Cusec)
	if _, ok := a.seen[k]; ok {
		return true
	}
	a.seen[k] = now
	return false
}

type acceptor struct {
	a      *Acceptor
	user   string
	realm  string
	initK  types.EncryptionKey
	accSub types.EncryptionKey
	seq    int64
	done   bool
}

func (m *acceptor) OID() gasn1.ObjectIdentifier { return spnego.OIDKerberos5 }

// Principal implements the server package's Identity.
func (m *acceptor) Principal() (string, string) { return m.user, m.realm }

func (m *acceptor) Step(in []byte) ([]byte, bool, error) {
	if m.done {
		return nil, false, ErrToken
	}
	tok, err := unwrap(in)
	if err != nil {
		return nil, false, err
	}
	if !bytes.HasPrefix(tok, tokAPReq) {
		return nil, false, ErrToken
	}
	var req messages.APReq
	if err := req.Unmarshal(tok[2:]); err != nil {
		return nil, false, fmt.Errorf("krb: AP-REQ: %w", err)
	}
	if ok, err := req.Verify(m.a.Keytab, m.a.skew(), types.HostAddress{}, nil); !ok {
		return nil, false, fmt.Errorf("krb: AP-REQ: %w", err)
	}
	if m.a.replay(req.Authenticator, time.Now()) {
		return nil, false, ErrReplay
	}
	tkey := req.Ticket.DecryptedEncPart.Key
	m.user, m.realm = req.Authenticator.CName.PrincipalNameString(), req.Authenticator.CRealm
	m.initK = req.Authenticator.SubKey
	if len(m.initK.KeyValue) == 0 {
		m.initK = tkey
	}
	if !types.IsFlagSet(&req.APOptions, flags.APOptionMutualRequired) {
		m.done = true
		return nil, true, nil
	}
	sub, seq, err := newSubkey(m.initK.KeyType)
	if err != nil {
		return nil, false, err
	}
	m.accSub, m.seq, m.done = sub, seq, true
	rep := apRep(req.Authenticator, sub, seq, tkey)
	return spnego.WrapGSS(spnego.OIDKerberos5, append(append([]byte(nil), tokAPRep...), rep...)), true, nil
}

func newSubkey(etype int32) (types.EncryptionKey, int64, error) {
	et, err := crypto.GetEtype(etype)
	if err != nil {
		return types.EncryptionKey{}, 0, fmt.Errorf("krb: %w", err)
	}
	k := make([]byte, et.GetKeyByteSize()+4)
	_, _ = rand.Read(k) // never fails
	seq := int64(binary.LittleEndian.Uint32(k[len(k)-4:]) & 0x3fffffff)
	return types.EncryptionKey{KeyType: etype, KeyValue: k[:len(k)-4]}, seq, nil
}

// encAPRepPart marshals without the optional fields gokrb5 would emit
// empty.
type encAPRepPart struct {
	CTime          time.Time           `asn1:"generalized,explicit,tag:0"`
	Cusec          int                 `asn1:"explicit,tag:1"`
	Subkey         types.EncryptionKey `asn1:"explicit,tag:2"`
	SequenceNumber int64               `asn1:"explicit,tag:3"`
}

// apRep cannot fail: its fields marshal, and tkey just decrypted the
// authenticator.
func apRep(auth types.Authenticator, sub types.EncryptionKey, seq int64, tkey types.EncryptionKey) []byte {
	part, _ := asn1.Marshal(encAPRepPart{CTime: auth.CTime.UTC().Truncate(time.Second), Cusec: auth.Cusec, Subkey: sub, SequenceNumber: seq})
	enc, _ := crypto.GetEncryptedData(asn1tools.AddASNAppTag(part, asnAppTag.EncAPRepPart), tkey, keyusage.AP_REP_ENCPART, 0)
	b, _ := asn1.Marshal(messages.APRep{PVNO: 5, MsgType: msgtype.KRB_AP_REP, EncPart: enc})
	return asn1tools.AddASNAppTag(b, asnAppTag.APREP)
}

func (m *acceptor) key() types.EncryptionKey {
	if len(m.accSub.KeyValue) > 0 {
		return m.accSub
	}
	return m.initK
}

func (m *acceptor) SessionKey() []byte {
	if !m.done {
		return nil
	}
	return m.key().KeyValue
}

func (m *acceptor) MIC(msg []byte) []byte {
	f := byte(gssapi.MICTokenFlagSentByAcceptor)
	if len(m.accSub.KeyValue) > 0 {
		f |= gssapi.MICTokenFlagAcceptorSubkey
	}
	return mic(msg, f, uint64(m.seq), m.key(), keyusage.GSSAPI_ACCEPTOR_SIGN)
}

func (m *acceptor) VerifyMIC(msg, tok []byte) bool {
	return verifyMIC(msg, tok, false, m.key(), keyusage.GSSAPI_INITIATOR_SIGN)
}

func mic(msg []byte, f byte, seq uint64, key types.EncryptionKey, usage uint32) []byte {
	t := &gssapi.MICToken{Flags: f, SndSeqNum: seq, Payload: msg}
	if err := t.SetChecksum(key, usage); err != nil {
		return nil // no key yet
	}
	b, _ := t.Marshal() // the checksum is set
	return b
}

func verifyMIC(msg, tok []byte, fromAcceptor bool, key types.EncryptionKey, usage uint32) bool {
	var t gssapi.MICToken
	if err := t.Unmarshal(tok, fromAcceptor); err != nil {
		return false
	}
	t.Payload = msg
	ok, err := t.Verify(key, usage)
	return ok && err == nil
}

// unwrap strips the GSS-API framing of a Kerberos token.
func unwrap(b []byte) ([]byte, error) {
	oid, tok, err := spnego.UnwrapGSS(b)
	if err != nil || !oid.Equal(spnego.OIDKerberos5) && !oid.Equal(spnego.OIDMSKerberos5) || len(tok) < 2 {
		return nil, ErrToken
	}
	return tok, nil
}
