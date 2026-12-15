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

package dcerpc

// lsarpc opnums, MS-LSAD 3.1.4 and MS-LSAT 3.1.4.
const (
	OpLsarClose                   = 0
	OpLsarOpenPolicy              = 6
	OpLsarQueryInformationPolicy  = 7
	OpLsarLookupNames             = 14
	OpLsarLookupSids              = 15
	OpLsarOpenPolicy2             = 44
	OpLsarGetUserName             = 45
	OpLsarQueryInformationPolicy2 = 46
	OpLsarLookupSids2             = 57
	OpLsarLookupNames2            = 58
	OpLsarLookupNames3            = 68
	OpLsarLookupSids3             = 76
	OpLsarLookupNames4            = 77
	OpLsarOpenPolicy3             = 130
)

// NTSTATUS values LSA calls return.
const (
	StatusSomeNotMapped         = 0x00000107
	StatusInvalidInfoClass      = 0xc0000003
	StatusNoneMapped            = 0xc0000073
	StatusInsufficientResources = 0xc000009a
)

// Policy information classes, MS-LSAD 2.2.4.1.
const (
	PolicyPrimaryDomainInformation = 3
	PolicyAccountDomainInformation = 5
	PolicyDNSDomainInformation     = 12
	PolicyDNSDomainInformationInt  = 13
)

// SID_NAME_USE, MS-LSAT 2.2.13.
const (
	SidTypeUser           = 1
	SidTypeGroup          = 2
	SidTypeDomain         = 3
	SidTypeAlias          = 4
	SidTypeWellKnownGroup = 5
	SidTypeUnknown        = 8
)

// Lookup bounds, MS-LSAT 3.1.4.
const (
	maxLookupNames = 1000
	maxLookupSids  = 20480
)

// PolicyHandle is an LSA policy context handle.
type PolicyHandle [20]byte

// StatusError is the NTSTATUS an LSA call failed with.
type StatusError struct{ Status uint32 }

func (e *StatusError) Error() string { return "dcerpc: status " + hex32(e.Status) }

func statusErr(st uint32) error {
	if st == 0 {
		return nil
	}
	return &StatusError{Status: st}
}

// objectAttributes writes an empty LSAPR_OBJECT_ATTRIBUTES.
func (w *ndrWriter) objectAttributes() {
	w.u32(24)
	w.ptr(false) // RootDirectory
	w.ptr(false) // ObjectName
	w.u32(0)     // Attributes
	w.ptr(false) // SecurityDescriptor
	w.ptr(false) // SecurityQualityOfService
}

// EncodeOpenPolicyRequest returns the LsarOpenPolicy stub.
func EncodeOpenPolicyRequest(access uint32) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.u16('\\')
	w.objectAttributes()
	w.u32(access)
	return w.b
}

// EncodeOpenPolicy2Request returns the LsarOpenPolicy2 stub.
func EncodeOpenPolicy2Request(server string, access uint32) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.str(server)
	w.objectAttributes()
	w.u32(access)
	return w.b
}

// ParseOpenPolicyRequest checks an LsarOpenPolicy, 2 or 3 stub up to its
// object attributes, which the server ignores, MS-LSAD 3.1.4.4.1.
func ParseOpenPolicyRequest(opnum uint16, stub []byte) error {
	r := &ndrReader{b: stub}
	if r.u32() != 0 {
		if opnum == OpLsarOpenPolicy {
			r.u16()
		} else {
			r.str()
		}
	}
	for range 6 {
		r.u32()
	}
	return r.err()
}

// EncodeHandleResponse returns the response stub of LsarOpenPolicy,
// LsarOpenPolicy2 or LsarClose.
func EncodeHandleResponse(h PolicyHandle, status uint32) []byte {
	return le.AppendUint32(append([]byte(nil), h[:]...), status)
}

// EncodeOpenPolicy3Response returns the LsarOpenPolicy3 response: revision
// 1 of its revision information, without supported features.
func EncodeOpenPolicy3Response(h PolicyHandle, status uint32) []byte {
	w := &ndrWriter{}
	w.u32(1) // OutVersion
	w.u32(1) // union discriminant
	w.u32(1) // Revision
	w.u32(0) // SupportedFeatures
	w.raw(h[:])
	w.u32(status)
	return w.b
}

// ParseHandleResponse decodes the response to LsarOpenPolicy,
// LsarOpenPolicy2 or LsarClose.
func ParseHandleResponse(stub []byte) (PolicyHandle, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	copy(h[:], r.raw(len(h)))
	st := r.u32()
	if err := r.err(); err != nil {
		return PolicyHandle{}, err
	}
	return h, statusErr(st)
}

// EncodeCloseRequest returns the LsarClose stub.
func EncodeCloseRequest(h PolicyHandle) []byte { return append([]byte(nil), h[:]...) }

// ParseCloseRequest returns the handle LsarClose closes.
func ParseCloseRequest(stub []byte) (PolicyHandle, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	copy(h[:], r.raw(len(h)))
	return h, r.err()
}

// PolicyInfo is the answer to LsarQueryInformationPolicy for the domain
// classes: Name and SID for the primary and account domains, every field
// for the DNS domain. A nil SID is a domain without one, a workgroup.
type PolicyInfo struct {
	Class      uint16
	Name       string
	DNSDomain  string
	DNSForest  string
	DomainGUID [16]byte
	SID        []byte
}

func isDNSClass(class uint16) bool {
	return class == PolicyDNSDomainInformation || class == PolicyDNSDomainInformationInt
}

// EncodeQueryInfoPolicyRequest returns the LsarQueryInformationPolicy and
// LsarQueryInformationPolicy2 stub.
func EncodeQueryInfoPolicyRequest(h PolicyHandle, class uint16) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.u16(class)
	return w.b
}

// ParseQueryInfoPolicyRequest returns the handle and class asked for.
func ParseQueryInfoPolicyRequest(stub []byte) (PolicyHandle, uint16, error) {
	h, err := ParseCloseRequest(stub)
	if err != nil || len(stub) < len(h)+2 {
		return h, 0, ErrMalformed
	}
	return h, le.Uint16(stub[len(h):]), nil
}

// EncodeQueryInfoPolicyResponse returns the LsarQueryInformationPolicy
// response, with no information when status is an error.
func EncodeQueryInfoPolicyResponse(info *PolicyInfo, status uint32) []byte {
	w := &ndrWriter{}
	w.ptr(info != nil)
	if info != nil {
		dns := isDNSClass(info.Class)
		w.u16(info.Class)
		w.ustr(info.Name)
		if dns {
			w.ustr(info.DNSDomain)
			w.ustr(info.DNSForest)
			w.raw(info.DomainGUID[:])
		}
		w.ptr(len(info.SID) > 0)
		w.ustrData(info.Name)
		if dns {
			w.ustrData(info.DNSDomain)
			w.ustrData(info.DNSForest)
		}
		if len(info.SID) > 0 {
			w.sid(info.SID)
		}
	}
	w.u32(status)
	return w.b
}

// ParseQueryInfoPolicyResponse decodes the response for one of the domain
// classes.
func ParseQueryInfoPolicyResponse(stub []byte) (*PolicyInfo, error) {
	r := &ndrReader{b: stub}
	if r.u32() == 0 {
		st := r.u32()
		if r.bad || st == 0 {
			return nil, ErrMalformed
		}
		return nil, &StatusError{Status: st}
	}
	info := &PolicyInfo{Class: r.u16()}
	switch info.Class {
	case PolicyPrimaryDomainInformation, PolicyAccountDomainInformation, PolicyDNSDomainInformation, PolicyDNSDomainInformationInt:
	default:
		return nil, ErrMalformed
	}
	dns := isDNSClass(info.Class)
	hasName := r.ustr()
	var hasDNS, hasForest bool
	if dns {
		hasDNS = r.ustr()
		hasForest = r.ustr()
		copy(info.DomainGUID[:], r.raw(16))
	}
	hasSID := r.u32() != 0
	if hasName {
		info.Name = r.str()
	}
	if hasDNS {
		info.DNSDomain = r.str()
	}
	if hasForest {
		info.DNSForest = r.str()
	}
	if hasSID {
		info.SID = r.sid()
	}
	if st := r.u32(); st != 0 && !r.bad {
		return nil, &StatusError{Status: st}
	}
	if err := r.err(); err != nil {
		return nil, err
	}
	return info, nil
}

// TrustInfo is a domain an LSA lookup refers to.
type TrustInfo struct {
	Name string
	SID  []byte
}

// Translation is the answer to one name or SID of a lookup: its type, its
// name and SID and its domain's index in the referenced domains, -1 when
// it was not mapped. Decoders leave out what the response does not carry:
// the name of a looked up name, the SID of a looked up SID.
type Translation struct {
	Type        uint16
	Name        string
	SID         []byte
	DomainIndex int32
}

func (w *ndrWriter) referencedDomains(ds []TrustInfo) {
	w.ptr(true)
	w.u32(uint32(len(ds)))
	w.ptr(len(ds) > 0)
	w.u32(uint32(len(ds))) // MaxEntries
	if len(ds) == 0 {
		return
	}
	w.u32(uint32(len(ds)))
	for _, d := range ds {
		w.ustr(d.Name)
		w.ptr(len(d.SID) > 0)
	}
	for _, d := range ds {
		w.ustrData(d.Name)
		if len(d.SID) > 0 {
			w.sid(d.SID)
		}
	}
}

func (r *ndrReader) referencedDomains() []TrustInfo {
	if r.u32() == 0 {
		return nil
	}
	n := r.u32()
	hasList := r.u32() != 0
	r.u32() // MaxEntries
	if !hasList {
		return nil
	}
	if r.u32() != n {
		r.bad = true
	}
	ds := make([]TrustInfo, r.count(n, 12))
	hasName := make([]bool, len(ds))
	hasSID := make([]bool, len(ds))
	for i := range ds {
		hasName[i] = r.ustr()
		hasSID[i] = r.u32() != 0
	}
	for i := range ds {
		if hasName[i] {
			ds[i].Name = r.str()
		}
		if hasSID[i] {
			ds[i].SID = r.sid()
		}
	}
	return ds
}

// lookupTail writes MappedCount and the status that goes with it.
func (w *ndrWriter) lookupTail(items []Translation) {
	mapped := 0
	for _, t := range items {
		if t.DomainIndex >= 0 {
			mapped++
		}
	}
	w.u32(uint32(mapped))
	switch mapped {
	case len(items):
		w.u32(0)
	case 0:
		w.u32(StatusNoneMapped)
	default:
		w.u32(StatusSomeNotMapped)
	}
}

func (r *ndrReader) lookupTail() error {
	r.u32() // MappedCount
	st := r.u32()
	if err := r.err(); err != nil {
		return err
	}
	if st != StatusSomeNotMapped && st != StatusNoneMapped {
		return statusErr(st)
	}
	return nil
}

// lookupOptions writes the trailing LookupLevel and MappedCount and, past
// the first revision of a call, LookupOptions and ClientRevision.
func (w *ndrWriter) lookupOptions(v1 bool) {
	w.u16(1) // LsapLookupWksta
	w.u32(0)
	if !v1 {
		w.u32(0)
		w.u32(2) // LSA_CLIENT_REVISION_2
	}
}

// EncodeLookupNamesRequest returns the stub of LsarLookupNames, 2, 3 or 4
// as opnum says; LsarLookupNames4 takes no handle.
func EncodeLookupNamesRequest(opnum uint16, h PolicyHandle, names []string) []byte {
	w := &ndrWriter{}
	if opnum != OpLsarLookupNames4 {
		w.raw(h[:])
	}
	w.u32(uint32(len(names)))
	w.u32(uint32(len(names)))
	for _, n := range names {
		w.ustr(n)
	}
	for _, n := range names {
		w.ustrData(n)
	}
	w.u32(0)     // TranslatedSids.Entries
	w.ptr(false) // TranslatedSids.Sids
	w.lookupOptions(opnum == OpLsarLookupNames)
	return w.b
}

// ParseLookupNamesRequest returns the handle and names of an
// LsarLookupNames stub of the given opnum.
func ParseLookupNamesRequest(opnum uint16, stub []byte) (PolicyHandle, []string, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	if opnum != OpLsarLookupNames4 {
		copy(h[:], r.raw(len(h)))
	}
	n := r.u32()
	if r.u32() != n || n > maxLookupNames {
		return h, nil, ErrMalformed
	}
	present := make([]bool, r.count(n, 8))
	for i := range present {
		present[i] = r.ustr()
	}
	names := make([]string, len(present))
	for i := range names {
		if present[i] {
			names[i] = r.str()
		}
	}
	return h, names, r.err()
}

// rid is the relative ID LsarLookupNames and LsarLookupNames2 give for t.
func rid(t Translation) uint32 {
	if t.Type == SidTypeDomain || t.DomainIndex < 0 || len(t.SID) < 12 {
		return 0xffffffff
	}
	return le.Uint32(t.SID[len(t.SID)-4:])
}

// EncodeLookupNamesResponse returns the response stub of an
// LsarLookupNames call of the given opnum. Its status follows from how
// many items were mapped.
func EncodeLookupNamesResponse(opnum uint16, domains []TrustInfo, items []Translation) []byte {
	w := &ndrWriter{}
	w.referencedDomains(domains)
	w.u32(uint32(len(items)))
	w.ptr(len(items) > 0)
	if len(items) > 0 {
		w.u32(uint32(len(items)))
		for _, t := range items {
			w.u16(t.Type)
			switch opnum {
			case OpLsarLookupNames, OpLsarLookupNames2:
				w.u32(rid(t))
				w.u32(uint32(t.DomainIndex))
			default:
				w.ptr(len(t.SID) > 0)
				w.u32(uint32(t.DomainIndex))
			}
			if opnum != OpLsarLookupNames {
				w.u32(0) // Flags
			}
		}
		for _, t := range items {
			if opnum != OpLsarLookupNames && opnum != OpLsarLookupNames2 && len(t.SID) > 0 {
				w.sid(t.SID)
			}
		}
	}
	w.lookupTail(items)
	return w.b
}

// domainSID returns the SID of ds[i] with rid appended, or the domain's
// own SID for a domain, nil when i refers to nothing.
func domainSID(ds []TrustInfo, i int32, typ uint16, rid uint32) []byte {
	if i < 0 || int(i) >= len(ds) || len(ds[i].SID) < 8 {
		return nil
	}
	sid := append([]byte(nil), ds[i].SID...)
	if typ == SidTypeDomain {
		return sid
	}
	sid[1]++
	return le.AppendUint32(sid, rid)
}

// ParseLookupNamesResponse decodes the response to an LsarLookupNames call
// of the given opnum. STATUS_SOME_NOT_MAPPED and STATUS_NONE_MAPPED are
// not errors: the names that were not mapped have SidTypeUnknown.
func ParseLookupNamesResponse(opnum uint16, stub []byte) ([]TrustInfo, []Translation, error) {
	r := &ndrReader{b: stub}
	ds := r.referencedDomains()
	n := r.u32()
	var items []Translation
	if r.u32() != 0 {
		if r.u32() != n {
			r.bad = true
		}
		size := 16
		if opnum == OpLsarLookupNames {
			size = 12
		}
		items = make([]Translation, r.count(n, size))
		hasSID := make([]bool, len(items))
		for i := range items {
			t := &items[i]
			t.Type = r.u16()
			switch opnum {
			case OpLsarLookupNames, OpLsarLookupNames2:
				rid := r.u32()
				t.DomainIndex = int32(r.u32())
				t.SID = domainSID(ds, t.DomainIndex, t.Type, rid)
			default:
				hasSID[i] = r.u32() != 0
				t.DomainIndex = int32(r.u32())
			}
			if opnum != OpLsarLookupNames {
				r.u32() // Flags
			}
		}
		for i := range items {
			if hasSID[i] {
				items[i].SID = r.sid()
			}
		}
	}
	if err := r.lookupTail(); err != nil {
		return nil, nil, err
	}
	return ds, items, nil
}

// EncodeLookupSidsRequest returns the stub of LsarLookupSids, 2 or 3 as
// opnum says; LsarLookupSids3 takes no handle.
func EncodeLookupSidsRequest(opnum uint16, h PolicyHandle, sids [][]byte) []byte {
	w := &ndrWriter{}
	if opnum != OpLsarLookupSids3 {
		w.raw(h[:])
	}
	w.u32(uint32(len(sids)))
	w.ptr(len(sids) > 0)
	if len(sids) > 0 {
		w.u32(uint32(len(sids)))
		for range sids {
			w.ptr(true)
		}
		for _, s := range sids {
			w.sid(s)
		}
	}
	w.u32(0)     // TranslatedNames.Entries
	w.ptr(false) // TranslatedNames.Names
	w.lookupOptions(opnum == OpLsarLookupSids)
	return w.b
}

// ParseLookupSidsRequest returns the handle and SIDs of an LsarLookupSids
// stub of the given opnum.
func ParseLookupSidsRequest(opnum uint16, stub []byte) (PolicyHandle, [][]byte, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	if opnum != OpLsarLookupSids3 {
		copy(h[:], r.raw(len(h)))
	}
	n := r.u32()
	if r.u32() == 0 {
		return h, nil, r.err()
	}
	if r.u32() != n || n > maxLookupSids {
		return h, nil, ErrMalformed
	}
	sids := make([][]byte, r.count(n, 4))
	for range sids {
		if r.u32() == 0 {
			return h, nil, ErrMalformed
		}
	}
	for i := range sids {
		sids[i] = r.sid()
	}
	return h, sids, r.err()
}

// EncodeLookupSidsResponse returns the response stub of an LsarLookupSids
// call of the given opnum. Its status follows from how many items were
// mapped.
func EncodeLookupSidsResponse(opnum uint16, domains []TrustInfo, items []Translation) []byte {
	w := &ndrWriter{}
	w.referencedDomains(domains)
	w.u32(uint32(len(items)))
	w.ptr(len(items) > 0)
	if len(items) > 0 {
		w.u32(uint32(len(items)))
		for _, t := range items {
			w.u16(t.Type)
			w.ustr(t.Name)
			w.u32(uint32(t.DomainIndex))
			if opnum != OpLsarLookupSids {
				w.u32(0) // Flags
			}
		}
		for _, t := range items {
			w.ustrData(t.Name)
		}
	}
	w.lookupTail(items)
	return w.b
}

// ParseLookupSidsResponse decodes the response to an LsarLookupSids call
// of the given opnum. STATUS_SOME_NOT_MAPPED and STATUS_NONE_MAPPED are
// not errors: the SIDs that were not mapped have SidTypeUnknown.
func ParseLookupSidsResponse(opnum uint16, stub []byte) ([]TrustInfo, []Translation, error) {
	r := &ndrReader{b: stub}
	ds := r.referencedDomains()
	n := r.u32()
	var items []Translation
	if r.u32() != 0 {
		if r.u32() != n {
			r.bad = true
		}
		items = make([]Translation, r.count(n, 16))
		hasName := make([]bool, len(items))
		for i := range items {
			items[i].Type = r.u16()
			hasName[i] = r.ustr()
			items[i].DomainIndex = int32(r.u32())
			if opnum != OpLsarLookupSids {
				r.u32() // Flags
			}
		}
		for i := range items {
			if hasName[i] {
				items[i].Name = r.str()
			}
		}
	}
	if err := r.lookupTail(); err != nil {
		return nil, nil, err
	}
	return ds, items, nil
}

// EncodeGetUserNameRequest returns the LsarGetUserName stub, asking for
// the domain name too when domain is set.
func EncodeGetUserNameRequest(server string, domain bool) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.str(server)
	w.ptr(false) // *UserName
	w.ptr(domain)
	if domain {
		w.ptr(false) // *DomainName
	}
	return w.b
}

// ParseGetUserNameRequest says whether the caller asked for the domain
// name.
func ParseGetUserNameRequest(stub []byte) (bool, error) {
	r := &ndrReader{b: stub}
	if r.u32() != 0 {
		r.str()
	}
	if r.u32() != 0 && r.ustr() {
		r.str()
	}
	domain := r.u32() != 0
	if domain && r.u32() != 0 && r.ustr() {
		r.str()
	}
	return domain, r.err()
}

// EncodeGetUserNameResponse returns the LsarGetUserName response, with the
// domain name when the caller asked for it.
func EncodeGetUserNameResponse(user, domain string, withDomain bool) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.ustr(user)
	w.ustrData(user)
	w.ptr(withDomain)
	if withDomain {
		w.ptr(true)
		w.ustr(domain)
		w.ustrData(domain)
	}
	w.u32(0)
	return w.b
}

// ParseGetUserNameResponse decodes the LsarGetUserName response.
func ParseGetUserNameResponse(stub []byte) (user, domain string, err error) {
	r := &ndrReader{b: stub}
	if r.u32() != 0 && r.ustr() {
		user = r.str()
	}
	if outer := r.u32(); outer != 0 && r.u32() != 0 && r.ustr() {
		domain = r.str()
	}
	st := r.u32()
	if err := r.err(); err != nil {
		return "", "", err
	}
	if err := statusErr(st); err != nil {
		return "", "", err
	}
	return user, domain, nil
}
