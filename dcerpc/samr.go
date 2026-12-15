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

// SAMR is the samr interface, MS-SAMR 1.9.
var SAMR = SyntaxID{ParseUUID("12345778-1234-abcd-ef00-0123456789ac"), 1}

// samr opnums, MS-SAMR 3.1.5.
const (
	OpSamrConnect                          = 0
	OpSamrCloseHandle                      = 1
	OpSamrSetSecurityObject                = 2
	OpSamrQuerySecurityObject              = 3
	OpSamrLookupDomainInSamServer          = 5
	OpSamrEnumerateDomainsInSamServer      = 6
	OpSamrOpenDomain                       = 7
	OpSamrQueryInformationDomain           = 8
	OpSamrSetInformationDomain             = 9
	OpSamrCreateGroupInDomain              = 10
	OpSamrEnumerateGroupsInDomain          = 11
	OpSamrCreateUserInDomain               = 12
	OpSamrEnumerateUsersInDomain           = 13
	OpSamrCreateAliasInDomain              = 14
	OpSamrEnumerateAliasesInDomain         = 15
	OpSamrGetAliasMembership               = 16
	OpSamrLookupNamesInDomain              = 17
	OpSamrLookupIdsInDomain                = 18
	OpSamrOpenGroup                        = 19
	OpSamrQueryInformationGroup            = 20
	OpSamrSetInformationGroup              = 21
	OpSamrAddMemberToGroup                 = 22
	OpSamrDeleteGroup                      = 23
	OpSamrRemoveMemberFromGroup            = 24
	OpSamrGetMembersInGroup                = 25
	OpSamrSetMemberAttributesOfGroup       = 26
	OpSamrOpenAlias                        = 27
	OpSamrQueryInformationAlias            = 28
	OpSamrSetInformationAlias              = 29
	OpSamrDeleteAlias                      = 30
	OpSamrAddMemberToAlias                 = 31
	OpSamrRemoveMemberFromAlias            = 32
	OpSamrGetMembersInAlias                = 33
	OpSamrOpenUser                         = 34
	OpSamrDeleteUser                       = 35
	OpSamrQueryInformationUser             = 36
	OpSamrSetInformationUser               = 37
	OpSamrChangePasswordUser               = 38
	OpSamrGetGroupsForUser                 = 39
	OpSamrQueryDisplayInformation          = 40
	OpSamrGetDisplayEnumerationIndex       = 41
	OpSamrGetUserDomainPasswordInformation = 44
	OpSamrRemoveMemberFromForeignDomain    = 45
	OpSamrQueryInformationDomain2          = 46
	OpSamrQueryInformationUser2            = 47
	OpSamrQueryDisplayInformation2         = 48
	OpSamrGetDisplayEnumerationIndex2      = 49
	OpSamrCreateUser2InDomain              = 50
	OpSamrQueryDisplayInformation3         = 51
	OpSamrOemChangePasswordUser2           = 54
	OpSamrUnicodeChangePasswordUser2       = 55
	OpSamrGetDomainPasswordInformation     = 56
	OpSamrConnect2                         = 57
	OpSamrSetInformationUser2              = 58
	OpSamrConnect3                         = 61
	OpSamrConnect4                         = 62
	OpSamrUnicodeChangePasswordUser3       = 63
	OpSamrConnect5                         = 64
	OpSamrRidToSid                         = 65
	OpSamrChangePasswordUser4              = 73
)

// NTSTATUS values samr calls return.
const (
	StatusMoreEntries    = 0x00000105
	StatusNoMoreEntries  = 0x8000001a
	StatusInvalidHandle  = 0xc0000008
	StatusAccessDenied   = 0xc0000022
	StatusNoSuchUser     = 0xc0000064
	StatusNoSuchGroup    = 0xc0000066
	StatusNoSuchDomain   = 0xc00000df
	StatusNoSuchAlias    = 0xc0000151
	StatusInvalidParam   = 0xc000000d
	StatusObjectMismatch = 0xc0000024
)

// maxSamrLookup bounds SamrLookupNamesInDomain and SamrLookupIdsInDomain,
// MS-SAMR 3.1.5.11.2.
const maxSamrLookup = 1000

// SamEntry is a name and relative ID an enumeration returns; domains have
// RID 0.
type SamEntry struct {
	RID  uint32
	Name string
}

// RIDAttr is a group a user belongs to and the attributes of that
// membership.
type RIDAttr struct {
	RID, Attributes uint32
}

// DomainInfo is the answer to SamrQueryInformationDomain; Level says which
// fields the wire carries. Times are NT times, ages negative intervals.
type DomainInfo struct {
	Level                              uint16
	MinPasswordLength, PasswordHistory uint16
	PasswordProperties                 uint32
	MaxPasswordAge, MinPasswordAge     uint64
	ForceLogoff                        uint64
	OEMInformation, Name, Primary      string
	ModifiedCount, CreationTime        uint64
	State, Role                        uint32
	Users, Groups, Aliases             uint32
	LockoutDuration, LockoutWindow     uint64
	LockoutThreshold                   uint16
	ModifiedCountAtLastPromotion       uint64
}

// UserInfo is the answer to SamrQueryInformationUser; Level says which
// fields the wire carries. LogonHours holds one bit per hour of the week.
type UserInfo struct {
	Level                                       uint16
	Name, FullName, HomeDirectory, HomeDrive    string
	Script, Profile, AdminComment, Workstations string
	Comment, Parameters                         string
	RID, PrimaryGroup, AccountControl           uint32
	FieldsPresent                               uint32
	LastLogon, LastLogoff, PasswordLastSet      uint64
	PasswordCanChange, PasswordMustChange       uint64
	AccountExpires                              uint64
	LogonHours                                  []byte
	BadPasswordCount, LogonCount                uint16
	CountryCode, CodePage                       uint16
}

// codec walks a structure once for both directions: it encodes when w is
// set and decodes otherwise, deferring pointees until flush.
type codec struct {
	w        *ndrWriter
	r        *ndrReader
	deferred []func()
}

func (c *codec) u8(v *uint8) {
	if c.w != nil {
		c.w.raw([]byte{*v})
		return
	}
	if b := c.r.raw(1); b != nil {
		*v = b[0]
	}
}

func (c *codec) u16(v *uint16) {
	if c.w != nil {
		c.w.u16(*v)
		return
	}
	*v = c.r.u16()
}

func (c *codec) u32(v *uint32) {
	if c.w != nil {
		c.w.u32(*v)
		return
	}
	*v = c.r.u32()
}

// u64 is an NTTIME or OLD_LARGE_INTEGER: two 32-bit halves, aligned to 4.
func (c *codec) u64(v *uint64) {
	lo, hi := uint32(*v), uint32(*v>>32)
	c.u32(&lo)
	c.u32(&hi)
	*v = uint64(hi)<<32 | uint64(lo)
}

// str is an RPC_UNICODE_STRING, or an RPC_SHORT_BLOB, which has the same
// wire form.
func (c *codec) str(s *string) {
	if c.w != nil {
		c.w.ustr(*s)
		c.deferred = append(c.deferred, func() { c.w.ustrData(*s) })
		return
	}
	if c.r.ustr() {
		c.deferred = append(c.deferred, func() { *s = c.r.str() })
	}
}

// bytes is a length and a unique pointer to that many bytes, as in
// SAMPR_SR_SECURITY_DESCRIPTOR.
func (c *codec) bytes(b *[]byte) {
	if c.w != nil {
		c.w.u32(uint32(len(*b)))
		c.w.ptr(len(*b) > 0)
		if len(*b) > 0 {
			c.deferred = append(c.deferred, func() {
				c.w.u32(uint32(len(*b)))
				c.w.raw(*b)
			})
		}
		return
	}
	n := c.r.u32()
	if c.r.u32() != 0 {
		c.deferred = append(c.deferred, func() {
			if c.r.u32() != n {
				c.r.bad = true
			}
			*b = c.r.raw(c.r.count(n, 1))
		})
	}
}

// logonHours is SAMPR_LOGON_HOURS: units per week and a varying array of
// one bit per unit, at most 1260 bytes.
func (c *codec) logonHours(b *[]byte) {
	if c.w != nil {
		c.w.u16(uint16(8 * len(*b)))
		c.w.ptr(len(*b) > 0)
		if len(*b) > 0 {
			c.deferred = append(c.deferred, func() {
				c.w.u32(1260)
				c.w.u32(0)
				c.w.u32(uint32(len(*b)))
				c.w.raw(*b)
			})
		}
		return
	}
	c.r.u16()
	if c.r.u32() != 0 {
		c.deferred = append(c.deferred, func() { *b = c.r.raw(c.r.varying()) })
	}
}

// oem is an RPC_STRING: an RPC_UNICODE_STRING of 8-bit characters.
func (c *codec) oem(s *string) {
	if c.w != nil {
		n := uint16(min(len(*s), 0xffff))
		c.w.u16(n)
		c.w.u16(n)
		c.w.ptr(n > 0)
		if n > 0 {
			c.deferred = append(c.deferred, func() {
				c.w.u32(uint32(n))
				c.w.u32(0)
				c.w.u32(uint32(n))
				c.w.raw([]byte((*s)[:n]))
			})
		}
		return
	}
	if c.r.ustr() {
		c.deferred = append(c.deferred, func() { *s = string(c.r.raw(c.r.varying())) })
	}
}

func (c *codec) flush() {
	for _, f := range c.deferred {
		f()
	}
	c.deferred = nil
}

func (c *codec) general(d *DomainInfo) {
	var uas uint32
	c.u64(&d.ForceLogoff)
	c.str(&d.OEMInformation)
	c.str(&d.Name)
	c.str(&d.Primary)
	c.u64(&d.ModifiedCount)
	c.u32(&d.State)
	c.u32(&d.Role)
	c.u32(&uas)
	c.u32(&d.Users)
	c.u32(&d.Groups)
	c.u32(&d.Aliases)
}

func (c *codec) lockout(d *DomainInfo) {
	c.u64(&d.LockoutDuration)
	c.u64(&d.LockoutWindow)
	c.u16(&d.LockoutThreshold)
}

// domainInfo walks the arm of SAMPR_DOMAIN_INFO_BUFFER for d.Level and says
// whether it knows the level.
func (c *codec) domainInfo(d *DomainInfo) bool {
	switch d.Level {
	case 1:
		c.u16(&d.MinPasswordLength)
		c.u16(&d.PasswordHistory)
		c.u32(&d.PasswordProperties)
		c.u64(&d.MaxPasswordAge)
		c.u64(&d.MinPasswordAge)
	case 2:
		c.general(d)
	case 3:
		c.u64(&d.ForceLogoff)
	case 4:
		c.str(&d.OEMInformation)
	case 5:
		c.str(&d.Name)
	case 6:
		c.str(&d.Primary)
	case 7:
		c.u32(&d.Role)
	case 8:
		c.u64(&d.ModifiedCount)
		c.u64(&d.CreationTime)
	case 9:
		c.u32(&d.State)
	case 11:
		c.general(d)
		c.lockout(d)
	case 12:
		c.lockout(d)
	case 13:
		c.u64(&d.ModifiedCount)
		c.u64(&d.CreationTime)
		c.u64(&d.ModifiedCountAtLastPromotion)
	default:
		return false
	}
	return true
}

func (c *codec) times(fs ...*uint64) {
	for _, f := range fs {
		c.u64(f)
	}
}

// userInfo walks the arm of SAMPR_USER_INFO_BUFFER for u.Level and says
// whether it knows the level.
func (c *codec) userInfo(u *UserInfo) bool {
	switch u.Level {
	case 1:
		c.str(&u.Name)
		c.str(&u.FullName)
		c.u32(&u.PrimaryGroup)
		c.str(&u.AdminComment)
		c.str(&u.Comment)
	case 2:
		var reserved string
		c.str(&u.Comment)
		c.str(&reserved)
		c.u16(&u.CountryCode)
		c.u16(&u.CodePage)
	case 3:
		c.str(&u.Name)
		c.str(&u.FullName)
		c.u32(&u.RID)
		c.u32(&u.PrimaryGroup)
		c.str(&u.HomeDirectory)
		c.str(&u.HomeDrive)
		c.str(&u.Script)
		c.str(&u.Profile)
		c.str(&u.Workstations)
		c.times(&u.LastLogon, &u.LastLogoff, &u.PasswordLastSet, &u.PasswordCanChange, &u.PasswordMustChange)
		c.logonHours(&u.LogonHours)
		c.u16(&u.BadPasswordCount)
		c.u16(&u.LogonCount)
		c.u32(&u.AccountControl)
	case 4:
		c.logonHours(&u.LogonHours)
	case 5:
		c.str(&u.Name)
		c.str(&u.FullName)
		c.u32(&u.RID)
		c.u32(&u.PrimaryGroup)
		c.str(&u.HomeDirectory)
		c.str(&u.HomeDrive)
		c.str(&u.Script)
		c.str(&u.Profile)
		c.str(&u.AdminComment)
		c.str(&u.Workstations)
		c.times(&u.LastLogon, &u.LastLogoff)
		c.logonHours(&u.LogonHours)
		c.u16(&u.BadPasswordCount)
		c.u16(&u.LogonCount)
		c.times(&u.PasswordLastSet, &u.AccountExpires)
		c.u32(&u.AccountControl)
	case 6:
		c.str(&u.Name)
		c.str(&u.FullName)
	case 7:
		c.str(&u.Name)
	case 8:
		c.str(&u.FullName)
	case 9:
		c.u32(&u.PrimaryGroup)
	case 10:
		c.str(&u.HomeDirectory)
		c.str(&u.HomeDrive)
	case 11:
		c.str(&u.Script)
	case 12:
		c.str(&u.Profile)
	case 13:
		c.str(&u.AdminComment)
	case 14:
		c.str(&u.Workstations)
	case 16:
		c.u32(&u.AccountControl)
	case 17:
		c.u64(&u.AccountExpires)
	case 20:
		c.str(&u.Parameters)
	case 21:
		c.all(u)
	default:
		return false
	}
	return true
}

// all is SAMPR_USER_ALL_INFORMATION, without passwords or private data.
func (c *codec) all(u *UserInfo) {
	var lm, nt, private string
	var buf []byte
	var flags [4]uint8
	c.times(&u.LastLogon, &u.LastLogoff, &u.PasswordLastSet, &u.AccountExpires, &u.PasswordCanChange, &u.PasswordMustChange)
	for _, s := range []*string{&u.Name, &u.FullName, &u.HomeDirectory, &u.HomeDrive, &u.Script, &u.Profile,
		&u.AdminComment, &u.Workstations, &u.Comment, &u.Parameters, &lm, &nt, &private} {
		c.str(s)
	}
	c.bytes(&buf)
	c.u32(&u.RID)
	c.u32(&u.PrimaryGroup)
	c.u32(&u.AccountControl)
	c.u32(&u.FieldsPresent)
	c.logonHours(&u.LogonHours)
	c.u16(&u.BadPasswordCount)
	c.u16(&u.LogonCount)
	c.u16(&u.CountryCode)
	c.u16(&u.CodePage)
	for i := range flags {
		c.u8(&flags[i])
	}
}

// infoResponse writes the response of a query whose answer is a unique
// pointer to a union discriminated by a 16-bit level, nil on error.
func infoResponse(level uint16, arm func(*codec) bool, status uint32) []byte {
	w := &ndrWriter{}
	if status != 0 {
		w.ptr(false)
		w.u32(status)
		return w.b
	}
	w.ptr(true)
	w.u16(level)
	w.align(4)
	c := &codec{w: w}
	arm(c)
	c.flush()
	w.u32(status)
	return w.b
}

// parseInfoResponse decodes what infoResponse wrote, the level decoded
// going to arm.
func parseInfoResponse(stub []byte, arm func(*codec, uint16) bool) error {
	r := &ndrReader{b: stub}
	if r.u32() == 0 {
		st := r.u32()
		if r.bad || st == 0 {
			return ErrMalformed
		}
		return &StatusError{Status: st}
	}
	level := r.u16()
	r.align(4)
	c := &codec{r: r}
	if !arm(c, level) {
		return ErrMalformed
	}
	c.flush()
	st := r.u32()
	if err := r.err(); err != nil {
		return err
	}
	return statusErr(st)
}

// EncodeDomainInfoResponse returns the SamrQueryInformationDomain response,
// with no information when status is an error.
func EncodeDomainInfoResponse(d *DomainInfo, status uint32) []byte {
	if d == nil {
		return infoResponse(0, nil, status)
	}
	return infoResponse(d.Level, func(c *codec) bool { return c.domainInfo(d) }, status)
}

// ParseDomainInfoResponse decodes the SamrQueryInformationDomain response.
func ParseDomainInfoResponse(stub []byte) (*DomainInfo, error) {
	d := &DomainInfo{}
	if err := parseInfoResponse(stub, func(c *codec, level uint16) bool {
		d.Level = level
		return c.domainInfo(d)
	}); err != nil {
		return nil, err
	}
	return d, nil
}

// EncodeUserInfoResponse returns the SamrQueryInformationUser response,
// with no information when status is an error.
func EncodeUserInfoResponse(u *UserInfo, status uint32) []byte {
	if u == nil {
		return infoResponse(0, nil, status)
	}
	return infoResponse(u.Level, func(c *codec) bool { return c.userInfo(u) }, status)
}

// ParseUserInfoResponse decodes the SamrQueryInformationUser response.
func ParseUserInfoResponse(stub []byte) (*UserInfo, error) {
	u := &UserInfo{}
	if err := parseInfoResponse(stub, func(c *codec, level uint16) bool {
		u.Level = level
		return c.userInfo(u)
	}); err != nil {
		return nil, err
	}
	return u, nil
}

// EncodeSamrConnectRequest returns the stub of SamrConnect, 2, 4 or 5 as
// opnum says; SamrConnect5 asks for revision 3.
func EncodeSamrConnectRequest(opnum uint16, server string, access uint32) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	if opnum == OpSamrConnect {
		w.u16('\\')
	} else {
		w.str(server)
	}
	switch opnum {
	case OpSamrConnect3, OpSamrConnect4:
		w.u32(2) // ClientRevision
		w.u32(access)
	case OpSamrConnect5:
		w.u32(access)
		w.u32(1) // InVersion
		w.u32(1) // union discriminant
		w.u32(3) // Revision
		w.u32(0) // SupportedFeatures
	default:
		w.u32(access)
	}
	return w.b
}

// ParseSamrConnectRequest returns the access a SamrConnect, 2, 4 or 5
// stub asks for.
func ParseSamrConnectRequest(opnum uint16, stub []byte) (uint32, error) {
	r := &ndrReader{b: stub}
	if r.u32() != 0 {
		if opnum == OpSamrConnect {
			r.u16()
		} else {
			r.str()
		}
	}
	access := r.u32()
	switch opnum {
	case OpSamrConnect3, OpSamrConnect4:
		access = r.u32()
	case OpSamrConnect5:
		version, arm := r.u32(), r.u32()
		if version != 1 || arm != 1 {
			r.bad = true
		}
		r.u32()
		r.u32()
	}
	return access, r.err()
}

// EncodeSamrOpenRequest returns the stub of SamrOpenUser, SamrOpenGroup,
// SamrOpenAlias or SamrRidToSid (access unused), which name a RID in the
// domain of h.
func EncodeSamrOpenRequest(opnum uint16, h PolicyHandle, access, rid uint32) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	if opnum != OpSamrRidToSid {
		w.u32(access)
	}
	w.u32(rid)
	return w.b
}

// ParseSamrOpenRequest returns the handle, access and RID of a stub
// EncodeSamrOpenRequest wrote.
func ParseSamrOpenRequest(opnum uint16, stub []byte) (h PolicyHandle, access, rid uint32, err error) {
	r := &ndrReader{b: stub}
	copy(h[:], r.raw(len(h)))
	if opnum != OpSamrRidToSid {
		access = r.u32()
	}
	rid = r.u32()
	return h, access, rid, r.err()
}

// EncodeOpenDomainRequest returns the SamrOpenDomain stub.
func EncodeOpenDomainRequest(h PolicyHandle, access uint32, sid []byte) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.u32(access)
	w.sid(sid)
	return w.b
}

// ParseOpenDomainRequest returns the handle, access and domain SID of a
// SamrOpenDomain stub.
func ParseOpenDomainRequest(stub []byte) (h PolicyHandle, access uint32, sid []byte, err error) {
	r := &ndrReader{b: stub}
	copy(h[:], r.raw(len(h)))
	access = r.u32()
	sid = r.sid()
	return h, access, sid, r.err()
}

// EncodeLookupDomainRequest returns the SamrLookupDomainInSamServer stub.
func EncodeLookupDomainRequest(h PolicyHandle, name string) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.ustr(name)
	w.ustrData(name)
	return w.b
}

// ParseLookupDomainRequest returns the handle and name of a
// SamrLookupDomainInSamServer stub.
func ParseLookupDomainRequest(stub []byte) (PolicyHandle, string, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	copy(h[:], r.raw(len(h)))
	var name string
	if r.ustr() {
		name = r.str()
	}
	return h, name, r.err()
}

// EncodeSIDResponse returns a response holding a unique pointer to a SID,
// that of SamrLookupDomainInSamServer and SamrRidToSid.
func EncodeSIDResponse(sid []byte, status uint32) []byte {
	w := &ndrWriter{}
	w.ptr(sid != nil)
	if sid != nil {
		w.sid(sid)
	}
	w.u32(status)
	return w.b
}

// ParseSIDResponse decodes what EncodeSIDResponse wrote.
func ParseSIDResponse(stub []byte) ([]byte, error) {
	r := &ndrReader{b: stub}
	var sid []byte
	if r.u32() != 0 {
		sid = r.sid()
	}
	st := r.u32()
	if err := r.err(); err != nil {
		return nil, err
	}
	if err := statusErr(st); err != nil {
		return nil, err
	}
	return sid, nil
}

// EncodeEnumRequest returns the stub of an enumeration: domains, groups,
// users (of any account control) or aliases, as opnum says.
func EncodeEnumRequest(opnum uint16, h PolicyHandle, resume, max uint32) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.u32(resume)
	if opnum == OpSamrEnumerateUsersInDomain {
		w.u32(0) // UserAccountControl
	}
	w.u32(max)
	return w.b
}

// ParseEnumRequest returns the handle, resume handle and preferred maximum
// length of an enumeration stub.
func ParseEnumRequest(opnum uint16, stub []byte) (h PolicyHandle, resume, max uint32, err error) {
	r := &ndrReader{b: stub}
	copy(h[:], r.raw(len(h)))
	resume = r.u32()
	if opnum == OpSamrEnumerateUsersInDomain {
		r.u32()
	}
	max = r.u32()
	return h, resume, max, r.err()
}

// EncodeEnumResponse returns an enumeration's response: the entries of
// this call and where the next one resumes. status is StatusMoreEntries
// when entries remain.
func EncodeEnumResponse(resume uint32, entries []SamEntry, status uint32) []byte {
	w := &ndrWriter{}
	w.u32(resume)
	w.ptr(true)
	w.u32(uint32(len(entries)))
	w.ptr(len(entries) > 0)
	if len(entries) > 0 {
		w.u32(uint32(len(entries)))
		for _, e := range entries {
			w.u32(e.RID)
			w.ustr(e.Name)
		}
		for _, e := range entries {
			w.ustrData(e.Name)
		}
	}
	w.u32(uint32(len(entries)))
	w.u32(status)
	return w.b
}

// ParseEnumResponse decodes an enumeration's response; more says that the
// server has entries left, from resume on.
func ParseEnumResponse(stub []byte) (entries []SamEntry, resume uint32, more bool, err error) {
	r := &ndrReader{b: stub}
	resume = r.u32()
	if r.u32() != 0 {
		n := r.u32()
		if r.u32() != 0 {
			if r.u32() != n {
				r.bad = true
			}
			entries = make([]SamEntry, r.count(n, 12))
			present := make([]bool, len(entries))
			for i := range entries {
				entries[i].RID = r.u32()
				present[i] = r.ustr()
			}
			for i := range entries {
				if present[i] {
					entries[i].Name = r.str()
				}
			}
		}
	}
	r.u32() // CountReturned
	st := r.u32()
	if err := r.err(); err != nil {
		return nil, 0, false, err
	}
	if st == StatusMoreEntries {
		return entries, resume, true, nil
	}
	if err := statusErr(st); err != nil {
		return nil, 0, false, err
	}
	return entries, resume, false, nil
}

// lookupHeader writes the count of a lookup and the header of its array,
// sized for the lookup maximum.
func (w *ndrWriter) lookupHeader(n int) {
	w.u32(uint32(n))
	w.u32(maxSamrLookup)
	w.u32(0)
	w.u32(uint32(n))
}

// lookupHeader reads the count of a lookup and the header of its array,
// returning how many elements of at least size bytes follow.
func (r *ndrReader) lookupHeader(size int) int {
	n := r.u32()
	if r.varying() != int(n) || n > maxSamrLookup {
		r.bad = true
		return 0
	}
	return r.count(n, size)
}

// EncodeSamrLookupNamesRequest returns the SamrLookupNamesInDomain stub.
func EncodeSamrLookupNamesRequest(h PolicyHandle, names []string) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.lookupHeader(len(names))
	for _, n := range names {
		w.ustr(n)
	}
	for _, n := range names {
		w.ustrData(n)
	}
	return w.b
}

// ParseSamrLookupNamesRequest returns the handle and names of a
// SamrLookupNamesInDomain stub.
func ParseSamrLookupNamesRequest(stub []byte) (PolicyHandle, []string, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	copy(h[:], r.raw(len(h)))
	present := make([]bool, r.lookupHeader(8))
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

// EncodeLookupIdsRequest returns the SamrLookupIdsInDomain stub.
func EncodeLookupIdsRequest(h PolicyHandle, rids []uint32) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.lookupHeader(len(rids))
	for _, rid := range rids {
		w.u32(rid)
	}
	return w.b
}

// ParseLookupIdsRequest returns the handle and RIDs of a
// SamrLookupIdsInDomain stub.
func ParseLookupIdsRequest(stub []byte) (PolicyHandle, []uint32, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	copy(h[:], r.raw(len(h)))
	rids := make([]uint32, r.lookupHeader(4))
	for i := range rids {
		rids[i] = r.u32()
	}
	return h, rids, r.err()
}

// ulongs writes a SAMPR_ULONG_ARRAY.
func (w *ndrWriter) ulongs(v []uint32) {
	w.u32(uint32(len(v)))
	w.ptr(len(v) > 0)
	if len(v) > 0 {
		w.u32(uint32(len(v)))
		for _, x := range v {
			w.u32(x)
		}
	}
}

func (r *ndrReader) ulongs() []uint32 {
	n := r.u32()
	if r.u32() == 0 {
		return nil
	}
	if r.u32() != n {
		r.bad = true
	}
	v := make([]uint32, r.count(n, 4))
	for i := range v {
		v[i] = r.u32()
	}
	return v
}

// mappedStatus is status or, when it is zero, the status of a lookup that
// mapped what is not SidTypeUnknown among types.
func mappedStatus(types []uint32, status uint32) uint32 {
	if status != 0 {
		return status
	}
	mapped := 0
	for _, t := range types {
		if t != SidTypeUnknown {
			mapped++
		}
	}
	switch mapped {
	case len(types):
		return 0
	case 0:
		return StatusNoneMapped
	}
	return StatusSomeNotMapped
}

// lookupStatus turns the status of a lookup into an error, mapping some
// or none of the items not being one.
func lookupStatus(r *ndrReader) error {
	st := r.u32()
	if err := r.err(); err != nil {
		return err
	}
	if st == StatusSomeNotMapped || st == StatusNoneMapped {
		return nil
	}
	return statusErr(st)
}

// EncodeSamrLookupNamesResponse returns the SamrLookupNamesInDomain
// response; an unmapped name has RID 0 and SidTypeUnknown. A zero status
// is replaced by the one that follows from how many were mapped.
func EncodeSamrLookupNamesResponse(rids, types []uint32, status uint32) []byte {
	w := &ndrWriter{}
	w.ulongs(rids)
	w.ulongs(types)
	w.u32(mappedStatus(types, status))
	return w.b
}

// ParseSamrLookupNamesResponse decodes the SamrLookupNamesInDomain
// response.
func ParseSamrLookupNamesResponse(stub []byte) (rids, types []uint32, err error) {
	r := &ndrReader{b: stub}
	rids = r.ulongs()
	types = r.ulongs()
	if err := lookupStatus(r); err != nil {
		return nil, nil, err
	}
	if len(rids) != len(types) {
		return nil, nil, ErrMalformed
	}
	return rids, types, nil
}

// EncodeLookupIdsResponse returns the SamrLookupIdsInDomain response; an
// unmapped RID has no name and SidTypeUnknown. A zero status is replaced
// by the one that follows from how many were mapped.
func EncodeLookupIdsResponse(names []string, types []uint32, status uint32) []byte {
	w := &ndrWriter{}
	w.u32(uint32(len(names)))
	w.ptr(len(names) > 0)
	if len(names) > 0 {
		w.u32(uint32(len(names)))
		for _, n := range names {
			w.ustr(n)
		}
		for _, n := range names {
			w.ustrData(n)
		}
	}
	w.ulongs(types)
	w.u32(mappedStatus(types, status))
	return w.b
}

// ParseLookupIdsResponse decodes the SamrLookupIdsInDomain response.
func ParseLookupIdsResponse(stub []byte) (names []string, types []uint32, err error) {
	r := &ndrReader{b: stub}
	n := r.u32()
	if r.u32() != 0 {
		if r.u32() != n {
			r.bad = true
		}
		present := make([]bool, r.count(n, 8))
		for i := range present {
			present[i] = r.ustr()
		}
		names = make([]string, len(present))
		for i := range names {
			if present[i] {
				names[i] = r.str()
			}
		}
	}
	types = r.ulongs()
	if err := lookupStatus(r); err != nil {
		return nil, nil, err
	}
	if len(names) != len(types) {
		return nil, nil, ErrMalformed
	}
	return names, types, nil
}

// sids writes a SAMPR_PSID_ARRAY.
func (w *ndrWriter) sids(sids [][]byte) {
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
}

func (r *ndrReader) sids() [][]byte {
	n := r.u32()
	if r.u32() == 0 {
		return nil
	}
	if r.u32() != n || n > maxLookupSids {
		r.bad = true
		return nil
	}
	sids := make([][]byte, r.count(n, 4))
	present := make([]bool, len(sids))
	for i := range present {
		present[i] = r.u32() != 0
	}
	for i := range sids {
		if present[i] {
			sids[i] = r.sid()
		}
	}
	return sids
}

// EncodeAliasMembershipRequest returns the SamrGetAliasMembership stub.
func EncodeAliasMembershipRequest(h PolicyHandle, sids [][]byte) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.sids(sids)
	return w.b
}

// ParseAliasMembershipRequest returns the handle and SIDs of a
// SamrGetAliasMembership stub.
func ParseAliasMembershipRequest(stub []byte) (PolicyHandle, [][]byte, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	copy(h[:], r.raw(len(h)))
	sids := r.sids()
	return h, sids, r.err()
}

// EncodeULongsResponse returns the SamrGetAliasMembership response.
func EncodeULongsResponse(v []uint32, status uint32) []byte {
	w := &ndrWriter{}
	w.ulongs(v)
	w.u32(status)
	return w.b
}

// ParseULongsResponse decodes the SamrGetAliasMembership response.
func ParseULongsResponse(stub []byte) ([]uint32, error) {
	r := &ndrReader{b: stub}
	v := r.ulongs()
	st := r.u32()
	if err := r.err(); err != nil {
		return nil, err
	}
	if err := statusErr(st); err != nil {
		return nil, err
	}
	return v, nil
}

// EncodeSIDsResponse returns the SamrGetMembersInAlias response.
func EncodeSIDsResponse(sids [][]byte, status uint32) []byte {
	w := &ndrWriter{}
	w.sids(sids)
	w.u32(status)
	return w.b
}

// ParseSIDsResponse decodes the SamrGetMembersInAlias response.
func ParseSIDsResponse(stub []byte) ([][]byte, error) {
	r := &ndrReader{b: stub}
	sids := r.sids()
	st := r.u32()
	if err := r.err(); err != nil {
		return nil, err
	}
	if err := statusErr(st); err != nil {
		return nil, err
	}
	return sids, nil
}

// EncodeGroupsResponse returns the SamrGetGroupsForUser response.
func EncodeGroupsResponse(groups []RIDAttr, status uint32) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.u32(uint32(len(groups)))
	w.ptr(len(groups) > 0)
	if len(groups) > 0 {
		w.u32(uint32(len(groups)))
		for _, g := range groups {
			w.u32(g.RID)
			w.u32(g.Attributes)
		}
	}
	w.u32(status)
	return w.b
}

// ParseGroupsResponse decodes the SamrGetGroupsForUser response.
func ParseGroupsResponse(stub []byte) ([]RIDAttr, error) {
	r := &ndrReader{b: stub}
	var groups []RIDAttr
	if r.u32() != 0 {
		n := r.u32()
		if r.u32() != 0 {
			if r.u32() != n {
				r.bad = true
			}
			groups = make([]RIDAttr, r.count(n, 8))
			for i := range groups {
				groups[i] = RIDAttr{r.u32(), r.u32()}
			}
		}
	}
	st := r.u32()
	if err := r.err(); err != nil {
		return nil, err
	}
	if err := statusErr(st); err != nil {
		return nil, err
	}
	return groups, nil
}

// EncodeQuerySecurityRequest returns the SamrQuerySecurityObject stub.
func EncodeQuerySecurityRequest(h PolicyHandle, info uint32) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.u32(info)
	return w.b
}

// ParseQuerySecurityRequest returns the handle and security information
// of a SamrQuerySecurityObject stub.
func ParseQuerySecurityRequest(stub []byte) (PolicyHandle, uint32, error) {
	r := &ndrReader{b: stub}
	var h PolicyHandle
	copy(h[:], r.raw(len(h)))
	info := r.u32()
	return h, info, r.err()
}

// EncodeSecurityResponse returns the SamrQuerySecurityObject response
// holding a self-relative security descriptor.
func EncodeSecurityResponse(sd []byte, status uint32) []byte {
	w := &ndrWriter{}
	w.ptr(status == 0)
	if status == 0 {
		c := &codec{w: w}
		c.bytes(&sd)
		c.flush()
	}
	w.u32(status)
	return w.b
}

// ParseSecurityResponse decodes the SamrQuerySecurityObject response.
func ParseSecurityResponse(stub []byte) ([]byte, error) {
	r := &ndrReader{b: stub}
	var sd []byte
	if r.u32() != 0 {
		c := &codec{r: r}
		c.bytes(&sd)
		c.flush()
	}
	st := r.u32()
	if err := r.err(); err != nil {
		return nil, err
	}
	if err := statusErr(st); err != nil {
		return nil, err
	}
	return sd, nil
}

// EncodePasswordInfoResponse returns the USER_DOMAIN_PASSWORD_INFORMATION
// response of SamrGetUserDomainPasswordInformation and
// SamrGetDomainPasswordInformation.
func EncodePasswordInfoResponse(minLength uint16, properties, status uint32) []byte {
	w := &ndrWriter{}
	w.u16(minLength)
	w.u32(properties)
	w.u32(status)
	return w.b
}

// ParsePasswordInfoResponse decodes what EncodePasswordInfoResponse wrote.
func ParsePasswordInfoResponse(stub []byte) (minLength uint16, properties uint32, err error) {
	r := &ndrReader{b: stub}
	minLength = r.u16()
	properties = r.u32()
	st := r.u32()
	if err := r.err(); err != nil {
		return 0, 0, err
	}
	if err := statusErr(st); err != nil {
		return 0, 0, err
	}
	return minLength, properties, nil
}

// deniedOuts is the size of the [out] parameters preceding the status of
// the samr calls that change the database: they are all marshalled, even
// on failure.
var deniedOuts = map[uint16]int{
	OpSamrSetSecurityObject:          0,
	OpSamrSetInformationDomain:       0,
	OpSamrCreateGroupInDomain:        24,
	OpSamrCreateUserInDomain:         24,
	OpSamrCreateAliasInDomain:        24,
	OpSamrSetInformationGroup:        0,
	OpSamrAddMemberToGroup:           0,
	OpSamrDeleteGroup:                20,
	OpSamrRemoveMemberFromGroup:      0,
	OpSamrSetMemberAttributesOfGroup: 0,
	OpSamrSetInformationAlias:        0,
	OpSamrDeleteAlias:                20,
	OpSamrAddMemberToAlias:           0,
	OpSamrRemoveMemberFromAlias:      0,
	OpSamrDeleteUser:                 20,
	OpSamrSetInformationUser:         0,
	OpSamrChangePasswordUser:         0,
	OpSamrCreateUser2InDomain:        28,
	OpSamrOemChangePasswordUser2:     0,
	OpSamrUnicodeChangePasswordUser2: 0,
	OpSamrSetInformationUser2:        0,
	OpSamrUnicodeChangePasswordUser3: 8,
	OpSamrChangePasswordUser4:        0,
}

// SamrWrite says whether opnum changes the samr database, and whether its
// first parameter is a handle.
func SamrWrite(opnum uint16) (write, handle bool) {
	if _, ok := deniedOuts[opnum]; !ok {
		return false, false
	}
	switch opnum {
	case OpSamrOemChangePasswordUser2, OpSamrUnicodeChangePasswordUser2, OpSamrUnicodeChangePasswordUser3,
		OpSamrChangePasswordUser4:
		return true, false
	}
	return true, true
}

// EncodeDeniedResponse returns the response of a samr call that changes
// the database, failing with status: its [out] parameters zeroed.
func EncodeDeniedResponse(opnum uint16, status uint32) []byte {
	return le.AppendUint32(make([]byte, deniedOuts[opnum]), status)
}

// GroupInfo is the answer to SamrQueryInformationGroup and
// SamrQueryInformationAlias; Level says which fields the wire carries.
type GroupInfo struct {
	Level                   uint16
	Name, AdminComment      string
	Attributes, MemberCount uint32
}

// groupInfo walks the arm of SAMPR_GROUP_INFO_BUFFER for g.Level and says
// whether it knows the level.
func (c *codec) groupInfo(g *GroupInfo) bool {
	switch g.Level {
	case 1, 5:
		c.str(&g.Name)
		c.u32(&g.Attributes)
		c.u32(&g.MemberCount)
		c.str(&g.AdminComment)
	case 2:
		c.str(&g.Name)
	case 3:
		c.u32(&g.Attributes)
	case 4:
		c.str(&g.AdminComment)
	default:
		return false
	}
	return true
}

// aliasInfo walks the arm of SAMPR_ALIAS_INFO_BUFFER for g.Level, which
// carries no attributes, and says whether it knows the level.
func (c *codec) aliasInfo(g *GroupInfo) bool {
	switch g.Level {
	case 1:
		c.str(&g.Name)
		c.u32(&g.MemberCount)
		c.str(&g.AdminComment)
	case 2:
		c.str(&g.Name)
	case 3:
		c.str(&g.AdminComment)
	default:
		return false
	}
	return true
}

// EncodeAliasInfoResponse returns the SamrQueryInformationAlias response,
// with no information when status is an error.
func EncodeAliasInfoResponse(g *GroupInfo, status uint32) []byte {
	if g == nil {
		return infoResponse(0, nil, status)
	}
	return infoResponse(g.Level, func(c *codec) bool { return c.aliasInfo(g) }, status)
}

// ParseAliasInfoResponse decodes the SamrQueryInformationAlias response.
func ParseAliasInfoResponse(stub []byte) (*GroupInfo, error) {
	g := &GroupInfo{}
	if err := parseInfoResponse(stub, func(c *codec, level uint16) bool {
		g.Level = level
		return c.aliasInfo(g)
	}); err != nil {
		return nil, err
	}
	return g, nil
}

// EncodeGroupInfoResponse returns the SamrQueryInformationGroup response,
// with no information when status is an error.
func EncodeGroupInfoResponse(g *GroupInfo, status uint32) []byte {
	if g == nil {
		return infoResponse(0, nil, status)
	}
	return infoResponse(g.Level, func(c *codec) bool { return c.groupInfo(g) }, status)
}

// ParseGroupInfoResponse decodes the SamrQueryInformationGroup response.
func ParseGroupInfoResponse(stub []byte) (*GroupInfo, error) {
	g := &GroupInfo{}
	if err := parseInfoResponse(stub, func(c *codec, level uint16) bool {
		g.Level = level
		return c.groupInfo(g)
	}); err != nil {
		return nil, err
	}
	return g, nil
}

// EncodeGroupMembersResponse returns the SamrGetMembersInGroup response.
func EncodeGroupMembersResponse(members []RIDAttr, status uint32) []byte {
	w := &ndrWriter{}
	w.ptr(true)
	w.u32(uint32(len(members)))
	w.ptr(len(members) > 0)
	w.ptr(len(members) > 0)
	if len(members) > 0 {
		w.u32(uint32(len(members)))
		for _, m := range members {
			w.u32(m.RID)
		}
		w.u32(uint32(len(members)))
		for _, m := range members {
			w.u32(m.Attributes)
		}
	}
	w.u32(status)
	return w.b
}

// ParseGroupMembersResponse decodes the SamrGetMembersInGroup response.
func ParseGroupMembersResponse(stub []byte) ([]RIDAttr, error) {
	r := &ndrReader{b: stub}
	var members []RIDAttr
	if r.u32() != 0 {
		n := r.u32()
		hasRIDs, hasAttrs := r.u32() != 0, r.u32() != 0
		members = make([]RIDAttr, r.count(n, 8))
		for _, f := range []struct {
			present bool
			get     func(*RIDAttr) *uint32
		}{{hasRIDs, func(m *RIDAttr) *uint32 { return &m.RID }}, {hasAttrs, func(m *RIDAttr) *uint32 { return &m.Attributes }}} {
			if !f.present {
				continue
			}
			if r.u32() != n {
				r.bad = true
			}
			for i := range members {
				*f.get(&members[i]) = r.u32()
			}
		}
	}
	st := r.u32()
	if err := r.err(); err != nil {
		return nil, err
	}
	if err := statusErr(st); err != nil {
		return nil, err
	}
	return members, nil
}

// DisplayEntry is an account SamrQueryDisplayInformation returns: users
// (level 1) carry every field, machines (2) no full name, groups (3) their
// attributes in Control and no full name; the OEM levels for users (4)
// and groups (5) only an index and an ASCII name.
type DisplayEntry struct {
	Index, RID, Control     uint32
	Name, Comment, FullName string
}

// EncodeDisplayRequest returns the stub of SamrQueryDisplayInformation, 2
// or 3: up to count entries of level from index on.
func EncodeDisplayRequest(h PolicyHandle, level uint16, index, count, max uint32) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.u16(level)
	w.u32(index)
	w.u32(count)
	w.u32(max)
	return w.b
}

// ParseDisplayRequest returns what EncodeDisplayRequest took.
func ParseDisplayRequest(stub []byte) (h PolicyHandle, level uint16, index, count, max uint32, err error) {
	r := &ndrReader{b: stub}
	copy(h[:], r.raw(len(h)))
	level = r.u16()
	index = r.u32()
	count = r.u32()
	max = r.u32()
	return h, level, index, count, max, r.err()
}

func (c *codec) display(level uint16, e *DisplayEntry) {
	c.u32(&e.Index)
	if level == 4 || level == 5 {
		c.oem(&e.Name)
		return
	}
	c.u32(&e.RID)
	c.u32(&e.Control)
	c.str(&e.Name)
	c.str(&e.Comment)
	if level == 1 {
		c.str(&e.FullName)
	}
}

// EncodeDisplayResponse returns the SamrQueryDisplayInformation response
// for level 1 to 5; status is StatusMoreEntries when entries remain. Any
// other level only goes with no entries.
func EncodeDisplayResponse(level uint16, total uint32, entries []DisplayEntry, status uint32) []byte {
	w := &ndrWriter{}
	w.u32(total)
	w.u32(0) // TotalReturned, set below
	w.u16(level)
	w.align(4)
	w.u32(uint32(len(entries)))
	w.ptr(len(entries) > 0)
	start := len(w.b)
	if len(entries) > 0 {
		w.u32(uint32(len(entries)))
		c := &codec{w: w}
		for i := range entries {
			c.display(level, &entries[i])
		}
		c.flush()
	}
	le.PutUint32(w.b[4:], uint32(len(w.b)-start))
	w.u32(status)
	return w.b
}

// ParseDisplayResponse decodes the SamrQueryDisplayInformation response;
// more says that entries remain.
func ParseDisplayResponse(stub []byte) (level uint16, entries []DisplayEntry, more bool, err error) {
	r := &ndrReader{b: stub}
	r.u32() // TotalAvailable
	r.u32() // TotalReturned
	level = r.u16()
	n := r.u32()
	if r.u32() != 0 {
		if level < 1 || level > 5 || r.u32() != n {
			r.bad = true
		}
		entries = make([]DisplayEntry, r.count(n, 12))
		c := &codec{r: r}
		for i := range entries {
			c.display(level, &entries[i])
		}
		c.flush()
	}
	st := r.u32()
	if err := r.err(); err != nil {
		return 0, nil, false, err
	}
	if st == StatusMoreEntries {
		return level, entries, true, nil
	}
	if err := statusErr(st); err != nil {
		return 0, nil, false, err
	}
	return level, entries, false, nil
}

// EncodeDisplayIndexRequest returns the SamrGetDisplayEnumerationIndex and
// SamrGetDisplayEnumerationIndex2 stub.
func EncodeDisplayIndexRequest(h PolicyHandle, level uint16, prefix string) []byte {
	w := &ndrWriter{b: append([]byte(nil), h[:]...)}
	w.u16(level)
	w.ustr(prefix)
	w.ustrData(prefix)
	return w.b
}

// ParseDisplayIndexRequest returns what EncodeDisplayIndexRequest took.
func ParseDisplayIndexRequest(stub []byte) (h PolicyHandle, level uint16, prefix string, err error) {
	r := &ndrReader{b: stub}
	copy(h[:], r.raw(len(h)))
	level = r.u16()
	if r.ustr() {
		prefix = r.str()
	}
	return h, level, prefix, r.err()
}

// EncodeULongResponse returns a response holding one 32-bit value, that of
// SamrGetDisplayEnumerationIndex.
func EncodeULongResponse(v, status uint32) []byte {
	return le.AppendUint32(le.AppendUint32(nil, v), status)
}

// ParseULongResponse decodes what EncodeULongResponse wrote.
func ParseULongResponse(stub []byte) (uint32, error) {
	r := &ndrReader{b: stub}
	v := r.u32()
	st := r.u32()
	if err := r.err(); err != nil {
		return 0, err
	}
	if err := statusErr(st); err != nil {
		return 0, err
	}
	return v, nil
}
