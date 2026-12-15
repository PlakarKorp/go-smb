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

// OpDsRolerGetPrimaryDomainInformation is the dssetup opnum, MS-DSSP 3.2.5.1.
const OpDsRolerGetPrimaryDomainInformation = 0

// DsRolerGetPrimaryDomainInformation levels, MS-DSSP 2.2.6.
const (
	DsRolePrimaryDomainInfoBasic = 1
	DsRoleUpgradeStatus          = 2
	DsRoleOperationState         = 3
)

// Machine roles, MS-DSSP 2.2.4.
const (
	DsRoleStandaloneWorkstation   = 0
	DsRoleMemberWorkstation       = 1
	DsRoleStandaloneServer        = 2
	DsRoleMemberServer            = 3
	DsRoleBackupDomainController  = 4
	DsRolePrimaryDomainController = 5
)

// DsRoleInfo is the answer to DsRolerGetPrimaryDomainInformation: the
// machine role and its domain at level 1, the upgrade state and previous
// role at level 2, the operation state at level 3. Empty names are sent
// as null pointers.
type DsRoleInfo struct {
	Level          uint16
	Role           uint16
	Flags          uint32
	Domain         string
	DNSDomain      string
	Forest         string
	DomainGUID     [16]byte
	UpgradeState   uint32
	PreviousRole   uint16
	OperationState uint16
}

// EncodeDsRoleRequest returns the DsRolerGetPrimaryDomainInformation stub.
func EncodeDsRoleRequest(level uint16) []byte { return le.AppendUint16(nil, level) }

// ParseDsRoleRequest returns the level asked for.
func ParseDsRoleRequest(stub []byte) (uint16, error) {
	r := &ndrReader{b: stub}
	level := r.u16()
	return level, r.err()
}

// EncodeDsRoleResponse returns the DsRolerGetPrimaryDomainInformation
// response, with no information when werr is an error.
func EncodeDsRoleResponse(info *DsRoleInfo, werr uint32) []byte {
	w := &ndrWriter{}
	w.ptr(info != nil)
	if info != nil {
		w.u16(info.Level)
		switch info.Level {
		case DsRolePrimaryDomainInfoBasic:
			w.align(4)
			w.u16(info.Role)
			w.u32(info.Flags)
			names := []string{info.Domain, info.DNSDomain, info.Forest}
			for _, n := range names {
				w.ptr(n != "")
			}
			w.raw(info.DomainGUID[:])
			for _, n := range names {
				if n != "" {
					w.str(n)
				}
			}
		case DsRoleUpgradeStatus:
			w.u32(info.UpgradeState)
			w.u16(info.PreviousRole)
		case DsRoleOperationState:
			w.u16(info.OperationState)
		}
	}
	w.u32(werr)
	return w.b
}

// ParseDsRoleResponse decodes the DsRolerGetPrimaryDomainInformation
// response.
func ParseDsRoleResponse(stub []byte) (*DsRoleInfo, error) {
	r := &ndrReader{b: stub}
	if r.u32() == 0 {
		werr := r.u32()
		if r.bad || werr == 0 {
			return nil, ErrMalformed
		}
		return nil, &FaultError{Status: werr}
	}
	info := &DsRoleInfo{Level: r.u16()}
	switch info.Level {
	case DsRolePrimaryDomainInfoBasic:
		r.align(4)
		info.Role = r.u16()
		info.Flags = r.u32()
		var has [3]bool
		for i := range has {
			has[i] = r.u32() != 0
		}
		copy(info.DomainGUID[:], r.raw(16))
		for i, p := range []*string{&info.Domain, &info.DNSDomain, &info.Forest} {
			if has[i] {
				*p = r.str()
			}
		}
	case DsRoleUpgradeStatus:
		info.UpgradeState = r.u32()
		info.PreviousRole = r.u16()
	case DsRoleOperationState:
		info.OperationState = r.u16()
	default:
		return nil, ErrMalformed
	}
	if werr := r.u32(); werr != 0 && !r.bad {
		return nil, &FaultError{Status: werr}
	}
	if err := r.err(); err != nil {
		return nil, err
	}
	return info, nil
}
