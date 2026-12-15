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

package dcerpc_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/PlakarKorp/go-smb/dcerpc"
)

func TestDsRole(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		level, err := dcerpc.ParseDsRoleRequest(dcerpc.EncodeDsRoleRequest(3))
		if err != nil || level != 3 {
			t.Fatal(level, err)
		}
		if _, err := dcerpc.ParseDsRoleRequest([]byte{1}); err == nil {
			t.Fatal("short request parsed")
		}
	})
	for _, info := range []*dcerpc.DsRoleInfo{
		{Level: dcerpc.DsRolePrimaryDomainInfoBasic, Role: dcerpc.DsRoleStandaloneServer, Domain: "WORKGROUP"},
		{Level: dcerpc.DsRolePrimaryDomainInfoBasic, Role: dcerpc.DsRoleMemberServer, Flags: 1, Domain: "DOM",
			DNSDomain: "dom.example", Forest: "example", DomainGUID: [16]byte{1}},
		{Level: dcerpc.DsRoleUpgradeStatus, UpgradeState: 1, PreviousRole: 2},
		{Level: dcerpc.DsRoleOperationState, OperationState: 1},
	} {
		t.Run("response", func(t *testing.T) {
			got, err := dcerpc.ParseDsRoleResponse(dcerpc.EncodeDsRoleResponse(info, 0))
			if err != nil || !reflect.DeepEqual(got, info) {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
	// MS-DSSP 2.2.1: role, flags, three unique strings and the GUID.
	t.Run("wire", func(t *testing.T) {
		got := dcerpc.EncodeDsRoleResponse(&dcerpc.DsRoleInfo{Level: 1, Role: 2, Domain: "W"}, 0)
		want := []byte{4, 0, 2, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 'W', 0, 0, 0, 0, 0, 0, 0}
		if !bytes.Equal(got, want) {
			t.Fatalf("got\n%x\nwant\n%x", got, want)
		}
	})
	t.Run("error", func(t *testing.T) {
		_, err := dcerpc.ParseDsRoleResponse(dcerpc.EncodeDsRoleResponse(nil, 87))
		var fe *dcerpc.FaultError
		if !errors.As(err, &fe) || fe.Status != 87 {
			t.Fatal(err)
		}
	})
	t.Run("error after information", func(t *testing.T) {
		_, err := dcerpc.ParseDsRoleResponse(dcerpc.EncodeDsRoleResponse(&dcerpc.DsRoleInfo{Level: 3}, 5))
		var fe *dcerpc.FaultError
		if !errors.As(err, &fe) || fe.Status != 5 {
			t.Fatal(err)
		}
	})
	full := dcerpc.EncodeDsRoleResponse(&dcerpc.DsRoleInfo{Level: 1, Domain: "WORKGROUP"}, 0)
	for _, tc := range []struct {
		name string
		stub []byte
	}{
		{"null without error", ndr(0, 0)},
		{"empty", nil},
		{"unknown level", ndr(0x20000, 9)},
		{"truncated", full[:len(full)-8]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := dcerpc.ParseDsRoleResponse(tc.stub); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatal(err)
			}
		})
	}
}
