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
	"encoding/binary"
	"errors"
	"reflect"
	"testing"
	"unicode/utf16"

	"github.com/PlakarKorp/go-smb/dcerpc"
)

var le = binary.LittleEndian

// ndr builds NDR20 stubs by hand so decoders can be fed what a peer other
// than our own encoder may send: a uint32 is one word, a string a
// conformant varying NUL-terminated UTF-16 string.
func ndr(parts ...any) []byte {
	var b []byte
	for _, p := range parts {
		switch v := p.(type) {
		case int:
			b = le.AppendUint32(b, uint32(v))
		case uint32:
			b = le.AppendUint32(b, v)
		case string:
			u := append(utf16.Encode([]rune(v)), 0)
			b = le.AppendUint32(b, uint32(len(u)))
			b = le.AppendUint32(b, 0)
			b = le.AppendUint32(b, uint32(len(u)))
			for _, c := range u {
				b = le.AppendUint16(b, c)
			}
			for len(b)%4 != 0 {
				b = append(b, 0)
			}
		}
	}
	return b
}

func TestBind(t *testing.T) {
	bd := dcerpc.Bind{CallID: 7, ContextID: 1, Abstract: dcerpc.SRVSVC, Transfer: []dcerpc.SyntaxID{dcerpc.NDR20, dcerpc.NDR64}}
	pdu := bd.Encode(dcerpc.PTypeBind)
	// C706 12.6.3.1 common header, then 12.6.4.3; UUIDs with their first
	// three fields little-endian.
	want := []byte{5, 0, 11, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0,
		0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 2, 0,
		0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0,
		0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0}
	le.PutUint16(want[8:], uint16(len(pdu)))
	if !bytes.Equal(pdu[:len(want)], want) || len(pdu) != len(want)+20 {
		t.Fatalf("bind =\n%x\nwant prefix\n%x", pdu, want)
	}
	if dcerpc.FragLength(pdu) != len(pdu) {
		t.Fatalf("FragLength = %d", dcerpc.FragLength(pdu))
	}
	h, body, err := dcerpc.ParseHeader(append(pdu, "trailing"...))
	if err != nil || h != (dcerpc.Header{Type: dcerpc.PTypeBind, Flags: dcerpc.FlagFirstFrag | dcerpc.FlagLastFrag, CallID: 7}) || len(body) != len(pdu)-16 {
		t.Fatalf("header %+v, %d body bytes, %v", h, len(body), err)
	}
	assoc, ctxs, err := dcerpc.ParseBind(body)
	wantCtx := []dcerpc.BindContext{{ID: 1, Abstract: dcerpc.SRVSVC, Transfer: bd.Transfer}}
	if err != nil || assoc != 0 || !reflect.DeepEqual(ctxs, wantCtx) {
		t.Fatalf("got %d %+v %v", assoc, ctxs, err)
	}
	for name, b := range map[string][]byte{
		"Short":              body[:11],
		"ContextTruncated":   body[:12+23],
		"TransferTruncated":  body[:len(body)-1],
		"TransferTruncated2": body[:12+24+19],
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := dcerpc.ParseBind(b); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestParseHeaderRejects(t *testing.T) {
	good := dcerpc.EncodeRequest(1, 0, 0, nil)
	mod := func(i int, v byte) []byte {
		b := bytes.Clone(good)
		b[i] = v
		return b
	}
	for name, b := range map[string][]byte{
		"Short":              good[:15],
		"Version4":           mod(0, 4),
		"BigEndianDrep":      mod(4, 0x00),
		"FragBelowHeader":    mod(8, 15),
		"FragPastBuffer":     mod(8, 200),
		"FragPastBufferHi":   mod(9, 1),
		"EmptyButLongEnough": make([]byte, 16),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := dcerpc.ParseHeader(b); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if dcerpc.FragLength(good[:9]) != 0 {
		t.Fatal("FragLength guessed from 9 bytes")
	}
}

func TestBindAck(t *testing.T) {
	results := []dcerpc.BindResult{
		{Result: 0, Transfer: dcerpc.NDR20},
		{Result: 2, Reason: 2},
		{Result: 3, Reason: 3, Transfer: dcerpc.SyntaxID{UUID: dcerpc.BindTimeFeatures, Version: 1}},
	}
	for _, tt := range []struct {
		name    string
		port    string
		resultP int // offset of n_results in the PDU, 4-aligned per C706 12.6.4.4
	}{
		{"Port", `\PIPE\srvsvc`, 40},
		{"NoPort", "", 28},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pdu := dcerpc.EncodeBindAck(dcerpc.PTypeBindAck, 9, 0x1234, tt.port, results)
			if pdu[2] != dcerpc.PTypeBindAck || le.Uint32(pdu[20:]) != 0x1234 || pdu[tt.resultP] != 3 {
				t.Fatalf("bind_ack = %x", pdu)
			}
			if tt.port != "" && (int(le.Uint16(pdu[24:])) != len(tt.port)+1 || string(pdu[26:26+len(tt.port)]) != tt.port) {
				t.Fatalf("sec_addr = %x", pdu[24:40])
			}
			_, body, err := dcerpc.ParseHeader(pdu)
			if err != nil {
				t.Fatal(err)
			}
			got, err := dcerpc.ParseBindAck(body)
			if err != nil || !reflect.DeepEqual(got, results) {
				t.Fatalf("got %+v %v", got, err)
			}
			for name, b := range map[string][]byte{
				"Short":            body[:9],
				"NoResultList":     body[:tt.resultP-16+3],
				"ResultsTruncated": body[:len(body)-1],
			} {
				t.Run(name, func(t *testing.T) {
					if _, err := dcerpc.ParseBindAck(b); !errors.Is(err, dcerpc.ErrMalformed) {
						t.Fatalf("err = %v", err)
					}
				})
			}
		})
	}
}

func TestRequest(t *testing.T) {
	pdu := dcerpc.EncodeRequest(3, 1, dcerpc.OpNetrShareEnum, []byte("stub"))
	// C706 12.6.4.9: alloc_hint, p_cont_id, opnum.
	if pdu[2] != dcerpc.PTypeRequest || le.Uint16(pdu[8:]) != 28 || le.Uint32(pdu[16:]) != 4 || le.Uint16(pdu[20:]) != 1 || le.Uint16(pdu[22:]) != 15 {
		t.Fatalf("request = %x", pdu)
	}
	_, body, _ := dcerpc.ParseHeader(pdu)
	ctx, op, stub, err := dcerpc.ParseRequest(body)
	if err != nil || ctx != 1 || op != dcerpc.OpNetrShareEnum || string(stub) != "stub" {
		t.Fatalf("got %d %d %q %v", ctx, op, stub, err)
	}
	if _, _, _, err := dcerpc.ParseRequest(body[:7]); !errors.Is(err, dcerpc.ErrMalformed) {
		t.Fatalf("err = %v", err)
	}
}

func TestResponse(t *testing.T) {
	stub := bytes.Repeat([]byte{0xab}, 50)
	for _, tt := range []struct {
		name    string
		stub    []byte
		maxFrag int
		frags   []int // stub bytes per fragment
	}{
		{"Fragmented", stub, 24 + 20, []int{20, 20, 10}},
		{"Exact", stub[:20], 24 + 20, []int{20}},
		{"Single", stub, 4280, []int{50}},
		{"Empty", nil, 4280, []int{0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pdus := dcerpc.EncodeResponse(5, 2, tt.stub, tt.maxFrag)
			if len(pdus) != len(tt.frags) {
				t.Fatalf("%d fragments", len(pdus))
			}
			var got []byte
			for i, pdu := range pdus {
				h, body, err := dcerpc.ParseHeader(pdu)
				if err != nil {
					t.Fatal(err)
				}
				var flags uint8
				if i == 0 {
					flags |= dcerpc.FlagFirstFrag
				}
				if i == len(pdus)-1 {
					flags |= dcerpc.FlagLastFrag
				}
				if h.Type != dcerpc.PTypeResponse || h.Flags != flags || h.CallID != 5 || le.Uint16(body[4:]) != 2 {
					t.Fatalf("fragment %d header %+v", i, h)
				}
				s, err := dcerpc.ParseResponse(body)
				if err != nil || len(s) != tt.frags[i] {
					t.Fatalf("fragment %d: %d bytes, %v", i, len(s), err)
				}
				got = append(got, s...)
			}
			if !bytes.Equal(got, tt.stub) {
				t.Fatal("reassembled stub differs")
			}
		})
	}
	if _, err := dcerpc.ParseResponse(make([]byte, 7)); !errors.Is(err, dcerpc.ErrMalformed) {
		t.Fatalf("err = %v", err)
	}
}

func TestFault(t *testing.T) {
	pdu := dcerpc.EncodeFault(4, 1, dcerpc.FaultOpRangeError)
	// C706 12.6.4.7: 32 bytes, status at 24.
	if len(pdu) != 32 || pdu[2] != dcerpc.PTypeFault || le.Uint16(pdu[8:]) != 32 || le.Uint16(pdu[20:]) != 1 || le.Uint32(pdu[24:]) != 0x1c010002 {
		t.Fatalf("fault = %x", pdu)
	}
	if got := (&dcerpc.FaultError{Status: 0x1c010003}).Error(); got != "dcerpc: fault 0x1c010003" {
		t.Fatalf("Error() = %q", got)
	}
	if got := (&dcerpc.FaultError{Status: 0xABCDEF01}).Error(); got != "dcerpc: fault 0xabcdef01" {
		t.Fatalf("Error() = %q", got)
	}
}

func TestFaultStatuses(t *testing.T) {
	// C706 appendix E / MS-RPCE 2.2.2.10 nca_* values.
	for _, tt := range []struct {
		name      string
		got, want uint32
	}{
		{"OpRangeError", dcerpc.FaultOpRangeError, 0x1c010002},
		{"UnkIf", dcerpc.FaultUnkIf, 0x1c010003},
		{"AccessDenied", dcerpc.FaultAccessDenied, 0x00000005},
		{"ProtoError", dcerpc.FaultProtoError, 0x1c01000b},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Fatalf("%s is 0x%08x, want 0x%08x", tt.name, tt.got, tt.want)
			}
		})
	}
}

func TestParseUUID(t *testing.T) {
	lower := dcerpc.ParseUUID("4b324fc8-1670-01d3-1278-5a47bf6ee188")
	upper := dcerpc.ParseUUID("4B324FC8-1670-01D3-1278-5A47BF6EE188")
	want := dcerpc.UUID{0x4b, 0x32, 0x4f, 0xc8, 0x16, 0x70, 0x01, 0xd3, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88}
	if lower != want || upper != want || dcerpc.SRVSVC.UUID != want {
		t.Fatalf("got %x %x", lower, upper)
	}
}

func TestShareEnum(t *testing.T) {
	t.Run("Request", func(t *testing.T) {
		stub := dcerpc.EncodeShareEnumRequest(`\\srv`)
		// MS-SRVS 3.1.4.8: ServerName, then SHARE_ENUM_STRUCT level 1.
		want := ndr(0x20004, `\\srv`, 1, 1, 0x20008, 0, 0, -1, 0x2000c, 0)
		if !bytes.Equal(stub, want) {
			t.Fatalf("stub =\n%x\nwant\n%x", stub, want)
		}
		if lvl, err := dcerpc.ParseShareEnumRequest(stub); err != nil || lvl != 1 {
			t.Fatalf("got %d %v", lvl, err)
		}
		if lvl, err := dcerpc.ParseShareEnumRequest(ndr(0, 0, 0)); err != nil || lvl != 0 {
			t.Fatalf("null server: got %d %v", lvl, err)
		}
		if _, err := dcerpc.ParseShareEnumRequest(stub[:len(stub)-36]); !errors.Is(err, dcerpc.ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	shares := []dcerpc.ShareInfo{
		{Name: "IPC$", Type: dcerpc.STypeIPC | dcerpc.STypeSpecial, Comment: "IPC Service"},
		{Name: "data", Type: dcerpc.STypeDisktree},
	}
	t.Run("Response", func(t *testing.T) {
		stub := dcerpc.EncodeShareEnumResponse(1, shares)
		want := ndr(1, 1, 0x20004, 2, 0x20008, 2,
			0x2000c, uint32(0x80000003), 0x20010, 0x20014, 0, 0x20018,
			"IPC$", "IPC Service", "data", "",
			2, 0x2001c, 0, 0)
		if !bytes.Equal(stub, want) {
			t.Fatalf("stub =\n%x\nwant\n%x", stub, want)
		}
		got, err := dcerpc.ParseShareEnumResponse(stub)
		if err != nil || !reflect.DeepEqual(got, shares) {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("Level0", func(t *testing.T) {
		stub := dcerpc.EncodeShareEnumResponse(0, shares)
		if !bytes.Equal(stub, ndr(0, 0, 0x20004, 2, 0x20008, 2, 0x2000c, 0x20010, "IPC$", "data", 2, 0x20014, 0, 0)) {
			t.Fatalf("stub = %x", stub)
		}
		if got, err := dcerpc.ParseShareEnumResponse(stub); err != nil || got != nil {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("Empty", func(t *testing.T) {
		got, err := dcerpc.ParseShareEnumResponse(dcerpc.EncodeShareEnumResponse(1, nil))
		if err != nil || got != nil {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("NullContainer", func(t *testing.T) {
		if got, err := dcerpc.ParseShareEnumResponse(ndr(1, 1, 0)); err != nil || got != nil {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("NullPointers", func(t *testing.T) {
		got, err := dcerpc.ParseShareEnumResponse(ndr(1, 1, 4, 1, 8, 1, 0, 0, 0, 1, 0, 0))
		if err != nil || !reflect.DeepEqual(got, []dcerpc.ShareInfo{{}}) {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("WERROR", func(t *testing.T) {
		var fe *dcerpc.FaultError
		if _, err := dcerpc.ParseShareEnumResponse(ndr(1, 1, 4, 1, 8, 1, 0, 0, 0, 1, 0, 5)); !errors.As(err, &fe) || fe.Status != 5 {
			t.Fatalf("err = %v", err)
		}
	})
	for name, stub := range map[string][]byte{
		"CountMismatch": ndr(1, 1, 4, 2, 8, 1, 0, 0, 0, 0, 0, 0),
		"CountTooLarge": ndr(1, 1, 4, 1000, 8, 1000),
		"CountHuge":     ndr(1, 1, 4, uint32(1<<31), 8, uint32(1<<31)),
		"NameHuge":      ndr(1, 1, 4, 1, 8, 1, 12, 0, 0, uint32(1<<31), 0, uint32(1<<31), 0),
		"Truncated":     dcerpc.EncodeShareEnumResponse(1, shares)[:60],
		"Empty":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := dcerpc.ParseShareEnumResponse(stub); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestShareGetInfo(t *testing.T) {
	t.Run("Request", func(t *testing.T) {
		stub := dcerpc.EncodeShareGetInfoRequest(`\\srv`, "data", 1)
		if !bytes.Equal(stub, ndr(0x20004, `\\srv`, "data", 1)) {
			t.Fatalf("stub = %x", stub)
		}
		name, lvl, err := dcerpc.ParseShareGetInfoRequest(stub)
		if err != nil || name != "data" || lvl != 1 {
			t.Fatalf("got %q %d %v", name, lvl, err)
		}
		if name, _, err := dcerpc.ParseShareGetInfoRequest(ndr(0, "x", 0)); err != nil || name != "x" {
			t.Fatalf("null server: got %q %v", name, err)
		}
		if _, _, err := dcerpc.ParseShareGetInfoRequest(stub[:len(stub)-4]); !errors.Is(err, dcerpc.ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	s := &dcerpc.ShareInfo{Name: "data", Type: dcerpc.STypeDisktree, Comment: "files"}
	t.Run("Level1", func(t *testing.T) {
		stub := dcerpc.EncodeShareGetInfoResponse(1, s, 0)
		// MS-SRVS 3.1.4.10: union discriminant, pointer, SHARE_INFO_1.
		if !bytes.Equal(stub, ndr(1, 0x20004, 0x20008, 0, 0x2000c, "data", "files", 0)) {
			t.Fatalf("stub = %x", stub)
		}
		got, err := dcerpc.ParseShareGetInfoResponse(stub)
		if err != nil || *got != *s {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("Level0", func(t *testing.T) {
		stub := dcerpc.EncodeShareGetInfoResponse(0, s, 0)
		if !bytes.Equal(stub, ndr(0, 0x20004, 0x20008, "data", 0)) {
			t.Fatalf("stub = %x", stub)
		}
		got, err := dcerpc.ParseShareGetInfoResponse(stub)
		if err != nil || *got != (dcerpc.ShareInfo{Name: "data"}) {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	t.Run("NullNames", func(t *testing.T) {
		got, err := dcerpc.ParseShareGetInfoResponse(ndr(1, 4, 0, 3, 0, 0))
		if err != nil || *got != (dcerpc.ShareInfo{Type: 3}) {
			t.Fatalf("got %+v %v", got, err)
		}
	})
	var fe *dcerpc.FaultError
	for name, stub := range map[string][]byte{
		"EmptyUnion":  dcerpc.EncodeShareGetInfoResponse(1, nil, 2310),
		"TrailingErr": ndr(1, 4, 0, 3, 0, 2310),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := dcerpc.ParseShareGetInfoResponse(stub); !errors.As(err, &fe) || fe.Status != 2310 {
				t.Fatalf("err = %v", err)
			}
		})
	}
	for name, stub := range map[string][]byte{
		"EmptyUnionNoError": dcerpc.EncodeShareGetInfoResponse(1, nil, 0),
		"Truncated":         dcerpc.EncodeShareGetInfoResponse(1, s, 0)[:30],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := dcerpc.ParseShareGetInfoResponse(stub); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestServerGetInfo(t *testing.T) {
	if stub := dcerpc.EncodeServerGetInfoRequest(`\\srv`); !bytes.Equal(stub, ndr(0x20004, `\\srv`, 101)) {
		t.Fatalf("request = %x", stub)
	}
	si := &dcerpc.ServerInfo{PlatformID: 500, Name: "SRV", VersionMajor: 10, VersionMinor: 0, Type: 0x9003, Comment: "plakar"}
	stub := dcerpc.EncodeServerGetInfoResponse(si)
	// MS-SRVS 2.2.4.41 SERVER_INFO_101.
	if !bytes.Equal(stub, ndr(101, 0x20004, 500, 0x20008, 10, 0, 0x9003, 0x2000c, "SRV", "plakar", 0)) {
		t.Fatalf("response = %x", stub)
	}
	got, err := dcerpc.ParseServerGetInfoResponse(stub)
	if err != nil || *got != *si {
		t.Fatalf("got %+v %v", got, err)
	}
	if got, err := dcerpc.ParseServerGetInfoResponse(ndr(101, 4, 500, 0, 10, 0, 1, 0, 0)); err != nil || *got != (dcerpc.ServerInfo{PlatformID: 500, VersionMajor: 10, Type: 1}) {
		t.Fatalf("null names: got %+v %v", got, err)
	}
	var fe *dcerpc.FaultError
	if _, err := dcerpc.ParseServerGetInfoResponse(ndr(101, 4, 500, 0, 10, 0, 1, 0, 5)); !errors.As(err, &fe) || fe.Status != 5 {
		t.Fatalf("err = %v", err)
	}
	for name, stub := range map[string][]byte{
		"NullInfo":  ndr(101, 0, 5),
		"Truncated": stub[:len(stub)-6],
		"BadString": ndr(101, 4, 500, 4, 10, 0, 1, 0, 1, 0, 2),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := dcerpc.ParseServerGetInfoResponse(stub); !errors.Is(err, dcerpc.ErrMalformed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
