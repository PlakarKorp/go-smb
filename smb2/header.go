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

package smb2

// HeaderSize is the size of the SMB2 packet header.
const HeaderSize = 64

// ProtocolID is the magic that starts an SMB2 header.
var ProtocolID = [4]byte{0xfe, 'S', 'M', 'B'}

// Header is the SMB2 packet header, MS-SMB2 2.2.1. AsyncID is used when
// FlagAsyncCommand is set, TreeID otherwise.
type Header struct {
	CreditCharge uint16
	Status       Status // ChannelSequence in requests from 3.x clients.
	Command      Command
	Credits      uint16 // CreditRequest or CreditResponse.
	Flags        uint32
	NextCommand  uint32
	MessageID    uint64
	AsyncID      uint64
	TreeID       uint32
	SessionID    uint64
	Signature    [16]byte
}

// IsAsync reports whether the header carries an AsyncID.
func (h *Header) IsAsync() bool { return h.Flags&FlagAsyncCommand != 0 }

// IsResponse reports whether the header is a server response.
func (h *Header) IsResponse() bool { return h.Flags&FlagServerToRedir != 0 }

// Append appends the encoded header to b.
func (h *Header) Append(b []byte) []byte {
	b = append(b, ProtocolID[:]...)
	b = le.AppendUint16(b, HeaderSize)
	b = le.AppendUint16(b, h.CreditCharge)
	b = le.AppendUint32(b, uint32(h.Status))
	b = le.AppendUint16(b, uint16(h.Command))
	b = le.AppendUint16(b, h.Credits)
	b = le.AppendUint32(b, h.Flags)
	b = le.AppendUint32(b, h.NextCommand)
	b = le.AppendUint64(b, h.MessageID)
	if h.IsAsync() {
		b = le.AppendUint64(b, h.AsyncID)
	} else {
		b = le.AppendUint32(b, 0)
		b = le.AppendUint32(b, h.TreeID)
	}
	b = le.AppendUint64(b, h.SessionID)
	return append(b, h.Signature[:]...)
}

// DecodeHeader decodes the header at the start of msg.
func DecodeHeader(msg []byte) (*Header, error) {
	d := &decoder{b: msg}
	if [4]byte(d.take(4)) != ProtocolID || d.u16() != HeaderSize {
		return nil, ErrMalformed
	}
	h := &Header{}
	h.CreditCharge = d.u16()
	h.Status = Status(d.u32())
	h.Command = Command(d.u16())
	h.Credits = d.u16()
	h.Flags = d.u32()
	h.NextCommand = d.u32()
	h.MessageID = d.u64()
	if h.IsAsync() {
		h.AsyncID = d.u64()
	} else {
		d.skip(4)
		h.TreeID = d.u32()
	}
	h.SessionID = d.u64()
	copy(h.Signature[:], d.take(16))
	return h, d.err()
}

// SplitCompound splits a decrypted, decompressed transport payload into its
// compounded messages. Every message but the last is 8-byte aligned.
func SplitCompound(payload []byte) ([][]byte, error) {
	var msgs [][]byte
	for {
		if len(payload) < HeaderSize {
			return nil, ErrMalformed
		}
		next := int(le.Uint32(payload[20:24]))
		if next == 0 {
			return append(msgs, payload), nil
		}
		if next < HeaderSize || next%8 != 0 || next > len(payload) {
			return nil, ErrMalformed
		}
		msgs = append(msgs, payload[:next])
		payload = payload[next:]
	}
}

// Compound joins messages into one compounded payload, padding each but the
// last to 8 bytes and setting its NextCommand. The messages are modified in
// place before padding; signatures must be computed after this.
func Compound(msgs [][]byte) []byte {
	var out []byte
	for i, m := range msgs {
		if i < len(msgs)-1 {
			m = appendPad(m, 8)
			le.PutUint32(m[20:24], uint32(len(m)))
		}
		out = append(out, m...)
	}
	return out
}
