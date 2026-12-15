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

package client

import (
	"github.com/PlakarKorp/go-smb/internal/compress"
	"github.com/PlakarKorp/go-smb/smb2"
)

func decompress(frame []byte) ([]byte, error) { return compress.Decode(frame) }

// minCompress is the smallest WRITE worth compressing.
const minCompress = 4096

// compressWrite compresses a lone WRITE request past its fixed part when
// compression was negotiated, MS-SMB2 3.2.4.7.
func (c *conn) compressWrite(reqs []*request, payload []byte) []byte {
	if len(c.compression) == 0 || len(reqs) != 1 || reqs[0].cmd != smb2.Write || len(payload) < minCompress {
		return payload
	}
	if z := compress.Encode(payload, c.compression[0], smb2.HeaderSize+48, c.compChained); z != nil {
		return z
	}
	return payload
}
