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
	"context"
	"errors"
	"fmt"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
)

// reauthenticate runs the session setup again on an established session,
// MS-SMB2 3.2.4.2.3. Its keys, trees and opens are kept. seen is the value
// of s.reauths before the request that found the session expired: when it
// moved, another request did the work already.
func (s *Session) reauthenticate(ctx context.Context, seen uint64) error {
	s.reauthMu.Lock()
	defer s.reauthMu.Unlock()
	if s.reauths.Load() != seen {
		return nil
	}
	if err := s.setupAgain(ctx); err != nil {
		return fmt.Errorf("reauthentication: %w", err)
	}
	s.reauths.Add(1)
	return nil
}

func (s *Session) setupAgain(ctx context.Context) error {
	c := s.c
	mechs, err := s.auth.Mechs(c.serverName)
	if err != nil {
		return err
	}
	ini := &spnego.Initiator{Mechs: mechs}
	token, _, err := ini.Step(c.securityBlob)
	if err != nil {
		return err
	}
	for {
		req := &smb2.SessionSetupRequest{SecurityMode: uint8(c.securityMode), SecurityBuffer: token}
		if c.dialect >= smb2.SMB300 {
			req.Capabilities = smb2.CapDFS
		}
		ids, calls, _, err := c.send(ctx, []*request{{cmd: smb2.SessionSetup, body: req.Encode(), sess: s}})
		if err != nil {
			return err
		}
		r, err := c.wait(ctx, ids[0], calls[0], s)
		if err != nil {
			return err
		}
		if err := statusError(r, smb2.SessionSetup, []smb2.Status{smb2.StatusMoreProcessingRequired}); err != nil {
			return err
		}
		resp, err := smb2.DecodeSessionSetupResponse(r.msg)
		if err != nil {
			return err
		}
		done := r.hdr.Status == smb2.StatusSuccess
		if done {
			if err := s.verifySetup(r); err != nil {
				return err
			}
		}
		if !done || len(resp.SecurityBuffer) > 0 {
			if token, _, err = ini.Step(resp.SecurityBuffer); err != nil {
				return err
			}
		}
		if done {
			return nil
		}
	}
}

// verifySetup checks the signature of the final response, which the read
// loop leaves to session setup. An encrypted one carries none.
func (s *Session) verifySetup(r *response) error {
	if s.signer == nil || s.encryptAll {
		return nil
	}
	if r.hdr.Flags&smb2.FlagSigned != 0 {
		return s.signer.Verify(r.msg)
	}
	if s.signRequired {
		return errors.New("final response is not signed")
	}
	return nil
}
