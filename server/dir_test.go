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

package server_test

import (
	"errors"
	"io/fs"
	"sort"
	"strings"
	"testing"

	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
)

func (c *client) queryDir(fid smb2.FileID, class, flags uint8, pattern string, max uint32) (smb2.Status, []string) {
	c.t.Helper()
	h, resp := c.call(smb2.QueryDirectory, (&smb2.QueryDirectoryRequest{FileInformationClass: class, Flags: flags,
		FileID: fid, FileName: pattern, OutputBufferLength: max}).Encode())
	if h.Status != 0 {
		return h.Status, nil
	}
	br, err := smb2.DecodeBufferResponse(resp)
	if err != nil {
		c.t.Fatal(err)
	}
	entries, err := smb2.DecodeDirEntries(class, br.Buffer)
	if err != nil {
		c.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
	}
	sort.Strings(names)
	return 0, names
}

func TestQueryDirectory(t *testing.T) {
	m := memfs.New()
	for _, n := range []string{"a.txt", "b.TXT", "c.doc", "noext", "two.dots.txt"} {
		seed(t, m, n, "x")
	}
	if err := m.Mkdir("sub", 0o777); err != nil {
		t.Fatal(err)
	}
	seed(t, m, "sub/inner", "x")
	if err := m.Symlink("a.txt", "lnk"); err != nil {
		t.Fatal(err)
	}
	efs := &errFS{FS: m, fail: map[string]error{}}
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = efs })
	c := connect(t, addr)
	root := c.mustOpen(dirReq(""))
	sub := c.mustOpen(dirReq("sub"))
	file := c.mustOpen(createReq("a.txt"))
	noList := c.mustOpen(modReq("sub", func(r *smb2.CreateRequest) {
		r.DesiredAccess, r.CreateOptions = smb2.FileReadAttributes, smb2.FileDirectoryFile
	}))
	const all = smb2.FileIdBothDirectoryInformation
	tests := []struct {
		name    string
		fid     smb2.FileID
		class   uint8
		flags   uint8
		pattern string
		max     uint32
		fail    string
		status  smb2.Status
		names   string
	}{
		{name: "not a directory", fid: file, class: all, max: 4096, status: smb2.StatusInvalidParameter},
		{name: "no list access", fid: noList, class: all, max: 4096, status: smb2.StatusAccessDenied},
		{name: "bad class", fid: root, class: 99, max: 4096, status: smb2.StatusInvalidInfoClass},
		{name: "charge too small", fid: root, class: all, max: 1 << 20, status: smb2.StatusInvalidParameter},
		{name: "no match", fid: root, class: all, flags: smb2.RestartScans, pattern: "zzz*", max: 4096, status: smb2.StatusNoSuchFile},
		{name: "exhausted", fid: root, class: all, max: 4096, status: smb2.StatusNoMoreFiles},
		{name: "star", fid: root, class: smb2.FileNamesInformation, flags: smb2.RestartScans, pattern: "*", max: 4096,
			names: ". .. a.txt b.TXT c.doc lnk noext sub two.dots.txt"},
		{name: "question marks", fid: root, class: smb2.FileDirectoryInformation, flags: smb2.RestartScans, pattern: "?.txt", max: 4096,
			names: "a.txt b.TXT"},
		{name: "dos star", fid: root, class: smb2.FileFullDirectoryInformation, flags: smb2.RestartScans, pattern: "<.txt", max: 4096,
			names: "a.txt b.TXT two.dots.txt"},
		{name: "dos question mark", fid: root, class: smb2.FileBothDirectoryInformation, flags: smb2.RestartScans, pattern: "noext>>", max: 4096,
			names: "noext"},
		{name: "dos dot", fid: root, class: smb2.FileIdFullDirectoryInformation, flags: smb2.RestartScans, pattern: `noext"`, max: 4096,
			names: "noext"},
		{name: "dos dot before extension", fid: root, class: all, flags: smb2.RestartScans, pattern: `c"doc`, max: 4096, names: "c.doc"},
		{name: "literal mismatch", fid: root, class: all, flags: smb2.RestartScans, pattern: "a.txx", max: 4096, status: smb2.StatusNoSuchFile},
		{name: "single entry", fid: root, class: all, flags: smb2.RestartScans | smb2.ReturnSingleEntry, max: 4096, names: "."},
		{name: "buffer too small", fid: sub, class: all, flags: smb2.Reopen, max: 8, status: smb2.StatusInfoLengthMismatch},
		{name: "subdirectory", fid: sub, class: all, flags: smb2.RestartScans, max: 4096, names: ". .. inner"},
		{name: "readdir fails", fid: sub, class: all, flags: smb2.RestartScans, max: 4096, fail: "readdir", status: smb2.StatusAccessDenied},
		{name: "stat fails", fid: sub, class: all, flags: smb2.RestartScans, max: 4096, fail: "stat:sub", status: smb2.StatusAccessDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.fail != "" {
				defer efs.set(tt.fail, fs.ErrPermission)()
			}
			st, names := c.queryDir(tt.fid, tt.class, tt.flags, tt.pattern, tt.max)
			want(t, st, tt.status)
			if got := strings.Join(names, " "); got != tt.names {
				t.Fatalf("names %q, want %q", got, tt.names)
			}
		})
	}
	t.Run("malformed", func(t *testing.T) {
		want(t, c.status(smb2.QueryDirectory, []byte{33, 0}), smb2.StatusInvalidParameter)
	})
	t.Run("unknown", func(t *testing.T) {
		st, _ := c.queryDir(smb2.FileID{4}, all, 0, "", 100)
		want(t, st, smb2.StatusFileClosed)
	})
	t.Run("removed during a listing", func(t *testing.T) {
		st, names := c.queryDir(root, all, smb2.RestartScans|smb2.ReturnSingleEntry, "", 4096)
		want(t, st, 0)
		if len(names) != 1 || names[0] != "." {
			t.Fatalf("first entry %v", names)
		}
		for _, n := range []string{"b.TXT", "c.doc"} {
			if err := m.Remove(n); err != nil {
				t.Fatal(err)
			}
		}
		st, names = c.queryDir(root, all, 0, "", 4096)
		want(t, st, 0)
		if got := strings.Join(names, " "); got != ".. a.txt lnk noext sub two.dots.txt" {
			t.Fatalf("names %q", got)
		}
	})
}

func (c *client) startNotify(fid smb2.FileID, filter uint32, tree bool, max uint32) uint64 {
	c.t.Helper()
	var flags uint16
	if tree {
		flags = smb2.WatchTree
	}
	msg := c.build(smb2.ChangeNotify, (&smb2.ChangeNotifyRequest{Flags: flags, OutputBufferLength: max, FileID: fid,
		CompletionFilter: filter}).Encode())
	c.write(msg)
	return hdr(c.t, msg).MessageID
}

// notifyEvents returns the final CHANGE_NOTIFY response to id as
// "action:name" strings.
func (c *client) notifyEvents(id uint64) (smb2.Status, []string) {
	c.t.Helper()
	h, resp := c.recv(id)
	if h.Status != 0 {
		return h.Status, nil
	}
	br, err := smb2.DecodeBufferResponse(resp)
	if err != nil {
		c.t.Fatal(err)
	}
	evs, err := smb2.DecodeNotify(br.Buffer)
	if err != nil {
		c.t.Fatal(err)
	}
	var out []string
	for _, e := range evs {
		out = append(out, string(rune('0'+e.Action))+":"+e.Name)
	}
	return 0, out
}

const allChanges = 0xfff

func TestChangeNotify(t *testing.T) {
	_, addr := newServer(t, nil)
	t.Run("rejected", func(t *testing.T) {
		c := connect(t, addr)
		file := c.mustOpen(createReq("f"))
		noList := c.mustOpen(modReq("", func(r *smb2.CreateRequest) {
			r.DesiredAccess, r.CreateOptions = smb2.FileReadAttributes, smb2.FileDirectoryFile
		}))
		tests := []struct {
			name   string
			body   []byte
			status smb2.Status
		}{
			{"malformed", []byte{32, 0}, smb2.StatusInvalidParameter},
			{"unknown", (&smb2.ChangeNotifyRequest{FileID: smb2.FileID{5}, CompletionFilter: 1}).Encode(), smb2.StatusFileClosed},
			{"not a directory", (&smb2.ChangeNotifyRequest{FileID: file, CompletionFilter: 1}).Encode(), smb2.StatusInvalidParameter},
			{"no list access", (&smb2.ChangeNotifyRequest{FileID: noList, CompletionFilter: 1}).Encode(), smb2.StatusAccessDenied},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) { want(t, c.status(smb2.ChangeNotify, tt.body), tt.status) })
		}
	})
	t.Run("events", func(t *testing.T) {
		c := connect(t, addr)
		watcher := connect(t, addr)
		// Without delete access: a parent open for delete refuses renames.
		root := watcher.mustOpen(modReq("", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile, smb2.GenericRead
		}))
		sub := c.mustOpen(dirReq("sub"))
		want(t, c.closeFile(sub), 0)
		steps := []struct {
			name   string
			filter uint32
			tree   bool
			max    uint32
			act    func()
			status smb2.Status
			events string
		}{
			{"file added", allChanges, false, 4096, func() { c.mustOpen(createReq("new")) }, 0, "1:new"},
			{"stream added", allChanges, false, 4096, func() { c.mustOpen(createReq("new:s")) }, 0, "6:new"},
			{"file modified", smb2.FileNotifyChangeLastWrite, false, 4096, func() {
				want(t, c.writeAt(c.mustOpen(createReq("new")), 0, []byte("x")), 0)
			}, 0, "3:new"},
			{"stream modified", smb2.FileNotifyChangeStreamWrite, false, 4096, func() {
				want(t, c.writeAt(c.mustOpen(createReq("new:s")), 0, []byte("x")), 0)
			}, 0, "8:new"},
			{"subtree", allChanges, true, 4096, func() { c.mustOpen(createReq(`sub\deep`)) }, 0, `1:sub\deep`},
			{"output buffer too small", allChanges, false, 4, func() { want(t, c.closeFile(c.mustOpen(createReq("other"))), 0) }, smb2.StatusNotifyEnumDir, ""},
			{"renamed", smb2.FileNotifyChangeFileName, false, 4096, func() {
				f := c.mustOpen(createReq("other"))
				want(t, c.setInfo(f, smb2.InfoFile, smb2.FileRenameInformation, (&smb2.FileRenameInfo{FileName: "renamed"}).Encode()), 0)
				want(t, c.closeFile(f), 0)
			}, 0, "4:other 5:renamed"},
			{"removed", smb2.FileNotifyChangeFileName, false, 4096, func() {
				f := c.mustOpen(modReq("renamed", func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileDeleteOnClose }))
				want(t, c.closeFile(f), 0)
			}, 0, "2:renamed"},
		}
		for _, s := range steps {
			t.Run(s.name, func(t *testing.T) {
				id := watcher.startNotify(root, s.filter, s.tree, s.max)
				watcher.lastAsync = watcher.interim(id)
				s.act()
				st, evs := watcher.notifyEvents(id)
				want(t, st, s.status)
				if got := strings.Join(evs, " "); got != s.events {
					t.Fatalf("events %q, want %q", got, s.events)
				}
			})
		}
	})
	t.Run("buffered and overflow", func(t *testing.T) {
		c := connect(t, addr)
		dir := c.mustOpen(dirReq("buf"))
		id := c.startNotify(dir, smb2.FileNotifyChangeFileName, false, 4096)
		c.lastAsync = c.interim(id)
		c.mustOpen(createReq(`buf\one`))
		_, evs := c.notifyEvents(id)
		if len(evs) != 1 {
			t.Fatalf("events %v", evs)
		}
		c.mustOpen(createReq(`buf\two`))
		c.mustOpen(createReq(`buf\three`))
		st, evs := c.notifyEvents(c.startNotify(dir, smb2.FileNotifyChangeFileName, false, 4096))
		want(t, st, 0)
		if len(evs) != 2 {
			t.Fatalf("buffered events %v", evs)
		}
		for i := range 300 {
			c.mustOpen(createReq(`buf\n` + string(rune('a'+i%26)) + string(rune('a'+i/26))))
		}
		st, _ = c.notifyEvents(c.startNotify(dir, smb2.FileNotifyChangeFileName, false, 4096))
		want(t, st, smb2.StatusNotifyEnumDir)
		c.mustOpen(createReq(`buf\sub2`))
		c.mustOpen(dirReq(`buf\d2`))
		st, evs = c.notifyEvents(c.startNotify(dir, smb2.FileNotifyChangeDirName, false, 4096))
		want(t, st, 0)
		if len(evs) != 1 {
			t.Fatalf("dir events %v", evs)
		}
	})
	t.Run("first request sizes the watch", func(t *testing.T) {
		c := connect(t, addr)
		dir := c.mustOpen(dirReq("small"))
		want(t, c.status(smb2.ChangeNotify, (&smb2.ChangeNotifyRequest{OutputBufferLength: 8<<20 + 1, FileID: dir,
			CompletionFilter: smb2.FileNotifyChangeFileName}).Encode()), smb2.StatusInvalidParameter)
		id := c.startNotify(dir, smb2.FileNotifyChangeFileName, false, 1)
		c.lastAsync = c.interim(id)
		c.mustOpen(createReq(`small\one`))
		st, _ := c.notifyEvents(id)
		want(t, st, smb2.StatusNotifyEnumDir)
		id = c.startNotify(dir, smb2.FileNotifyChangeFileName, false, 4096)
		c.lastAsync = c.interim(id)
		c.mustOpen(createReq(`small\two`))
		st, _ = c.notifyEvents(id)
		want(t, st, smb2.StatusNotifyEnumDir)
	})
	t.Run("directory deleted", func(t *testing.T) {
		c := connect(t, addr)
		dir := c.mustOpen(dirReq("gone"))
		id := c.startNotify(dir, smb2.FileNotifyChangeFileName, false, 4096)
		c.lastAsync = c.interim(id)
		del := c.mustOpen(modReq("gone", func(r *smb2.CreateRequest) {
			r.CreateOptions, r.DesiredAccess = smb2.FileDirectoryFile|smb2.FileDeleteOnClose, smb2.GenericRead|smb2.Delete
		}))
		want(t, c.closeFile(del), 0)
		st, _ := c.notifyEvents(id)
		want(t, st, smb2.StatusDeletePending)
		st, _ = c.notifyEvents(c.startNotify(dir, smb2.FileNotifyChangeFileName, false, 4096))
		want(t, st, smb2.StatusDeletePending)
	})
	t.Run("cancelled", func(t *testing.T) {
		c := connect(t, addr)
		dir := c.mustOpen(dirReq(""))
		id := c.startNotify(dir, allChanges, false, 4096)
		c.lastAsync = c.interim(id)
		c.write(c.build(smb2.Cancel, smb2.EncodeEmpty(), func(h *smb2.Header) {
			h.Flags, h.AsyncID, h.MessageID, h.CreditCharge = smb2.FlagAsyncCommand, c.lastAsync, id, 0
		}))
		st, _ := c.notifyEvents(id)
		want(t, st, smb2.StatusCancelled)
	})
	t.Run("handle closed", func(t *testing.T) {
		c := connect(t, addr)
		dir := c.mustOpen(dirReq(""))
		id := c.startNotify(dir, allChanges, false, 4096)
		c.lastAsync = c.interim(id)
		want(t, c.closeFile(dir), 0)
		h, _ := c.recv(id)
		want(t, h.Status, smb2.StatusNotifyCleanup)
	})
}

func TestShortNames(t *testing.T) {
	m := memfs.New()
	seed(t, m, "a very long name.text", "x")
	seed(t, m, "SHORT.TXT", "x")
	_, addr := newServer(t, func(s *server.Server) { s.Shares[0].FS = m })
	c := connect(t, addr)
	fid := c.mustOpen(createReq("a very long name.text"))
	h, resp := c.queryInfo(fid, smb2.InfoFile, smb2.FileAlternateNameInformation, 100)
	want(t, h.Status, 0)
	want(t, c.closeFile(fid), 0)
	br, _ := smb2.DecodeBufferResponse(resp)
	short := smb2.DecodeUTF16(br.Buffer[4:])
	if !strings.Contains(short, "~") {
		t.Fatalf("short name %q", short)
	}
	root := c.mustOpen(dirReq(""))
	t.Run("listed", func(t *testing.T) {
		h, resp := c.call(smb2.QueryDirectory, (&smb2.QueryDirectoryRequest{FileInformationClass: smb2.FileBothDirectoryInformation,
			Flags: smb2.RestartScans, FileID: root, FileName: "*", OutputBufferLength: 4096}).Encode())
		want(t, h.Status, 0)
		br, _ := smb2.DecodeBufferResponse(resp)
		entries, _ := smb2.DecodeDirEntries(smb2.FileBothDirectoryInformation, br.Buffer)
		got := map[string]string{}
		for _, e := range entries {
			got[e.Name] = e.ShortName
		}
		if got["a very long name.text"] != short || got["SHORT.TXT"] != "" {
			t.Fatalf("short names %q", got)
		}
	})
	t.Run("search mask", func(t *testing.T) {
		st, names := c.queryDir(root, smb2.FileNamesInformation, smb2.RestartScans, short, 4096)
		want(t, st, 0)
		if len(names) != 1 || names[0] != "a very long name.text" {
			t.Fatalf("names %v", names)
		}
	})
	t.Run("deleted and created again by the short name", func(t *testing.T) {
		del := c.mustOpen(modReq(short, func(r *smb2.CreateRequest) { r.CreateOptions = smb2.FileDeleteOnClose }))
		want(t, c.closeFile(del), 0)
		if _, err := m.Stat("a very long name.text"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("not deleted: %v", err)
		}
		want(t, c.closeFile(c.mustOpen(createReq(short))), 0)
		if _, err := m.Stat("a very long name.text"); err != nil {
			t.Fatalf("long name not restored: %v", err)
		}
	})
	t.Run("unknown short name", func(t *testing.T) {
		want(t, c.closeFile(c.mustOpen(createReq("NEW~1.TXT"))), 0)
		if _, err := m.Stat("NEW~1.TXT"); err != nil {
			t.Fatal(err)
		}
	})
}
