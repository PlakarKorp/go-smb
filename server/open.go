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

package server

import (
	"context"
	"errors"
	"io/fs"
	"math"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/vfs"
)

// open is an SMB open: a handle on a file, directory, stream or pipe.
type open struct {
	id   uint64
	fid  smb2.FileID
	tree *tree
	fs   vfs.FS
	file *file
	pipe *pipe

	mu             sync.Mutex
	sess           *session
	name           string
	stream         string
	alloc          uint64 // the allocation CREATE reserved
	f              vfs.File
	isDir          bool
	reparse        bool
	readOnly       bool
	posix          bool        // opened with the SMB3 POSIX create context
	posixMode      fs.FileMode // the mode a POSIX create asked for
	access         uint32
	shareAccess    uint32
	options        uint32
	deleteOnClose  bool
	position       uint64
	oplock         uint8
	lease          *lease
	durable        bool
	durableTimeout time.Duration
	replayKey      *replayKey
	createAction   uint32
	// channelSequence is the newest channel sequence number seen.
	channelSequence uint16
	// lockSeq holds, per lock sequence bucket, one more than the last
	// sequence number granted, 0 when none is valid.
	lockSeq    [64]uint8
	createGUID smb2.GUID
	clientGUID smb2.GUID
	user       string
	inherited  *sd // the descriptor a new object takes from its parent
	// implicit is access checked for sharing but dropped once admitted.
	implicit uint32
	// renamed holds the change time before and after a rename through
	// this handle: NTFS defers that update until the handle closes.
	renamed      [2]time.Time
	disconnected bool
	closed       bool
	breaking     chan struct{}
	breakTo      uint8

	dirList    []*vfs.Info
	dirPos     int
	dirPattern string
	dirDone    bool

	notifies []*notifyWait
	watch    *watch
}

const (
	writeBits = smb2.FileWriteData | smb2.FileAppendData | smb2.FileWriteEA | smb2.FileWriteAttributes |
		smb2.Delete | smb2.WriteDAC | smb2.WriteOwner | smb2.FileDeleteChild
	readBits = smb2.FileReadData | smb2.FileExecute
	allBits  = 0x001f01ff
)

// mapAccess expands generic rights, MS-SMB2 3.3.5.9.
func mapAccess(a uint32, ro bool) uint32 {
	if a&smb2.GenericRead != 0 {
		a |= 0x00120089
	}
	if a&smb2.GenericWrite != 0 {
		a |= 0x00120116
	}
	if a&smb2.GenericExecute != 0 {
		a |= 0x001200a0
	}
	if a&(smb2.GenericAll|smb2.MaximumAllowed) != 0 {
		a |= allBits
		if ro {
			a &^= writeBits
		}
	}
	return a &^ (smb2.GenericRead | smb2.GenericWrite | smb2.GenericExecute | smb2.GenericAll | smb2.MaximumAllowed)
}

// lookup returns the open a request names, substituting the related one.
func (r *request) open(fid smb2.FileID) (*open, smb2.Status) {
	if fid == smb2.AnyFileID {
		fid = r.fileID
	}
	st := &r.c.srv.state
	st.mu.Lock()
	o := st.opens[le.Uint64(fid[:8])]
	st.mu.Unlock()
	if o == nil || o.fid != fid {
		return nil, smb2.StatusFileClosed
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.disconnected || o.sess != r.sess || o.tree != r.tree {
		return nil, smb2.StatusFileClosed
	}
	if r.sess.dialect >= smb2.SMB300 && !o.sequence(uint16(r.hdr.Status), r.hdr.Command) {
		return nil, smb2.StatusFileNotAvailable
	}
	return o, 0
}

// sequence verifies a request's channel sequence number, MS-SMB2
// 3.3.5.2.10, as Samba does but without counting outstanding requests: a
// WRITE, SET_INFO or IOCTL from an older sequence is refused. The caller
// holds o.mu.
func (o *open) sequence(csn uint16, cmd smb2.Command) bool {
	cmp := int(csn) - int(o.channelSequence)
	if cmp > math.MaxInt16 || cmp < -math.MaxInt16 {
		cmp = -cmp // the client's counter wrapped
	}
	switch {
	case cmp > 0:
		o.channelSequence = csn
	case cmp < 0:
		return cmd != smb2.Write && cmd != smb2.SetInfo && cmd != smb2.Ioctl
	}
	return true
}

func (c *conn) create(r *request) reply {
	req, err := smb2.DecodeCreateRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	if st := dfsName(r, req); st != 0 {
		return fail(st)
	}
	// A durable reconnect ignores every other field, as Samba does.
	switch d, v2, st := durableContexts(req); {
	case st != 0:
		return fail(st)
	case d != nil && r.tree.ipc:
		return fail(smb2.StatusObjectNameNotFound)
	case d != nil:
		return c.reconnect(r, req, d, v2)
	}
	switch {
	case req.ImpersonationLevel > smb2.Delegate:
		return fail(smb2.StatusBadImpersonationLevel)
	case req.CreateDisposition > smb2.FileOverwriteIf:
		return fail(smb2.StatusInvalidParameter)
	case req.CreateOptions&smb2.FileDirectoryFile != 0 && req.CreateOptions&smb2.FileNonDirectoryFile != 0:
		return fail(smb2.StatusInvalidParameter)
	case req.CreateOptions&smb2.FileDeleteOnClose != 0 && mapAccess(req.DesiredAccess, false)&smb2.Delete == 0:
		return fail(smb2.StatusInvalidParameter)
	case req.CreateOptions&smb2.FileDirectoryFile != 0 && req.FileAttributes&smb2.FileAttributeTemporary != 0:
		return fail(smb2.StatusInvalidParameter)
	case strings.HasPrefix(req.Name, `\`) && !r.tree.ipc:
		return fail(smb2.StatusInvalidParameter)
	}
	if r.tree.ipc {
		return c.openPipe(r, req)
	}
	rk, rep, done := c.replay(r, req)
	if done {
		return rep
	}
	rep, wait := c.createOnce(r, req, true)
	if wait == nil {
		c.srv.replayDone(rk, rep)
		return rep
	}
	return r.goAsync(func(ctx context.Context) reply {
		rep := fail(smb2.StatusSharingViolation)
		for range maxCreateRetries {
			c.srv.waitBreaks(ctx, wait)
			if ctx.Err() != nil {
				rep = fail(smb2.StatusCancelled)
				break
			}
			if rep, wait = c.createOnce(r, req, false); wait == nil {
				break
			}
		}
		c.srv.replayDone(rk, rep)
		return rep
	})
}

// maxCreateRetries bounds how many rounds of breaks a CREATE waits for.
const maxCreateRetries = 16

// createOnce runs a CREATE. When it had to break oplocks or leases first
// it returns the acknowledgements to wait for before running again; first
// is false on those retries.
func (c *conn) createOnce(r *request, req *smb2.CreateRequest, first bool) (reply, []chan struct{}) {
	t := r.tree
	posix, posixMode, st := c.posixCreate(req)
	if st != 0 {
		return fail(st), nil
	}
	parse, lookup := parseName, resolve
	if posix {
		parse, lookup = parsePosixName, resolvePosix
	}
	comps, stream, snap, st := parse(req.Name)
	if st != 0 {
		return fail(st), nil
	}
	fsys := t.share.FS
	ro := t.ro
	if d, ok := smb2.FindContext(req.Contexts, smb2.CreateTimewarpToken); ok && len(d) >= 8 {
		snap = smb2.Filetime(le.Uint64(d)).Time()
	}
	if !snap.IsZero() {
		sfs, ok := fsys.(vfs.SnapshotFS)
		if !ok {
			return fail(smb2.StatusObjectPathNotFound), nil
		}
		at, err := sfs.At(snap)
		if err != nil {
			return fail(smb2.StatusObjectPathNotFound), nil
		}
		fsys, ro = at, true
	}
	tg, st := lookup(fsys, comps)
	if st != 0 {
		return fail(st), nil
	}
	if n := len(comps); n > 0 && !posix && snap.IsZero() && strings.ContainsRune(comps[n-1], '~') {
		short := path.Join(parentOf(tg.path), comps[n-1])
		if tg.info != nil && !strings.EqualFold(path.Base(tg.path), comps[n-1]) {
			t.share.tunnel.remember(short, tg.path)
		} else if long, ok := t.share.tunnel.lookup(short); ok && tg.info == nil {
			if _, err := fsys.Stat(long); errors.Is(err, fs.ErrNotExist) {
				tg.path = long
			}
		}
	}
	tg.stream = stream
	access := mapAccess(req.DesiredAccess, ro)
	disp := req.CreateDisposition
	exists := tg.info != nil
	if ro && (access&writeBits != 0 || (disp != smb2.FileOpen && disp != smb2.FileOpenIf) || (!exists && disp == smb2.FileOpenIf)) {
		if !exists {
			return fail(smb2.StatusMediaWriteProtected), nil
		}
		if access&writeBits != 0 || (disp != smb2.FileOpen && disp != smb2.FileOpenIf) {
			return fail(smb2.StatusAccessDenied), nil
		}
	}
	opts := req.CreateOptions
	var streamInfo *vfs.Info
	if stream != "" {
		sfs, ok := fsys.(vfs.StreamFS)
		switch {
		case opts&smb2.FileDirectoryFile != 0:
			return fail(smb2.StatusNotADirectory), nil
		case !ok, !exists && (disp == smb2.FileOpen || disp == smb2.FileOverwrite):
			return fail(smb2.StatusObjectNameNotFound), nil
		case !exists:
			// A stream of a missing file creates the file, as on NTFS.
			fi, err := createBase(fsys, tg.path)
			if err != nil {
				return fail(statusOf(err)), nil
			}
			tg.info = fi
			c.srv.changed(t.share, tg.path, smb2.FileActionAdded, false)
		}
		list, err := sfs.ListStreams(tg.path)
		if err != nil {
			return fail(statusOf(err)), nil
		}
		for _, s := range list {
			if strings.EqualFold(s.Name, stream) {
				streamInfo, tg.stream = s, s.Name
			}
		}
		exists = streamInfo != nil
	}
	isLink := exists && stream == "" && tg.info.Mode&fs.ModeSymlink != 0
	special := exists && stream == "" && isSpecial(tg.info.Mode)
	if special && !posix && opts&smb2.FileOpenReparsePoint == 0 {
		return fail(smb2.StatusIOReparseTagNotHandled), nil
	}
	reparse := (isLink || special) && opts&smb2.FileOpenReparsePoint != 0 || posix && special
	if isLink && !reparse && posix && disp != smb2.FileCreate {
		return stoppedOnSymlink(fsys, tg.path), nil
	}
	if isLink && !reparse {
		fi, err := followStat(fsys, tg.path)
		if err != nil {
			return fail(smb2.StatusObjectNameNotFound), nil
		}
		tg.info = fi
	}
	isDir := exists && stream == "" && tg.info.Mode.IsDir()
	if isDir && strings.HasSuffix(strings.ToUpper(req.Name), "::$DATA") {
		if opts&smb2.FileDirectoryFile != 0 {
			return fail(smb2.StatusNotADirectory), nil
		}
		return fail(smb2.StatusFileIsADirectory), nil
	}
	switch {
	case exists && disp == smb2.FileCreate:
		return fail(smb2.StatusObjectNameCollision), nil
	case !exists && (disp == smb2.FileOpen || disp == smb2.FileOverwrite):
		if stream != "" {
			return fail(smb2.StatusObjectNameNotFound), nil
		}
		return fail(smb2.StatusObjectNameNotFound), nil
	case isDir && opts&smb2.FileNonDirectoryFile != 0:
		return fail(smb2.StatusFileIsADirectory), nil
	case exists && !isDir && opts&smb2.FileDirectoryFile != 0:
		return fail(smb2.StatusNotADirectory), nil
	case isDir && disp != smb2.FileOpen && disp != smb2.FileOpenIf && disp != smb2.FileCreate:
		return fail(smb2.StatusInvalidParameter), nil
	}
	overwrite := exists && !isDir && (disp == smb2.FileOverwrite || disp == smb2.FileOverwriteIf || disp == smb2.FileSupersede)
	if exists && !isDir && !reparse && tg.info.Mode.Perm()&0o222 == 0 &&
		(access&(smb2.FileWriteData|smb2.FileAppendData) != 0 || overwrite) {
		return fail(smb2.StatusAccessDenied), nil
	}
	if exists && !isDir && !reparse && !posix && stream == "" && opts&smb2.FileDeleteOnClose != 0 && tg.info.Mode.Perm()&0o222 == 0 {
		return fail(smb2.StatusCannotDelete), nil
	}
	if !exists && opts&smb2.FileDeleteOnClose != 0 && req.FileAttributes&smb2.FileAttributeReadonly != 0 {
		return fail(smb2.StatusCannotDelete), nil
	}
	// MS-FSA 2.1.5.1.2.2: overwriting must keep HIDDEN and SYSTEM.
	if hs := smb2.FileAttributeHidden | smb2.FileAttributeSystem; overwrite && stream == "" &&
		attributes(fsys, tg.info)&hs&^req.FileAttributes != 0 {
		return fail(smb2.StatusAccessDenied), nil
	}
	need := mapAccess(req.DesiredAccess&^smb2.MaximumAllowed, ro)
	maxAllowed := req.DesiredAccess&smb2.MaximumAllowed != 0
	// Overwriting needs write access, which counts for sharing but is
	// not granted to the handle, as in Samba's open_access_mask.
	var implicit uint32
	if overwrite && !maxAllowed {
		implicit = smb2.FileWriteData &^ need
	}
	need |= implicit
	newDir := !exists && stream == "" && opts&smb2.FileDirectoryFile != 0
	var sids [][]byte
	if !t.share.NoACL {
		sids = r.sess.sids()
	}
	access, inherited, st := authorize(fsys, tg.path, sids, need, maxAllowed, ro, exists || stream != "", newDir)
	if st != 0 {
		return fail(st), nil
	}

	key := fileKey{share: t.share, path: keyPath(t.share, tg.path)}
	if stream != "" {
		key.path += ":" + strings.ToLower(tg.stream)
	}
	if !snap.IsZero() {
		key.path = snap.Format(gmtLayout) + "/" + key.path
	}
	o := &open{tree: t, fs: fsys, sess: r.sess, name: tg.path, stream: tg.stream, isDir: isDir || (!exists && opts&smb2.FileDirectoryFile != 0),
		reparse: reparse, readOnly: ro, access: access, shareAccess: req.ShareAccess, options: opts,
		deleteOnClose: opts&smb2.FileDeleteOnClose != 0, user: r.sess.user, clientGUID: r.c.clientGUID, inherited: inherited,
		posix: posix, posixMode: posixMode, implicit: implicit}
	leaseReq := parseLeaseRequest(req)
	wait, st := c.srv.admit(o, key, req, leaseReq, first, r.c.clientGUID)
	if st != 0 {
		return fail(st), nil
	}
	if wait != nil {
		return reply{}, wait
	}
	action, err := o.materialize(tg, req, exists, overwrite, streamInfo)
	if err != nil {
		_ = o.closeFinal() // the create has failed already
		return fail(statusOf(err)), nil
	}
	info, err := o.stat()
	if err != nil {
		_ = o.closeFinal() // the create has failed already
		return fail(statusOf(err)), nil
	}
	switch action {
	case smb2.FileCreated:
		c.srv.changed(t.share, o.name, actionFor(smb2.FileActionAdded, o.stream), o.isDir)
	case smb2.FileOverwritten, smb2.FileSuperseded:
		c.srv.changed(t.share, o.name, smb2.FileActionModified, false)
	}
	return c.createResponse(r, o, req, leaseReq, info, action), nil
}

// createBase creates the empty file a new stream belongs to.
func createBase(fsys vfs.FS, name string) (*vfs.Info, error) {
	f, err := fsys.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if a, ok := fsys.(vfs.AttrFS); ok {
		if err := a.SetAttributes(name, smb2.FileAttributeArchive); err != nil {
			return nil, err
		}
	}
	return fsys.Stat(name)
}

// followStat stats the target of a symlink.
func followStat(fsys vfs.FS, name string) (*vfs.Info, error) {
	f, err := fsys.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only handle
	return f.Stat()
}

// materialize creates or truncates what the open names and opens it.
func (o *open) materialize(tg *target, req *smb2.CreateRequest, exists, overwrite bool, streamInfo *vfs.Info) (uint32, error) {
	fsys := o.fs
	action := uint32(smb2.FileOpened)
	if !exists {
		action = smb2.FileCreated
	} else if overwrite {
		action = smb2.FileOverwritten
		if req.CreateDisposition == smb2.FileSupersede {
			action = smb2.FileSuperseded
		}
	}
	perm := fs.FileMode(0o666)
	if req.FileAttributes&smb2.FileAttributeReadonly != 0 {
		perm = 0o444
	}
	switch {
	case o.stream != "" || (tg.stream != "" && !exists):
		sfs := fsys.(vfs.StreamFS)
		flag := os.O_RDWR
		if o.readOnly || o.access&(smb2.FileWriteData|smb2.FileAppendData) == 0 {
			flag = os.O_RDONLY
		}
		if !exists {
			flag = os.O_RDWR | os.O_CREATE | os.O_EXCL
		}
		if overwrite {
			flag |= os.O_TRUNC
		}
		f, err := sfs.OpenStream(tg.path, o.stream, flag)
		if err != nil {
			return 0, err
		}
		o.f = f
		return action, nil
	case !exists && o.isDir:
		if err := fsys.Mkdir(tg.path, 0o777); err != nil {
			return 0, err
		}
	case o.isDir, o.reparse:
		// Directories and symlinks opened as such have no data handle.
	default:
		flag := os.O_RDWR
		if o.readOnly || o.access&(smb2.FileWriteData|smb2.FileAppendData) == 0 {
			flag = os.O_RDONLY
		}
		if !exists {
			flag = os.O_RDWR | os.O_CREATE | os.O_EXCL
		} else if overwrite {
			flag = os.O_RDWR | os.O_TRUNC
		}
		f, err := fsys.OpenFile(tg.path, flag, perm&^0o222|0o200)
		if err != nil {
			return 0, err
		}
		o.f = f
	}
	if action == smb2.FileOpened {
		return action, nil
	}
	return action, o.applyCreateAttrs(req, perm, overwrite)
}

// applyCreateAttrs sets what a CREATE asks for beyond existence.
func (o *open) applyCreateAttrs(req *smb2.CreateRequest, perm fs.FileMode, overwrite bool) error {
	fsys := o.fs
	extra := req.FileAttributes & (smb2.FileAttributeHidden | smb2.FileAttributeSystem | smb2.FileAttributeArchive)
	if !o.isDir {
		extra |= smb2.FileAttributeArchive
	}
	if a, ok := fsys.(vfs.AttrFS); ok && extra != 0 {
		if err := a.SetAttributes(o.name, extra); err != nil {
			return err
		}
	}
	if d, ok := smb2.FindContext(req.Contexts, smb2.CreateEaBuffer); ok {
		eas, err := smb2.DecodeEAs(d)
		if err != nil {
			return smb2.StatusInvalidParameter
		}
		if err := setEAs(fsys, o.name, eas); err != nil {
			return err
		}
	}
	if sfs, ok := fsys.(vfs.SecurityFS); ok {
		d, ok := smb2.FindContext(req.Contexts, smb2.CreateSdBuffer)
		if !ok && o.inherited != nil {
			d, ok = o.inherited.encode(), true
		}
		if ok {
			if err := sfs.SetSecurity(o.name, d); err != nil {
				return err
			}
		}
	}
	// The mode last: a backend may refuse metadata on a read-only file.
	if o.posix && !overwrite {
		return fsys.Chmod(o.name, o.posixMode)
	}
	if perm&0o222 == 0 && !o.isDir {
		return fsys.Chmod(o.name, perm)
	}
	return nil
}

func actionFor(a uint32, stream string) uint32 {
	if stream == "" {
		return a
	}
	switch a {
	case smb2.FileActionAdded:
		return smb2.FileActionAddedStream
	case smb2.FileActionRemoved:
		return smb2.FileActionRemovedStream
	}
	return smb2.FileActionModifiedStream
}

// stat describes what the open names.
func (o *open) stat() (*vfs.Info, error) {
	fi, err := o.statNow()
	o.mu.Lock()
	ct := o.renamed
	o.mu.Unlock()
	if err != nil || ct[1].IsZero() || !fi.ChangeTime.Equal(ct[1]) {
		return fi, err
	}
	c := *fi
	c.ChangeTime = ct[0]
	return &c, nil
}

func (o *open) statNow() (*vfs.Info, error) {
	o.mu.Lock()
	f, name, reparse := o.f, o.name, o.reparse
	o.mu.Unlock()
	if f != nil {
		fi, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if o.stream != "" {
			base, err := o.fs.Stat(name)
			if err == nil {
				c := *base
				c.Size, c.Mode = fi.Size, base.Mode&^fs.ModeDir
				return &c, nil
			}
		}
		return fi, nil
	}
	fi, err := o.fs.Stat(name)
	if err != nil || reparse || fi.Mode&fs.ModeSymlink == 0 {
		return fi, err
	}
	return followStat(o.fs, name)
}

func (c *conn) createResponse(r *request, o *open, req *smb2.CreateRequest, lr *leaseRequest, fi *vfs.Info, action uint32) reply {
	cr, la, lw, ch := times(fi)
	if d, ok := smb2.FindContext(req.Contexts, smb2.CreateAllocationSize); ok && len(d) == 8 && action != smb2.FileOpened && !fi.Mode.IsDir() {
		o.alloc = (min(le.Uint64(d), math.MaxUint64-4095) + 4095) &^ 4095
	}
	resp := &smb2.CreateResponse{
		CreateAction: action, CreationTime: uint64(cr), LastAccessTime: uint64(la), LastWriteTime: uint64(lw),
		ChangeTime: uint64(ch), AllocationSize: max(allocation(fi), o.alloc), EndOfFile: size(fi), FileAttributes: attributes(o.fs, fi),
		FileID: o.fid,
	}
	if o.reparse {
		resp.FileAttributes |= smb2.FileAttributeReparsePoint
	}
	if _, ok := smb2.FindContext(req.Contexts, smb2.CreatePosixContext); ok && o.posix {
		p := posixInfo(fi)
		resp.Contexts = append(resp.Contexts, smb2.CreateContext{Name: smb2.CreatePosixContext, Data: p.Encode()})
	}
	o.mu.Lock()
	resp.OplockLevel = o.oplock
	l := o.lease
	access := o.access
	o.mu.Unlock()
	if _, ok := smb2.FindContext(req.Contexts, smb2.CreateQueryMaximalAccessRequest); ok {
		max := uint32(allBits)
		if o.readOnly {
			max = 0x001200a9
		}
		resp.Contexts = append(resp.Contexts, smb2.CreateContext{Name: smb2.CreateQueryMaximalAccessRequest,
			Data: le.AppendUint32(le.AppendUint32(nil, 0), max|access)})
	}
	if _, ok := smb2.FindContext(req.Contexts, smb2.CreateQueryOnDiskID); ok {
		d := le.AppendUint64(nil, fileIndex(fi, o.name))
		d = le.AppendUint64(d, volumeID(o.tree.share))
		resp.Contexts = append(resp.Contexts, smb2.CreateContext{Name: smb2.CreateQueryOnDiskID, Data: append(d, make([]byte, 16)...)})
	}
	if l != nil && lr != nil {
		resp.OplockLevel = smb2.OplockLevelLease
		resp.Contexts = append(resp.Contexts, smb2.CreateContext{Name: smb2.CreateRequestLease, Data: l.encode(lr.v2)})
	}
	o.mu.Lock()
	durable, guid, timeout := o.durable, o.createGUID, o.durableTimeout
	o.mu.Unlock()
	if durable && !isReconnect(req) {
		if guid != (smb2.GUID{}) {
			d := le.AppendUint32(nil, uint32(timeout/time.Millisecond))
			resp.Contexts = append(resp.Contexts, smb2.CreateContext{Name: smb2.CreateDurableHandleRequestV2, Data: le.AppendUint32(d, 0)})
		} else {
			resp.Contexts = append(resp.Contexts, smb2.CreateContext{Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 8)})
		}
	}
	if d, ok := smb2.FindContext(req.Contexts, "AAPL"); ok && len(d) >= 24 && le.Uint32(d) == 1 {
		bitmap := le.Uint64(d[8:]) & 3
		out := le.AppendUint32(nil, 1)
		out = le.AppendUint32(out, 0)
		out = le.AppendUint64(out, bitmap)
		if bitmap&1 != 0 {
			out = le.AppendUint64(out, 4) // kAAPL_UNIX_BASED
		}
		if bitmap&2 != 0 {
			out = le.AppendUint64(out, 0)
		}
		resp.Contexts = append(resp.Contexts, smb2.CreateContext{Name: "AAPL", Data: out})
	}
	fid := o.fid
	return reply{body: resp.Encode(), fileID: &fid}
}

func volumeID(sh *Share) uint64 {
	return fileIndex(&vfs.Info{}, "share:"+sh.Name)
}

func (c *conn) closeFile(r *request) reply {
	req, err := smb2.DecodeCloseRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	resp := &smb2.CloseResponse{Flags: req.Flags & 1}
	if req.Flags&1 != 0 && o.pipe == nil {
		if fi, err := o.stat(); err == nil {
			cr, la, lw, ch := times(fi)
			resp.CreationTime, resp.LastAccessTime, resp.LastWriteTime, resp.ChangeTime = uint64(cr), uint64(la), uint64(lw), uint64(ch)
			resp.AllocationSize, resp.EndOfFile, resp.FileAttributes = allocation(fi), size(fi), attributes(o.fs, fi)
		} else {
			resp.Flags = 0
		}
	}
	if err := o.closeFinal(); err != nil {
		return fail(statusOf(err))
	}
	return ok(resp.Encode())
}

func (c *conn) flush(r *request) reply {
	req, err := smb2.DecodeFlushRequest(r.msg)
	if err != nil {
		return fail(smb2.StatusInvalidParameter)
	}
	o, st := r.open(req.FileID)
	if st != 0 {
		return fail(st)
	}
	if o.access&(smb2.FileWriteData|smb2.FileAppendData) == 0 {
		return fail(smb2.StatusAccessDenied)
	}
	if o.f != nil {
		if err := o.f.Sync(); err != nil {
			return fail(statusOf(err))
		}
	}
	return ok(echoBody)
}

// closeFinal releases the open and applies a pending delete.
func (o *open) closeFinal() error {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return nil
	}
	o.closed = true
	f, notifies := o.f, o.notifies
	o.notifies = nil
	o.mu.Unlock()
	for _, n := range notifies {
		n.finish(smb2.StatusNotifyCleanup, nil)
	}
	var srv *Server
	if o.tree != nil {
		srv = o.tree.sess.srv
	}
	var cerr error
	if f != nil {
		cerr = f.Close()
	}
	if o.pipe != nil {
		o.pipe.close()
	}
	if o.pipe != nil || srv == nil {
		if srv != nil {
			srv.forget(o)
		}
		return cerr
	}
	remove, purge := srv.release(o)
	if purge != nil {
		if err := purge(); err != nil && cerr == nil {
			cerr = err
		}
	}
	if !remove && o.isDir && o.file != nil {
		srv.deletePendingNotify(o.file)
	}
	if remove {
		var err error
		if o.stream != "" {
			if sfs, ok := o.fs.(vfs.StreamFS); ok {
				err = sfs.RemoveStream(o.name, o.stream)
			}
		} else {
			err = o.fs.Remove(o.name)
		}
		if err == nil {
			srv.changed(o.tree.share, o.name, actionFor(smb2.FileActionRemoved, o.stream), o.isDir)
		} else if cerr == nil {
			cerr = err
		}
	}
	return cerr
}

func (s *Server) forget(o *open) {
	st := &s.state
	st.mu.Lock()
	delete(st.opens, o.id)
	delete(st.watching, o)
	if t := st.timers[o]; t != nil {
		t.Stop()
		delete(st.timers, o)
	}
	st.mu.Unlock()
}

// release detaches o from its file and reports whether the file must be
// deleted now, and the delete of a base file its last stream released.
func (s *Server) release(o *open) (bool, func() error) {
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.opens, o.id)
	delete(st.watching, o)
	if t := st.timers[o]; t != nil {
		t.Stop()
		delete(st.timers, o)
	}
	f := o.file
	if f == nil {
		return false, nil
	}
	for i, x := range f.opens {
		if x == o {
			f.opens = append(f.opens[:i], f.opens[i+1:]...)
			break
		}
	}
	kept := f.locks[:0]
	for _, l := range f.locks {
		if l.open != o {
			kept = append(kept, l)
		}
	}
	f.locks = kept
	f.wake()
	if o.breaking != nil {
		close(o.breaking)
		o.breaking = nil
	}
	if k := o.replayKey; k != nil && st.replays[*k] == o {
		delete(st.replays, *k)
	}
	if l := o.lease; l != nil {
		l.detach(o)
		if len(l.opens) == 0 {
			delete(st.leases, l.key)
		}
	}
	if o.deleteOnClose {
		f.deletePending = true
	}
	if len(f.opens) > 0 {
		return st.unlinkPosix(o, f), nil
	}
	remove := f.deletePending && !o.readOnly && !f.unlinked
	if remove && len(f.streams) > 0 {
		fsys, name, share := o.fs, o.name, o.tree.share
		f.purge = func() error {
			if err := fsys.Remove(name); err != nil {
				return err
			}
			s.changed(share, name, smb2.FileActionRemoved, false)
			return nil
		}
		return false, nil
	}
	return remove, st.dropLocked(f)
}

// disconnect keeps a durable open alive without its session until it is
// reconnected or times out; one Samba could not keep, without handle
// caching, with locks but no write caching or pending delete, is closed.
func (o *open) disconnect() {
	s := o.server()
	st := &s.state
	st.mu.Lock()
	keep := o.caching()&leaseH != 0 && !o.deleteOnClose && !o.isDir && !o.file.deletePending && (o.caching()&leaseW != 0 || !o.locked())
	st.mu.Unlock()
	if !keep {
		_ = o.closeFinal() // its session is gone: nobody to tell
		return
	}
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return
	}
	o.disconnected = true
	o.sess = nil
	o.mu.Unlock()
	st.mu.Lock()
	st.timers[o] = time.AfterFunc(o.durableTimeout, func() { _ = o.closeFinal() }) // expiry has no one to report to
	st.mu.Unlock()
}

// locked reports byte-range locks held by o; the caller holds the state
// lock.
func (o *open) locked() bool {
	for _, l := range o.file.locks {
		if l.open == o {
			return true
		}
	}
	return false
}

func (o *open) server() *Server { return o.tree.sess.srv }

// isReconnect reports a durable reconnect request.
func isReconnect(req *smb2.CreateRequest) bool {
	_, v1 := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleReconnect)
	_, v2 := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleReconnectV2)
	return v1 || v2
}

// durableContexts checks the durable handle contexts of a CREATE as
// Samba's smbd_smb2_create_fetch_create_ctx does and returns the reconnect
// blob, if any.
func durableContexts(req *smb2.CreateRequest) ([]byte, bool, smb2.Status) {
	dhnq, hasDhnq := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleRequest)
	dh2q, hasDh2q := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleRequestV2)
	dhnc, hasDhnc := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleReconnect)
	dh2c, hasDh2c := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleReconnectV2)
	_, hasLease := smb2.FindContext(req.Contexts, smb2.CreateRequestLease)
	allowed := 1
	if hasLease {
		allowed++
	}
	switch {
	case (hasDhnc && (hasDh2c || hasDh2q)) || (hasDh2c && (hasDhnq || hasDh2q)) || (hasDh2q && hasDhnq):
		return nil, false, smb2.StatusInvalidParameter
	case hasDhnc && len(dhnc) != 16, hasDh2c && len(dh2c) != 36:
		return nil, false, smb2.StatusInvalidParameter
	case hasDhnc:
		if hasDhnq {
			allowed++
		}
		if len(req.Contexts) != allowed {
			return nil, false, smb2.StatusObjectNameNotFound
		}
		return dhnc, false, 0
	case hasDh2c:
		if len(req.Contexts) != allowed {
			return nil, false, smb2.StatusObjectNameNotFound
		}
		return dh2c, true, 0
	case hasDhnq && len(dhnq) != 16, hasDh2q && len(dh2q) != 32:
		return nil, false, smb2.StatusInvalidParameter
	}
	return nil, false, 0
}

// reconnect reattaches a durable open, MS-SMB2 3.3.5.9.7 and 3.3.5.9.12,
// with the checks of Samba's smb2srv_open_recreate and
// smbd_smb2_create_durable_lease_check.
func (c *conn) reconnect(r *request, req *smb2.CreateRequest, d []byte, v2 bool) reply {
	var guid smb2.GUID
	if v2 {
		copy(guid[:], d[16:32])
	}
	lr := parseLeaseContext(req)
	st := &c.srv.state
	st.mu.Lock()
	o := st.opens[le.Uint64(d)]
	status := smb2.StatusObjectNameNotFound
	if o != nil {
		o.mu.Lock()
		switch {
		case !o.disconnected || o.closed:
		case lr != nil && o.clientGUID != r.c.clientGUID:
		case v2 && o.createGUID != guid:
		case !strings.EqualFold(o.user, r.sess.user):
			status = smb2.StatusAccessDenied
		case !o.durable, o.tree.share != r.tree.share:
		case r.tree.ro && o.access&(smb2.FileWriteData|smb2.FileAppendData) != 0:
		case (lr == nil) != (o.lease == nil):
		case lr != nil && lr.key != o.lease.key.key:
		case lr != nil && !strings.EqualFold(winName(o.name), strings.Trim(req.Name, `\`)):
			status = smb2.StatusInvalidParameter
		default:
			status = 0
			o.disconnected = false
			o.sess = r.sess
			o.tree = r.tree
			o.clientGUID = r.c.clientGUID
		}
		o.mu.Unlock()
		if t := st.timers[o]; t != nil && status == 0 {
			t.Stop()
			delete(st.timers, o)
		}
	}
	st.mu.Unlock()
	if status != 0 {
		return fail(status)
	}
	fi, err := o.stat()
	if err != nil {
		return fail(statusOf(err))
	}
	return c.createResponse(r, o, req, lr, fi, smb2.FileOpened)
}

// lockSequence is the lock sequence verification of MS-SMB2 3.3.5.14,
// done as Samba does for durable opens and multichannel servers. It
// reports a replay of a granted request, to answer at once, and returns
// what to call once the request succeeded.
func (o *open) lockSequence(seq uint32, multichannel bool) (bool, func()) {
	bucket := seq >> 4
	o.mu.Lock()
	defer o.mu.Unlock()
	if (!o.durable && !multichannel) || bucket < 1 || bucket > uint32(len(o.lockSeq)) {
		return false, func() {}
	}
	v := uint8(seq&0xf) + 1
	if o.lockSeq[bucket-1] == v {
		return true, nil
	}
	o.lockSeq[bucket-1] = 0
	return false, func() {
		o.mu.Lock()
		o.lockSeq[bucket-1] = v
		o.mu.Unlock()
	}
}

// replay looks a durable v2 create up in the replay cache, as Samba's
// smb2srv_open_lookup_replay_cache does: it answers the replay of a create
// already done, or reserves the create GUID while this create runs.
func (c *conn) replay(r *request, req *smb2.CreateRequest) (*replayKey, reply, bool) {
	d, ok := smb2.FindContext(req.Contexts, smb2.CreateDurableHandleRequestV2)
	if !ok {
		return nil, reply{}, false
	}
	k := replayKey{client: r.c.clientGUID}
	copy(k.create[:], d[16:32])
	st := &c.srv.state
	st.mu.Lock()
	o, found := st.replays[k]
	if !found {
		st.replays[k] = nil
	}
	st.mu.Unlock()
	switch {
	case !found:
		return &k, reply{}, false
	case o == nil:
		return nil, fail(smb2.StatusFileNotAvailable), true
	}
	o.mu.Lock()
	sess := o.sess
	o.mu.Unlock()
	if sess != r.sess || r.hdr.Flags&smb2.FlagReplayOperation == 0 {
		return nil, fail(smb2.StatusDuplicateObjectID), true
	}
	lr := parseLeaseContext(req)
	if lr != nil && (o.lease == nil || o.lease.key.key != lr.key) {
		return nil, fail(smb2.StatusAccessDenied), true
	}
	fi, err := o.stat()
	if err != nil {
		return nil, fail(statusOf(err)), true
	}
	return nil, c.createResponse(r, o, req, lr, fi, o.createAction), true
}

// replayDone records the open a reserved create GUID now names, or frees
// it when the create failed.
func (s *Server) replayDone(k *replayKey, rep reply) {
	if k == nil {
		return
	}
	st := &s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	var o *open
	if rep.status == 0 && rep.fileID != nil && len(rep.body) >= 8 {
		o = st.opens[le.Uint64(rep.fileID[:8])]
	}
	if o == nil {
		delete(st.replays, *k)
		return
	}
	o.createAction = le.Uint32(rep.body[4:])
	o.replayKey = k
	st.replays[*k] = o
}

// fullPath joins a directory open's path and a child name.
func fullPath(dir, name string) string {
	if dir == "." {
		return name
	}
	return path.Join(dir, name)
}
