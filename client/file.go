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
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"

	"github.com/PlakarKorp/go-smb/smb2"
)

// OpenOptions is the full set of CREATE parameters. Share.OpenFile maps os
// flags onto it; Share.Create takes it directly.
type OpenOptions struct {
	DesiredAccess      uint32
	FileAttributes     uint32
	ShareAccess        uint32
	CreateDisposition  uint32
	CreateOptions      uint32
	ImpersonationLevel uint32
	OplockLevel        uint8
	// Lease requests a lease with these caching flags (smb2.Lease*).
	Lease    uint32
	LeaseKey smb2.GUID
	// Durable requests a durable handle; Persistent a persistent one on
	// continuously available shares. Timeout is in milliseconds.
	Durable        bool
	Persistent     bool
	DurableTimeout uint32
	// SecurityDescriptor and EAs are set on a newly created file.
	SecurityDescriptor []byte
	EAs                []smb2.EA
	AllocationSize     uint64
	// Timewarp opens the file as of a previous version (an @GMT token time).
	Timewarp smb2.Filetime
	// Contexts are extra create contexts, sent as given.
	Contexts []smb2.CreateContext
	// Mode is the POSIX mode of a file this open creates, with the POSIX
	// extensions; it is applied as given, no umask. Zero means 0644, or
	// 0755 for a directory.
	Mode fs.FileMode
}

// File is an open file, directory or pipe.
type File struct {
	sh   *Share
	id   smb2.FileID
	name string

	mu     sync.Mutex
	offset int64
	append bool
	closed bool

	info       smb2.CreateResponse
	createGUID smb2.GUID
	durable    bool
	lease      uint32
	leaseKey   smb2.GUID
	maxAccess  uint32

	dirClass uint8
	dirBuf   []smb2.DirEntry
	dirDone  bool
	dirStart bool
}

// Create opens or creates name with the full CREATE parameters.
func (sh *Share) Create(ctx context.Context, name string, o *OpenOptions) (*File, error) {
	_, f, err := sh.create(ctx, name, o)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: mapErr(err)}
	}
	return f, nil
}

func (sh *Share) createRequest(name string, o *OpenOptions) (*smb2.CreateRequest, smb2.GUID) {
	imp := o.ImpersonationLevel
	if imp == 0 {
		imp = smb2.Impersonation
	}
	req := &smb2.CreateRequest{
		RequestedOplockLevel: o.OplockLevel,
		ImpersonationLevel:   imp,
		DesiredAccess:        o.DesiredAccess,
		FileAttributes:       o.FileAttributes,
		ShareAccess:          o.ShareAccess,
		CreateDisposition:    o.CreateDisposition,
		CreateOptions:        o.CreateOptions,
		Name:                 sh.createName(name),
	}
	c := sh.s.c
	ctxs := []smb2.CreateContext{{Name: smb2.CreateQueryMaximalAccessRequest}, {Name: smb2.CreateQueryOnDiskID}}
	if o.Lease != 0 && c.capabilities&smb2.CapLeasing != 0 {
		req.RequestedOplockLevel = smb2.OplockLevelLease
		ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreateRequestLease, Data: encodeLease(c.dialect, o.LeaseKey, o.Lease)})
	}
	var guid smb2.GUID
	if o.Durable || o.Persistent {
		if c.dialect >= smb2.SMB300 {
			_, _ = rand.Read(guid[:])
			d := le.AppendUint32(nil, o.DurableTimeout)
			flags := uint32(0)
			if o.Persistent {
				flags = 0x2
			}
			d = le.AppendUint32(d, flags)
			d = append(d, make([]byte, 8)...)
			d = append(d, guid[:]...)
			ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreateDurableHandleRequestV2, Data: d})
		} else {
			ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreateDurableHandleRequest, Data: make([]byte, 16)})
		}
	}
	if len(o.SecurityDescriptor) > 0 {
		ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreateSdBuffer, Data: o.SecurityDescriptor})
	}
	if len(o.EAs) > 0 {
		ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreateEaBuffer, Data: smb2.EncodeEAs(o.EAs)})
	}
	if o.AllocationSize > 0 {
		ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreateAllocationSize, Data: le.AppendUint64(nil, o.AllocationSize)})
	}
	if o.Timewarp != 0 {
		ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreateTimewarpToken, Data: le.AppendUint64(nil, uint64(o.Timewarp))})
	}
	if c.posix {
		req.Name = posixPath(name)
		ctxs = append(ctxs, smb2.CreateContext{Name: smb2.CreatePosixContext, Data: le.AppendUint32(nil, createMode(o))})
	}
	req.Contexts = append(ctxs, o.Contexts...)
	return req, guid
}

func encodeLease(dialect smb2.Dialect, key smb2.GUID, state uint32) []byte {
	d := append([]byte(nil), key[:]...)
	d = le.AppendUint32(d, state)
	d = le.AppendUint32(d, 0)
	d = le.AppendUint64(d, 0)
	if dialect >= smb2.SMB300 {
		d = append(d, make([]byte, 16)...) // ParentLeaseKey
		d = le.AppendUint16(d, 0)          // Epoch
		d = le.AppendUint16(d, 0)
	}
	return d
}

func (sh *Share) create(ctx context.Context, name string, o *OpenOptions) (*smb2.CreateResponse, *File, error) {
	if o.Lease != 0 && o.LeaseKey == (smb2.GUID{}) {
		_, _ = rand.Read(o.LeaseKey[:])
	}
	req, guid := sh.createRequest(name, o)
	r, err := sh.s.c.roundTrip(ctx, sh.req(smb2.Create, req.Encode()))
	if err != nil {
		return nil, nil, err
	}
	resp, err := smb2.DecodeCreateResponse(r.msg)
	if err != nil {
		return nil, nil, err
	}
	return resp, sh.newFile(name, resp, guid, o), nil
}

func (sh *Share) newFile(name string, resp *smb2.CreateResponse, guid smb2.GUID, o *OpenOptions) *File {
	f := &File{sh: sh, id: resp.FileID, name: name, info: *resp, createGUID: guid, leaseKey: o.LeaseKey}
	if d, ok := smb2.FindContext(resp.Contexts, smb2.CreateQueryMaximalAccessRequest); ok && len(d) >= 8 {
		f.maxAccess = le.Uint32(d[4:])
	}
	if d, ok := smb2.FindContext(resp.Contexts, smb2.CreateRequestLease); ok && len(d) >= 20 {
		f.lease = le.Uint32(d[16:])
	}
	_, v2 := smb2.FindContext(resp.Contexts, smb2.CreateDurableHandleRequestV2)
	_, v1 := smb2.FindContext(resp.Contexts, smb2.CreateDurableHandleRequest)
	f.durable = v1 || v2
	return f
}

// Reopen reconnects a durable handle on a new session after the connection
// carrying the original one was lost.
func (sh *Share) Reopen(ctx context.Context, old *File) (*File, error) {
	o := &OpenOptions{LeaseKey: old.leaseKey, Lease: old.lease}
	req, _ := sh.createRequest(old.name, o)
	if sh.s.c.dialect >= smb2.SMB300 {
		d := append(old.id[:0:0], old.id[:]...)
		d = append(d, old.createGUID[:]...)
		d = le.AppendUint32(d, 0)
		req.Contexts = []smb2.CreateContext{{Name: smb2.CreateDurableHandleReconnectV2, Data: d}}
	} else {
		req.Contexts = []smb2.CreateContext{{Name: smb2.CreateDurableHandleReconnect, Data: append([]byte(nil), old.id[:]...)}}
	}
	if old.lease != 0 {
		req.RequestedOplockLevel = smb2.OplockLevelLease
		req.Contexts = append(req.Contexts, smb2.CreateContext{Name: smb2.CreateRequestLease, Data: encodeLease(sh.s.c.dialect, old.leaseKey, old.lease)})
	}
	r, err := sh.s.c.roundTrip(ctx, sh.req(smb2.Create, req.Encode()))
	if err != nil {
		return nil, &fs.PathError{Op: "reopen", Path: old.name, Err: err}
	}
	resp, err := smb2.DecodeCreateResponse(r.msg)
	if err != nil {
		return nil, err
	}
	f := sh.newFile(old.name, resp, old.createGUID, o)
	f.durable = true
	f.offset = old.offset
	return f, nil
}

// osOptions maps os.OpenFile flags and permissions to CREATE parameters.
func osOptions(flag int, perm fs.FileMode) *OpenOptions {
	o := &OpenOptions{ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete,
		FileAttributes: smb2.FileAttributeNormal}
	switch flag & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_RDONLY:
		o.DesiredAccess = smb2.GenericRead
	case os.O_WRONLY:
		o.DesiredAccess = smb2.GenericWrite | smb2.FileReadAttributes
	default:
		o.DesiredAccess = smb2.GenericRead | smb2.GenericWrite
	}
	switch {
	case flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		o.CreateDisposition = smb2.FileCreate
	case flag&os.O_CREATE != 0 && flag&os.O_TRUNC != 0:
		o.CreateDisposition = smb2.FileOverwriteIf
	case flag&os.O_CREATE != 0:
		o.CreateDisposition = smb2.FileOpenIf
	case flag&os.O_TRUNC != 0:
		o.CreateDisposition = smb2.FileOverwrite
	default:
		o.CreateDisposition = smb2.FileOpen
	}
	if flag&os.O_SYNC != 0 {
		o.CreateOptions |= smb2.FileWriteThrough
	}
	if perm != 0 && perm&0o200 == 0 {
		o.FileAttributes = smb2.FileAttributeReadonly
	}
	o.Mode = perm
	return o
}

// OpenFile is the counterpart of os.OpenFile.
func (sh *Share) OpenFile(ctx context.Context, name string, flag int, perm fs.FileMode) (*File, error) {
	f, err := sh.Create(ctx, name, osOptions(flag, perm))
	if err != nil {
		return nil, err
	}
	f.append = flag&os.O_APPEND != 0
	return f, nil
}

// Open opens name for reading.
func (sh *Share) Open(ctx context.Context, name string) (*File, error) {
	return sh.OpenFile(ctx, name, os.O_RDONLY, 0)
}

// Name returns the path the file was opened with.
func (f *File) Name() string { return f.name }

// FileID returns the SMB file handle.
func (f *File) FileID() smb2.FileID { return f.id }

// Durable reports whether the server granted a durable handle.
func (f *File) Durable() bool { return f.durable }

// Lease returns the granted lease state.
func (f *File) Lease() uint32 { return f.lease }

// OplockLevel returns the granted oplock level.
func (f *File) OplockLevel() uint8 { return f.info.OplockLevel }

// MaximalAccess returns the access the server says we could have had.
func (f *File) MaximalAccess() uint32 { return f.maxAccess }

// CreateAction returns whether the file was opened, created or overwritten.
func (f *File) CreateAction() uint32 { return f.info.CreateAction }

func (f *File) req(cmd smb2.Command, body []byte) *request { return f.sh.req(cmd, body) }

func (f *File) pathErr(op string, err error) error {
	if err == nil {
		return nil
	}
	return &fs.PathError{Op: op, Path: f.name, Err: err}
}

// Close closes the handle.
func (f *File) Close() error {
	return f.CloseContext(context.Background())
}

// CloseContext closes the handle.
func (f *File) CloseContext(ctx context.Context) error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return f.pathErr("close", fs.ErrClosed)
	}
	f.closed = true
	f.mu.Unlock()
	_, err := f.sh.s.c.roundTrip(ctx, f.req(smb2.Close, (&smb2.CloseRequest{FileID: f.id}).Encode()))
	return f.pathErr("close", err)
}

// ReadAt reads len(p) bytes at off, splitting into chunks of the server's
// maximum read size.
func (f *File) ReadAt(p []byte, off int64) (int, error) {
	return f.ReadAtContext(context.Background(), p, off)
}

// ReadAtContext is ReadAt with a context.
func (f *File) ReadAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, f.pathErr("read", fs.ErrInvalid)
	}
	max := int(f.sh.s.c.maxRead)
	n := 0
	for n < len(p) {
		chunk := min(len(p)-n, max)
		req := &smb2.ReadRequest{Length: uint32(chunk), Offset: uint64(off) + uint64(n), FileID: f.id}
		if len(f.sh.s.c.compression) > 0 {
			req.Flags |= smb2.ReadFlagRequestCompressed
		}
		if f.sh.shareType != smb2.ShareTypePipe {
			req.Padding = 0x50
		}
		r := f.req(smb2.Read, req.Encode())
		r.payload = chunk
		resp, err := f.sh.s.c.roundTrip(ctx, r)
		if err != nil {
			if errors.Is(err, smb2.StatusEndOfFile) {
				return n, io.EOF
			}
			return n, f.pathErr("read", err)
		}
		rr, err := smb2.DecodeReadResponse(resp.msg)
		if err != nil {
			return n, f.pathErr("read", err)
		}
		copy(p[n:], rr.Data)
		n += len(rr.Data)
		if len(rr.Data) < chunk {
			if f.sh.shareType == smb2.ShareTypePipe {
				return n, nil
			}
			return n, io.EOF
		}
	}
	return n, nil
}

// Read reads from the current offset.
func (f *File) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.ReadAt(p, f.offset)
	f.offset += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// WriteAt writes p at off.
func (f *File) WriteAt(p []byte, off int64) (int, error) {
	return f.WriteAtContext(context.Background(), p, off)
}

// WriteAtContext is WriteAt with a context.
func (f *File) WriteAtContext(ctx context.Context, p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, f.pathErr("write", fs.ErrInvalid)
	}
	max := int(f.sh.s.c.maxWrite)
	n := 0
	for n < len(p) || len(p) == 0 {
		chunk := min(len(p)-n, max)
		r := f.req(smb2.Write, (&smb2.WriteRequest{Offset: uint64(off) + uint64(n), FileID: f.id, Data: p[n : n+chunk]}).Encode())
		r.payload = chunk
		resp, err := f.sh.s.c.roundTrip(ctx, r)
		if err != nil {
			return n, f.pathErr("write", err)
		}
		wr, err := smb2.DecodeWriteResponse(resp.msg)
		if err != nil {
			return n, f.pathErr("write", err)
		}
		n += int(wr.Count)
		if len(p) == 0 {
			break
		}
		if int(wr.Count) < chunk {
			return n, f.pathErr("write", io.ErrShortWrite)
		}
	}
	return n, nil
}

// Write writes at the current offset, or at the end in append mode.
func (f *File) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.append {
		st, err := f.Stat()
		if err != nil {
			return 0, err
		}
		f.offset = st.Size()
	}
	n, err := f.WriteAt(p, f.offset)
	f.offset += int64(n)
	return n, err
}

// Seek implements io.Seeker.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += f.offset
	case io.SeekEnd:
		st, err := f.Stat()
		if err != nil {
			return 0, err
		}
		offset += st.Size()
	default:
		return 0, f.pathErr("seek", fs.ErrInvalid)
	}
	if offset < 0 {
		return 0, f.pathErr("seek", fs.ErrInvalid)
	}
	f.offset = offset
	return offset, nil
}

// ReadFrom copies from r, implementing io.ReaderFrom with large writes.
func (f *File) ReadFrom(r io.Reader) (int64, error) {
	buf := make([]byte, f.sh.s.c.maxWrite)
	var total int64
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			w, werr := f.Write(buf[:n])
			total += int64(w)
			if werr != nil {
				return total, werr
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// WriteTo copies to w, implementing io.WriterTo with large reads.
func (f *File) WriteTo(w io.Writer) (int64, error) {
	buf := make([]byte, f.sh.s.c.maxRead)
	var total int64
	for {
		n, err := f.Read(buf)
		if n > 0 {
			m, werr := w.Write(buf[:n])
			total += int64(m)
			if werr != nil {
				return total, werr
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// Sync flushes the file to stable storage on the server.
func (f *File) Sync() error {
	_, err := f.sh.s.c.roundTrip(context.Background(), f.req(smb2.Flush, (&smb2.FlushRequest{FileID: f.id}).Encode()))
	return f.pathErr("sync", err)
}

// QueryInfo runs QUERY_INFO on the handle and returns the raw output.
func (f *File) QueryInfo(ctx context.Context, infoType, class uint8, additional uint32, input []byte, maxOut uint32) ([]byte, error) {
	r := f.req(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: infoType, FileInfoClass: class,
		OutputBufferLength: maxOut, AdditionalInformation: additional, Input: input, FileID: f.id}).Encode())
	r.payload = max(len(input), int(maxOut))
	resp, err := f.sh.s.c.roundTrip(ctx, r)
	if err != nil {
		return nil, err
	}
	br, err := smb2.DecodeBufferResponse(resp.msg)
	if err != nil {
		return nil, err
	}
	return br.Buffer, nil
}

// SetInfo runs SET_INFO on the handle.
func (f *File) SetInfo(ctx context.Context, infoType, class uint8, additional uint32, buf []byte) error {
	r := f.req(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: infoType, FileInfoClass: class,
		Buffer: buf, AdditionalInformation: additional, FileID: f.id}).Encode())
	r.payload = len(buf)
	_, err := f.sh.s.c.roundTrip(ctx, r)
	return err
}

// Stat returns the file's metadata.
func (f *File) Stat() (fs.FileInfo, error) {
	class := statClass(f.sh)
	b, err := f.QueryInfo(context.Background(), smb2.InfoFile, class, 0, nil, 4096)
	if err != nil {
		return nil, f.pathErr("stat", err)
	}
	fi, err := decodeStat(baseName(f.name), class, b)
	return fi, f.pathErr("stat", err)
}

// Truncate sets the file size.
func (f *File) Truncate(size int64) error {
	if size < 0 {
		return f.pathErr("truncate", fs.ErrInvalid)
	}
	err := f.SetInfo(context.Background(), smb2.InfoFile, smb2.FileEndOfFileInformation, 0, le.AppendUint64(nil, uint64(size)))
	return f.pathErr("truncate", err)
}

// SetBasicInfo sets times and attributes; zero fields are left unchanged.
func (f *File) SetBasicInfo(ctx context.Context, info *smb2.FileBasicInfo) error {
	return f.pathErr("setinfo", f.SetInfo(ctx, smb2.InfoFile, smb2.FileBasicInformation, 0, info.Encode()))
}

// SecurityDescriptor returns the self-relative security descriptor parts
// selected by info (smb2.OwnerSecurityInformation and so on).
func (f *File) SecurityDescriptor(ctx context.Context, info uint32) ([]byte, error) {
	b, err := f.QueryInfo(ctx, smb2.InfoSecurity, 0, info, nil, 64<<10)
	return b, f.pathErr("getsecurity", err)
}

// SetSecurityDescriptor sets the parts of sd selected by info.
func (f *File) SetSecurityDescriptor(ctx context.Context, info uint32, sd []byte) error {
	return f.pathErr("setsecurity", f.SetInfo(ctx, smb2.InfoSecurity, 0, info, sd))
}

// EAs returns the file's extended attributes.
func (f *File) EAs(ctx context.Context) ([]smb2.EA, error) {
	b, err := f.QueryInfo(ctx, smb2.InfoFile, smb2.FileFullEaInformation, 0, nil, 64<<10)
	if errors.Is(err, smb2.StatusNoEasOnFile) {
		return nil, nil
	}
	if err != nil {
		return nil, f.pathErr("geteas", err)
	}
	return smb2.DecodeEAs(b)
}

// SetEAs sets extended attributes; an empty value deletes one.
func (f *File) SetEAs(ctx context.Context, eas []smb2.EA) error {
	return f.pathErr("seteas", f.SetInfo(ctx, smb2.InfoFile, smb2.FileFullEaInformation, 0, smb2.EncodeEAs(eas)))
}

// Streams lists the file's named data streams.
func (f *File) Streams(ctx context.Context) ([]smb2.StreamInfo, error) {
	b, err := f.QueryInfo(ctx, smb2.InfoFile, smb2.FileStreamInformation, 0, nil, 64<<10)
	if err != nil {
		return nil, f.pathErr("streams", err)
	}
	return smb2.DecodeStreams(b)
}

// Quota returns the raw FILE_QUOTA_INFORMATION of the volume the file is on.
func (f *File) Quota(ctx context.Context) ([]byte, error) {
	in := []byte{0, 1, 0, 0} // ReturnSingle=0, RestartScan=1
	in = le.AppendUint32(in, 0)
	in = le.AppendUint32(in, 0)
	in = le.AppendUint32(in, 0)
	b, err := f.QueryInfo(ctx, smb2.InfoQuota, smb2.FileQuotaInformation, 0, in, 64<<10)
	return b, f.pathErr("quota", err)
}

// Lock locks a byte range. Without wait it fails at once on conflict.
func (f *File) Lock(ctx context.Context, offset, length uint64, exclusive, wait bool) error {
	flags := smb2.LockFlagShared
	if exclusive {
		flags = smb2.LockFlagExclusive
	}
	if !wait {
		flags |= smb2.LockFlagFailImmediately
	}
	_, err := f.sh.s.c.roundTrip(ctx, f.req(smb2.Lock, (&smb2.LockRequest{FileID: f.id,
		Locks: []smb2.LockElement{{Offset: offset, Length: length, Flags: flags}}}).Encode()))
	return f.pathErr("lock", err)
}

// Unlock releases a byte range.
func (f *File) Unlock(ctx context.Context, offset, length uint64) error {
	_, err := f.sh.s.c.roundTrip(ctx, f.req(smb2.Lock, (&smb2.LockRequest{FileID: f.id,
		Locks: []smb2.LockElement{{Offset: offset, Length: length, Flags: smb2.LockFlagUnlock}}}).Encode()))
	return f.pathErr("unlock", err)
}

// Notify waits for changes in a directory. It blocks until the server
// reports changes or ctx is done, which cancels the request.
func (f *File) Notify(ctx context.Context, filter uint32, tree bool) ([]smb2.NotifyEvent, error) {
	flags := uint16(0)
	if tree {
		flags = smb2.WatchTree
	}
	r := f.req(smb2.ChangeNotify, (&smb2.ChangeNotifyRequest{Flags: flags, OutputBufferLength: 64 << 10,
		FileID: f.id, CompletionFilter: filter}).Encode())
	r.payload = 64 << 10
	resp, err := f.sh.s.c.roundTrip(ctx, r, smb2.StatusNotifyEnumDir)
	if err != nil {
		return nil, f.pathErr("notify", err)
	}
	if resp.hdr.Status == smb2.StatusNotifyEnumDir {
		return nil, nil
	}
	br, err := smb2.DecodeBufferResponse(resp.msg)
	if err != nil {
		return nil, err
	}
	return smb2.DecodeNotify(br.Buffer)
}

// Ioctl sends an FSCTL on the handle.
func (f *File) Ioctl(ctx context.Context, code uint32, in []byte, maxOut uint32) ([]byte, error) {
	out, err := f.sh.ioctl(ctx, f.id, code, in, maxOut)
	return out, f.pathErr("ioctl", err)
}

// Transact writes a request to a named pipe and reads the reply in one
// round trip (FSCTL_PIPE_TRANSCEIVE), reading the rest if it overflowed.
func (f *File) Transact(ctx context.Context, in []byte) ([]byte, error) {
	r := f.req(smb2.Ioctl, (&smb2.IoctlRequest{CtlCode: smb2.FSCTLPipeTransceive, FileID: f.id, Input: in,
		MaxOutputResponse: 4280, Flags: smb2.IoctlIsFSCTL}).Encode())
	r.payload = max(len(in), 4280)
	resp, err := f.sh.s.c.roundTrip(ctx, r, smb2.StatusBufferOverflow)
	if err != nil {
		return nil, f.pathErr("transact", err)
	}
	out, err := smb2.DecodeIoctlResponse(resp.msg)
	if err != nil {
		return nil, err
	}
	data := append([]byte(nil), out.Output...)
	for resp.hdr.Status == smb2.StatusBufferOverflow {
		rd := f.req(smb2.Read, (&smb2.ReadRequest{Length: 4280, FileID: f.id}).Encode())
		if resp, err = f.sh.s.c.roundTrip(ctx, rd, smb2.StatusBufferOverflow); err != nil {
			return nil, f.pathErr("transact", err)
		}
		rr, err := smb2.DecodeReadResponse(resp.msg)
		if err != nil {
			return nil, err
		}
		data = append(data, rr.Data...)
	}
	return data, nil
}

// CopyTo copies n bytes server-side from f at srcOff to dst at dstOff with
// FSCTL_SRV_COPYCHUNK_WRITE.
func (f *File) CopyTo(ctx context.Context, dst *File, srcOff, dstOff, n int64) (int64, error) {
	out, err := f.Ioctl(ctx, smb2.FSCTLSrvRequestResumeKey, nil, 32)
	if err != nil {
		return 0, err
	}
	if len(out) < 24 {
		return 0, f.pathErr("copychunk", smb2.ErrMalformed)
	}
	var key [24]byte
	copy(key[:], out)
	chunkSize, maxChunks := int64(1<<20), 16
	var done int64
	for done < n {
		var chunks []smb2.Chunk
		for len(chunks) < maxChunks && done+int64(len(chunks))*chunkSize < n {
			off := done + int64(len(chunks))*chunkSize
			chunks = append(chunks, smb2.Chunk{SourceOffset: uint64(srcOff + off), TargetOffset: uint64(dstOff + off),
				Length: uint32(min(chunkSize, n-off))})
		}
		in := (&smb2.CopychunkRequest{SourceKey: key, Chunks: chunks}).Encode()
		res, err := dst.sh.ioctl(ctx, dst.id, smb2.FSCTLSrvCopychunkWrite, in, 12)
		if err != nil {
			var serr *Error
			if errors.As(err, &serr) && serr.Status == smb2.StatusInvalidParameter && chunkSize > 64<<10 {
				// The server's limits come back in the failed response.
				chunkSize, maxChunks = 64<<10, 8
				continue
			}
			return done, dst.pathErr("copychunk", err)
		}
		cr, err := smb2.DecodeCopychunkResponse(res)
		if err != nil {
			return done, err
		}
		if cr.TotalBytesWritten == 0 {
			return done, dst.pathErr("copychunk", io.ErrShortWrite)
		}
		done += int64(cr.TotalBytesWritten)
	}
	return done, nil
}

// SetSparse marks the file sparse or not.
func (f *File) SetSparse(ctx context.Context, sparse bool) error {
	_, err := f.Ioctl(ctx, smb2.FSCTLSetSparse, []byte{boolByte(sparse)}, 0)
	return err
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// ZeroRange deallocates or zeroes [off, off+n).
func (f *File) ZeroRange(ctx context.Context, off, n int64) error {
	_, err := f.Ioctl(ctx, smb2.FSCTLSetZeroData, smb2.EncodeRanges([]smb2.Range{{Offset: uint64(off), Length: uint64(off + n)}}), 0)
	return err
}

// AllocatedRanges lists the allocated ranges of a sparse file.
func (f *File) AllocatedRanges(ctx context.Context, off, n int64) ([]smb2.Range, error) {
	out, err := f.Ioctl(ctx, smb2.FSCTLQueryAllocatedRanges, smb2.EncodeRanges([]smb2.Range{{Offset: uint64(off), Length: uint64(n)}}), 64<<10)
	if err != nil {
		return nil, err
	}
	return smb2.DecodeRanges(out)
}

// Snapshots lists the @GMT tokens of the previous versions the server
// keeps for the share (FSCTL_SRV_ENUMERATE_SNAPSHOTS).
func (f *File) Snapshots(ctx context.Context) ([]string, error) {
	out, err := f.Ioctl(ctx, smb2.FSCTLSrvEnumerateSnapshots, nil, 16)
	if err != nil {
		return nil, err
	}
	_, total, need, err := smb2.DecodeSnapshots(out)
	if err != nil || total == 0 {
		return nil, err
	}
	out, err = f.Ioctl(ctx, smb2.FSCTLSrvEnumerateSnapshots, nil, uint32(12+need))
	if err != nil {
		return nil, err
	}
	tokens, _, _, err := smb2.DecodeSnapshots(out)
	return tokens, err
}

// AckBreak acknowledges an oplock break to level.
func (f *File) AckBreak(ctx context.Context, level uint8) error {
	_, err := f.sh.s.c.roundTrip(ctx, f.req(smb2.OplockBreak, (&smb2.OplockBreakMsg{OplockLevel: level, FileID: f.id}).Encode()))
	return f.pathErr("oplockbreak", err)
}

// AckLeaseBreak acknowledges a lease break to state.
func (s *Share) AckLeaseBreak(ctx context.Context, key smb2.GUID, state uint32) error {
	_, err := s.s.c.roundTrip(ctx, s.req(smb2.OplockBreak, (&smb2.LeaseBreakAck{LeaseKey: key, LeaseState: state}).Encode()))
	if err != nil {
		return fmt.Errorf("lease break ack: %w", err)
	}
	return nil
}
