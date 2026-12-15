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
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/PlakarKorp/go-smb/smb2"
)

// FileInfo is the fs.FileInfo of an SMB file. Sys returns *smb2.FileAllInfo
// from Stat, *smb2.FilePosixInfo with the POSIX extensions, and
// *smb2.DirEntry from ReadDir.
type FileInfo struct {
	name    string
	size    int64
	attrs   uint32
	tag     uint32 // reparse tag, when the listing gave one
	modTime time.Time
	sys     any
	posix   *smb2.PosixInfo
}

func newFileInfo(name string, all *smb2.FileAllInfo) *FileInfo {
	return &FileInfo{name: name, size: int64(all.Standard.EndOfFile), attrs: all.Basic.FileAttributes,
		modTime: all.Basic.LastWriteTime.Time(), sys: all}
}

func dirInfo(e *smb2.DirEntry) *FileInfo {
	fi := &FileInfo{name: e.Name, size: int64(e.EndOfFile), attrs: e.FileAttributes,
		modTime: e.LastWriteTime.Time(), sys: e, posix: e.Posix}
	if fi.attrs&smb2.FileAttributeReparsePoint != 0 {
		fi.tag = e.EaSize // MS-FSCC 2.4.17: the reparse tag stands in for the EA size
	}
	return fi
}

// Name implements fs.FileInfo.
func (fi *FileInfo) Name() string { return fi.name }

// Size implements fs.FileInfo.
func (fi *FileInfo) Size() int64 { return fi.size }

// Mode implements fs.FileInfo: the POSIX mode with the POSIX extensions,
// otherwise attributes mapped onto permission bits.
func (fi *FileInfo) Mode() fs.FileMode {
	if fi.posix != nil {
		return smb2.PosixFileMode(fi.posix.Mode, fi.attrs)
	}
	m := fs.FileMode(0o666)
	if fi.attrs&smb2.FileAttributeDirectory != 0 {
		m = fs.ModeDir | 0o777
	}
	if fi.attrs&smb2.FileAttributeReadonly != 0 {
		m &^= 0o222
	}
	if fi.attrs&smb2.FileAttributeReparsePoint != 0 && fi.tag != smb2.ReparseTagDFS {
		m |= fs.ModeSymlink
	}
	return m
}

// ModTime implements fs.FileInfo.
func (fi *FileInfo) ModTime() time.Time { return fi.modTime }

// IsDir implements fs.FileInfo.
func (fi *FileInfo) IsDir() bool { return fi.attrs&smb2.FileAttributeDirectory != 0 }

// Sys implements fs.FileInfo.
func (fi *FileInfo) Sys() any { return fi.sys }

// Attributes returns the SMB file attributes.
func (fi *FileInfo) Attributes() uint32 { return fi.attrs }

// Posix returns the link count, wire mode and owner and group SIDs the
// POSIX extensions report, nil without them.
func (fi *FileInfo) Posix() *smb2.PosixInfo { return fi.posix }

func baseName(name string) string {
	name = strings.ReplaceAll(name, `\`, "/")
	b := path.Base(name)
	if b == "/" || b == "." {
		return "."
	}
	return b
}

// pathOp runs CREATE, then the given requests on the new handle, then
// CLOSE, in one related compound.
func (sh *Share) pathOp(ctx context.Context, name string, o *OpenOptions, ops ...*request) ([]*response, error) {
	req, _ := sh.createRequest(name, o)
	reqs := []*request{sh.req(smb2.Create, req.Encode())}
	for _, op := range ops {
		op.related = true
		reqs = append(reqs, op)
	}
	cl := sh.req(smb2.Close, (&smb2.CloseRequest{FileID: smb2.AnyFileID}).Encode())
	cl.related = true
	reqs = append(reqs, cl)
	resps, err := sh.s.c.compound(ctx, reqs)
	if resps == nil {
		return nil, err
	}
	for _, r := range resps[:len(resps)-1] {
		if r.err != nil {
			return resps, r.err
		}
	}
	return resps, nil
}

func statOptions(flags uint32) *OpenOptions {
	return &OpenOptions{DesiredAccess: smb2.FileReadAttributes, CreateDisposition: smb2.FileOpen,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete, CreateOptions: flags}
}

func (sh *Share) stat(ctx context.Context, op, name string, flags uint32) (fs.FileInfo, error) {
	class := statClass(sh)
	q := sh.req(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: class,
		OutputBufferLength: 4096, FileID: smb2.AnyFileID}).Encode())
	q.payload = 4096
	resps, err := sh.pathOp(ctx, name, statOptions(flags), q)
	if err != nil {
		return nil, &fs.PathError{Op: op, Path: name, Err: mapErr(err)}
	}
	br, err := smb2.DecodeBufferResponse(resps[1].msg)
	if err != nil {
		return nil, &fs.PathError{Op: op, Path: name, Err: err}
	}
	fi, err := decodeStat(baseName(name), class, br.Buffer)
	if err != nil {
		return nil, &fs.PathError{Op: op, Path: name, Err: err}
	}
	return fi, nil
}

// Stat follows symlinks.
func (sh *Share) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	return sh.stat(ctx, "stat", name, 0)
}

// Lstat does not follow symlinks.
func (sh *Share) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	return sh.stat(ctx, "lstat", name, smb2.FileOpenReparsePoint)
}

// mapErr maps NT statuses to the io/fs sentinels where one fits, keeping
// the SMB error reachable through errors.As.
func mapErr(err error) error {
	switch {
	case errors.Is(err, smb2.StatusObjectNameNotFound), errors.Is(err, smb2.StatusObjectPathNotFound),
		errors.Is(err, smb2.StatusNoSuchFile), errors.Is(err, smb2.StatusBadNetworkName):
		return &wrapped{err, fs.ErrNotExist}
	case errors.Is(err, smb2.StatusObjectNameCollision):
		return &wrapped{err, fs.ErrExist}
	case errors.Is(err, smb2.StatusAccessDenied), errors.Is(err, smb2.StatusMediaWriteProtected),
		errors.Is(err, smb2.StatusNetworkAccessDenied):
		return &wrapped{err, fs.ErrPermission}
	}
	return err
}

type wrapped struct {
	err, kind error
}

func (w *wrapped) Error() string   { return w.err.Error() }
func (w *wrapped) Unwrap() []error { return []error{w.err, w.kind} }

// Mkdir creates a directory.
func (sh *Share) Mkdir(ctx context.Context, name string, perm fs.FileMode) error {
	o := &OpenOptions{DesiredAccess: smb2.FileReadAttributes, CreateDisposition: smb2.FileCreate,
		CreateOptions: smb2.FileDirectoryFile, ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete,
		FileAttributes: smb2.FileAttributeDirectory}
	if perm != 0 && perm&0o200 == 0 {
		o.FileAttributes |= smb2.FileAttributeReadonly
	}
	o.Mode = perm
	if _, err := sh.pathOp(ctx, name, o); err != nil {
		return &fs.PathError{Op: "mkdir", Path: name, Err: mapErr(err)}
	}
	return nil
}

// MkdirAll creates a directory and its parents.
func (sh *Share) MkdirAll(ctx context.Context, name string, perm fs.FileMode) error {
	name = strings.Trim(strings.ReplaceAll(name, `\`, "/"), "/")
	if name == "" || name == "." {
		return nil
	}
	st, err := sh.Stat(ctx, name)
	if err == nil {
		if st.IsDir() {
			return nil
		}
		return &fs.PathError{Op: "mkdir", Path: name, Err: smb2.StatusNotADirectory}
	}
	if dir := path.Dir(name); dir != "." {
		if err := sh.MkdirAll(ctx, dir, perm); err != nil {
			return err
		}
	}
	err = sh.Mkdir(ctx, name, perm)
	if err != nil && errors.Is(err, fs.ErrExist) {
		return nil
	}
	return err
}

func (sh *Share) deleteOp(ctx context.Context, name string, dirFlags uint32) error {
	o := &OpenOptions{DesiredAccess: smb2.Delete | smb2.FileReadAttributes, CreateDisposition: smb2.FileOpen,
		ShareAccess:   smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete,
		CreateOptions: smb2.FileOpenReparsePoint | dirFlags}
	set := sh.req(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileDispositionInformation,
		Buffer: []byte{1}, FileID: smb2.AnyFileID}).Encode())
	_, err := sh.pathOp(ctx, name, o, set)
	return err
}

// Remove removes a file or an empty directory.
func (sh *Share) Remove(ctx context.Context, name string) error {
	err := sh.deleteOp(ctx, name, 0)
	if errors.Is(err, smb2.StatusCannotDelete) || errors.Is(err, smb2.StatusAccessDenied) {
		// A read-only file cannot be deleted until the attribute is cleared.
		if st, serr := sh.Lstat(ctx, name); serr == nil && st.(*FileInfo).attrs&smb2.FileAttributeReadonly != 0 {
			if cerr := sh.setAttributes(ctx, name, st.(*FileInfo).attrs&^smb2.FileAttributeReadonly|smb2.FileAttributeNormal); cerr == nil {
				err = sh.deleteOp(ctx, name, 0)
			}
		}
	}
	if err != nil {
		return &fs.PathError{Op: "remove", Path: name, Err: mapErr(err)}
	}
	return nil
}

// RemoveAll removes name and everything below it. A missing name is not an
// error, as with os.RemoveAll.
func (sh *Share) RemoveAll(ctx context.Context, name string) error {
	st, err := sh.Lstat(ctx, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.IsDir() && st.Mode()&fs.ModeSymlink == 0 {
		entries, err := sh.ReadDir(ctx, name)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := sh.RemoveAll(ctx, path.Join(strings.ReplaceAll(name, `\`, "/"), e.Name())); err != nil {
				return err
			}
		}
	}
	return sh.Remove(ctx, name)
}

// Rename renames oldname to newname, replacing newname like os.Rename.
func (sh *Share) Rename(ctx context.Context, oldname, newname string) error {
	return sh.rename(ctx, oldname, newname, true)
}

func (sh *Share) rename(ctx context.Context, oldname, newname string, replace bool) error {
	o := &OpenOptions{DesiredAccess: smb2.Delete | smb2.FileReadAttributes | smb2.Synchronize, CreateDisposition: smb2.FileOpen,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete, CreateOptions: smb2.FileOpenReparsePoint}
	info := (&smb2.FileRenameInfo{ReplaceIfExists: replace, FileName: sh.targetPath(newname)}).Encode()
	set := sh.req(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileRenameInformation,
		Buffer: info, FileID: smb2.AnyFileID}).Encode())
	if _, err := sh.pathOp(ctx, oldname, o, set); err != nil {
		return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: mapErr(err)}
	}
	return nil
}

// Link creates a hard link newname to oldname.
func (sh *Share) Link(ctx context.Context, oldname, newname string) error {
	o := &OpenOptions{DesiredAccess: smb2.FileReadAttributes | smb2.FileWriteAttributes, CreateDisposition: smb2.FileOpen,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete}
	info := (&smb2.FileRenameInfo{FileName: sh.targetPath(newname)}).Encode()
	set := sh.req(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileLinkInformation,
		Buffer: info, FileID: smb2.AnyFileID}).Encode())
	if _, err := sh.pathOp(ctx, oldname, o, set); err != nil {
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: mapErr(err)}
	}
	return nil
}

func (sh *Share) setBasic(ctx context.Context, op, name string, info *smb2.FileBasicInfo) error {
	o := &OpenOptions{DesiredAccess: smb2.FileWriteAttributes, CreateDisposition: smb2.FileOpen,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete}
	set := sh.req(smb2.SetInfo, (&smb2.SetInfoRequest{InfoType: smb2.InfoFile, FileInfoClass: smb2.FileBasicInformation,
		Buffer: info.Encode(), FileID: smb2.AnyFileID}).Encode())
	if _, err := sh.pathOp(ctx, name, o, set); err != nil {
		return &fs.PathError{Op: op, Path: name, Err: mapErr(err)}
	}
	return nil
}

func (sh *Share) setAttributes(ctx context.Context, name string, attrs uint32) error {
	return sh.setBasic(ctx, "chmod", name, &smb2.FileBasicInfo{FileAttributes: attrs})
}

// Chtimes changes the access and modification times.
func (sh *Share) Chtimes(ctx context.Context, name string, atime, mtime time.Time) error {
	return sh.setBasic(ctx, "chtimes", name, &smb2.FileBasicInfo{LastAccessTime: smb2.NewFiletime(atime), LastWriteTime: smb2.NewFiletime(mtime)})
}

// Chmod sets the mode with the POSIX extensions; otherwise it maps the
// owner write bit onto the read-only attribute.
func (sh *Share) Chmod(ctx context.Context, name string, mode fs.FileMode) error {
	if sh.s.c.posix {
		return sh.posixChmod(ctx, name, mode)
	}
	st, err := sh.Stat(ctx, name)
	if err != nil {
		return err
	}
	attrs := st.(*FileInfo).attrs &^ smb2.FileAttributeReadonly
	if mode&0o200 == 0 {
		attrs |= smb2.FileAttributeReadonly
	}
	if attrs == 0 {
		attrs = smb2.FileAttributeNormal
	}
	return sh.setAttributes(ctx, name, attrs)
}

// Truncate changes the size of a file.
func (sh *Share) Truncate(ctx context.Context, name string, size int64) error {
	f, err := sh.OpenFile(ctx, name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	terr := f.Truncate(size)
	if err := f.Close(); terr == nil {
		terr = err
	}
	return terr
}

// ReadFile reads a whole file.
func (sh *Share) ReadFile(ctx context.Context, name string) ([]byte, error) {
	f, err := sh.Open(ctx, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only handle: nothing to lose
	return io.ReadAll(f)
}

// WriteFile writes data to a file, creating or truncating it.
func (sh *Share) WriteFile(ctx context.Context, name string, data []byte, perm fs.FileMode) error {
	f, err := sh.OpenFile(ctx, name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, werr := f.WriteAtContext(ctx, data, 0)
	if err := f.Close(); werr == nil {
		werr = err
	}
	return werr
}

// Symlink creates newname as a symbolic link to oldname, through
// FSCTL_SET_REPARSE_POINT. The server must support reparse points.
func (sh *Share) Symlink(ctx context.Context, oldname, newname string) error {
	o := &OpenOptions{DesiredAccess: smb2.FileWriteAttributes | smb2.FileWriteData | smb2.Delete, CreateDisposition: smb2.FileCreate,
		CreateOptions: smb2.FileOpenReparsePoint | smb2.FileNonDirectoryFile, ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete}
	target := strings.ReplaceAll(oldname, "/", `\`)
	rp := &smb2.SymlinkReparse{SubstituteName: target, PrintName: target, Relative: !strings.HasPrefix(oldname, "/") && !strings.Contains(oldname, ":")}
	f, err := sh.Create(ctx, newname, o)
	if err != nil {
		return &os.LinkError{Op: "symlink", Old: oldname, New: newname, Err: mapErr(errors.Unwrap(err))}
	}
	_, ierr := f.Ioctl(ctx, smb2.FSCTLSetReparsePoint, rp.Encode(), 0)
	if ierr != nil {
		// Leave nothing behind when the server refuses the reparse point.
		_ = f.SetInfo(ctx, smb2.InfoFile, smb2.FileDispositionInformation, 0, []byte{1})
	}
	cerr := f.Close()
	if ierr != nil {
		return &os.LinkError{Op: "symlink", Old: oldname, New: newname, Err: errors.Unwrap(ierr)}
	}
	return cerr
}

// Readlink returns the target of a symbolic link.
func (sh *Share) Readlink(ctx context.Context, name string) (string, error) {
	o := &OpenOptions{DesiredAccess: smb2.FileReadAttributes, CreateDisposition: smb2.FileOpen,
		CreateOptions: smb2.FileOpenReparsePoint, ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete}
	f, err := sh.Create(ctx, name, o)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // read-only handle: nothing to lose
	out, err := f.Ioctl(ctx, smb2.FSCTLGetReparsePoint, nil, 16<<10)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: errors.Unwrap(err)}
	}
	rp, err := smb2.DecodeSymlinkReparse(out)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	return strings.ReplaceAll(rp.SubstituteName, `\`, "/"), nil
}

// Statfs returns the volume's size information.
func (sh *Share) Statfs(ctx context.Context, name string) (*smb2.FsSizeInfo, error) {
	q := sh.req(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoFilesystem, FileInfoClass: smb2.FileFsFullSizeInformation,
		OutputBufferLength: 64, FileID: smb2.AnyFileID}).Encode())
	resps, err := sh.pathOp(ctx, name, statOptions(0), q)
	if err != nil {
		return nil, &fs.PathError{Op: "statfs", Path: name, Err: mapErr(err)}
	}
	br, err := smb2.DecodeBufferResponse(resps[1].msg)
	if err != nil {
		return nil, err
	}
	return smb2.DecodeFsFullSizeInfo(br.Buffer)
}

// FsInfo queries a filesystem information class on the share root and
// returns the raw output.
func (sh *Share) FsInfo(ctx context.Context, class uint8) ([]byte, error) {
	q := sh.req(smb2.QueryInfo, (&smb2.QueryInfoRequest{InfoType: smb2.InfoFilesystem, FileInfoClass: class,
		OutputBufferLength: 4096, FileID: smb2.AnyFileID}).Encode())
	resps, err := sh.pathOp(ctx, "", statOptions(0), q)
	if err != nil {
		return nil, err
	}
	br, err := smb2.DecodeBufferResponse(resps[1].msg)
	if err != nil {
		return nil, err
	}
	return br.Buffer, nil
}

// ReadDir lists a directory, sorted by name, without "." and "..".
func (sh *Share) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	o := &OpenOptions{DesiredAccess: smb2.FileListDirectory | smb2.FileReadAttributes | smb2.Synchronize,
		CreateDisposition: smb2.FileOpen, CreateOptions: smb2.FileDirectoryFile,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete}
	f, err := sh.Create(ctx, name, o)
	if err != nil {
		return nil, mapPathErr(err)
	}
	defer func() { _ = f.Close() }() // read-only handle: nothing to lose
	entries, err := f.ReadDirContext(ctx, -1)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

func mapPathErr(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		pe.Err = mapErr(pe.Err)
	}
	return err
}

type dirEntry struct{ fi *FileInfo }

func (d dirEntry) Name() string               { return d.fi.name }
func (d dirEntry) IsDir() bool                { return d.fi.IsDir() }
func (d dirEntry) Type() fs.FileMode          { return d.fi.Mode().Type() }
func (d dirEntry) Info() (fs.FileInfo, error) { return d.fi, nil }

// ReadDir reads up to n entries (all for n <= 0) from an open directory.
func (f *File) ReadDir(n int) ([]fs.DirEntry, error) {
	return f.ReadDirContext(context.Background(), n)
}

// ReadDirContext is ReadDir with a context.
func (f *File) ReadDirContext(ctx context.Context, n int) ([]fs.DirEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fs.DirEntry
	for n <= 0 || len(out) < n {
		if len(f.dirBuf) == 0 {
			if f.dirDone {
				break
			}
			if err := f.fillDir(ctx); err != nil {
				return out, err
			}
			continue
		}
		e := f.dirBuf[0]
		f.dirBuf = f.dirBuf[1:]
		if e.Name == "." || e.Name == ".." {
			continue
		}
		out = append(out, dirEntry{dirInfo(&e)})
	}
	if n > 0 && len(out) == 0 {
		return nil, io.EOF
	}
	return out, nil
}

var dirClasses = []uint8{smb2.FileIdBothDirectoryInformation, smb2.FileBothDirectoryInformation, smb2.FileDirectoryInformation}

func (f *File) fillDir(ctx context.Context) error {
	if f.dirClass == 0 {
		f.dirClass = dirClasses[0]
		if f.sh.s.c.posix {
			f.dirClass = smb2.FilePosixInformation
		}
	}
	for {
		flags := uint8(0)
		if !f.dirStart {
			flags = smb2.RestartScans
		}
		r := f.req(smb2.QueryDirectory, (&smb2.QueryDirectoryRequest{FileInformationClass: f.dirClass, Flags: flags,
			FileID: f.id, FileName: "*", OutputBufferLength: 64 << 10}).Encode())
		r.payload = 64 << 10
		resp, err := f.sh.s.c.roundTrip(ctx, r)
		if errors.Is(err, smb2.StatusNoMoreFiles) || (!f.dirStart && errors.Is(err, smb2.StatusNoSuchFile)) {
			f.dirDone = true
			return nil
		}
		if errors.Is(err, smb2.StatusInvalidInfoClass) || errors.Is(err, smb2.StatusNotSupported) {
			i := slices.Index(dirClasses, f.dirClass)
			if i+1 < len(dirClasses) {
				f.dirClass = dirClasses[i+1]
				continue
			}
		}
		if err != nil {
			return f.pathErr("readdir", err)
		}
		f.dirStart = true
		br, err := smb2.DecodeBufferResponse(resp.msg)
		if err != nil {
			return err
		}
		entries, err := smb2.DecodeDirEntries(f.dirClass, br.Buffer)
		if err != nil {
			return f.pathErr("readdir", err)
		}
		f.dirBuf = entries
		return nil
	}
}

// Glob returns the names matching pattern, as path.Match understands it.
func (sh *Share) Glob(ctx context.Context, pattern string) ([]string, error) {
	return fs.Glob(sh.DirFS(ctx), pattern)
}

// WalkDir walks the tree rooted at root, as fs.WalkDir.
func (sh *Share) WalkDir(ctx context.Context, root string, fn fs.WalkDirFunc) error {
	return fs.WalkDir(sh.DirFS(ctx), root, fn)
}

// DirFS returns an fs.FS over the share, bound to ctx.
func (sh *Share) DirFS(ctx context.Context) fs.FS { return &shareFS{sh: sh, ctx: ctx} }

type shareFS struct {
	sh  *Share
	ctx context.Context
}

func (s *shareFS) check(op, name string) error {
	// A backslash is a name character to fs.FS but a separator to SMB.
	if !fs.ValidPath(name) || strings.ContainsRune(name, '\\') {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	return nil
}

func (s *shareFS) Open(name string) (fs.File, error) {
	if err := s.check("open", name); err != nil {
		return nil, err
	}
	o := &OpenOptions{DesiredAccess: smb2.GenericRead, CreateDisposition: smb2.FileOpen,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete}
	f, err := s.sh.Create(s.ctx, name, o)
	if err != nil {
		return nil, mapPathErr(err)
	}
	return f, nil
}

func (s *shareFS) Stat(name string) (fs.FileInfo, error) {
	if err := s.check("stat", name); err != nil {
		return nil, err
	}
	return s.sh.Stat(s.ctx, name)
}

func (s *shareFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if err := s.check("readdir", name); err != nil {
		return nil, err
	}
	return s.sh.ReadDir(s.ctx, name)
}

func (s *shareFS) ReadFile(name string) ([]byte, error) {
	if err := s.check("readfile", name); err != nil {
		return nil, err
	}
	return s.sh.ReadFile(s.ctx, name)
}
