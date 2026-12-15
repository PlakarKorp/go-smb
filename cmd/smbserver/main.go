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

// Command smbserver serves directories, or in-memory filesystems, over SMB.
//
//	SMBSERVER_PASSWORD=secret smbserver -listen :4450 -user alice -keytab cifs.keytab \
//	    -share data=/srv/data -share scratch=mem: -share pub=/srv/pub,ro,guest -share docs=zip:docs.zip
//
// Share options follow the path, comma-separated: ro, guest, encrypt and
// noacl, which skips NT ACL checks. -sid alice=S-1-5-21-1-2-3-1104 gives
// alice that SID, with any group SIDs after it comma-separated, so ACLs
// copied from a Windows domain apply to her. -dfs data/docs=\\nas\docs
// makes data a DFS root whose link docs refers clients to \\nas\docs; more
// targets may follow, comma-separated. -dfs-domain CORP,corp.example
// -dfs-dc dc1 -dfs-namespace ns=\\nas\data answers referrals for the
// domain-based namespace \\corp.example\ns as its DC would.
// Passwords are read from the environment, never from the command line.
package main

import (
	"archive/zip"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"

	"github.com/PlakarKorp/go-smb/krb"
	"github.com/PlakarKorp/go-smb/ntlm"
	"github.com/PlakarKorp/go-smb/server"
	"github.com/PlakarKorp/go-smb/smb2"
	"github.com/PlakarKorp/go-smb/spnego"
	"github.com/PlakarKorp/go-smb/vfs"
	"github.com/PlakarKorp/go-smb/vfs/iofs"
	"github.com/PlakarKorp/go-smb/vfs/memfs"
	"github.com/PlakarKorp/go-smb/vfs/osfs"
)

type shareFlags []string

func (s *shareFlags) String() string     { return strings.Join(*s, " ") }
func (s *shareFlags) Set(v string) error { *s = append(*s, v); return nil }

func main() {
	var shares, sids, links, namespaces shareFlags
	listen := flag.String("listen", ":445", "address to listen on")
	name := flag.String("name", "GOSMB", "NetBIOS server name")
	user := flag.String("user", "", "user name; its password is $SMBSERVER_PASSWORD")
	guest := flag.Bool("guest", false, "map unknown users to guest")
	anonymous := flag.Bool("anonymous", false, "accept null sessions")
	sign := flag.Bool("sign", false, "require signing")
	encrypt := flag.Bool("encrypt", false, "require encryption on every share")
	multichannel := flag.Bool("multichannel", false, "advertise multichannel")
	compress := flag.Bool("compress", false, "offer LZ77, LZ77+Huffman, LZNT1 and Pattern_V1 compression")
	posix := flag.Bool("posix", false, "offer the SMB3 POSIX extensions")
	maxDialect := flag.String("max-protocol", "3.1.1", "highest dialect: 2.0.2, 2.1, 3.0, 3.0.2 or 3.1.1")
	snapshot := flag.Bool("snapshot", false, "take an hourly previous version of mem: shares")
	ktPath := flag.String("keytab", "", "accept Kerberos with the service keys of this keytab")
	verbose := flag.Bool("v", false, "log connection errors")
	flag.Var(&shares, "share", "name=path[,ro][,guest][,encrypt][,noacl]; path mem: for an in-memory share, zip:file.zip to serve an archive read-only (repeatable)")
	flag.Var(&sids, "sid", "user=SID[,group SID...]: the SIDs ACLs know the user by (repeatable)")
	flag.Var(&links, "dfs", `share/link=\\server\share[\path][,...]: a DFS link and its targets (repeatable)`)
	domain := flag.String("dfs-domain", "", "name[,name...]: answer domain and DC referrals for this domain")
	dcs := flag.String("dfs-dc", "", "dc[,dc...]: the domain's controllers, for DC referrals")
	flag.Var(&namespaces, "dfs-namespace", `ns=\\server\share[,...]: a domain namespace and its root targets (repeatable)`)
	flag.Parse()

	if len(shares) == 0 {
		log.Fatal("smbserver: no -share given")
	}
	srv := &server.Server{Name: *name, Guest: *guest, Anonymous: *anonymous, RequireSigning: *sign,
		EncryptData: *encrypt, Multichannel: *multichannel, POSIX: *posix}
	if *user != "" {
		pass, ok := os.LookupEnv("SMBSERVER_PASSWORD")
		if !ok {
			log.Fatal("smbserver: -user needs $SMBSERVER_PASSWORD")
		}
		hash := ntlm.NTHash(pass)
		srv.Accounts = func(u, _ string) ([]byte, bool) {
			if strings.EqualFold(u, *user) {
				return hash, true
			}
			return nil, false
		}
	}
	if len(sids) > 0 {
		tokens := map[string][]string{}
		for _, spec := range sids {
			u, list, ok := strings.Cut(spec, "=")
			if !ok || u == "" || list == "" {
				log.Fatalf("smbserver: -sid %q: want user=SID[,SID...]", spec)
			}
			tokens[strings.ToLower(u)] = strings.Split(list, ",")
		}
		srv.Token = func(u, _ string) []string { return tokens[strings.ToLower(u)] }
	}
	if *ktPath != "" {
		kt, err := keytab.Load(*ktPath)
		if err != nil {
			log.Fatalf("smbserver: %v", err)
		}
		acc := &krb.Acceptor{Keytab: kt}
		srv.Mechs = []func() spnego.Mech{acc.Mech}
	}
	if *compress {
		srv.Compression = []uint16{smb2.CompressionLZ77, smb2.CompressionLZ77Huff, smb2.CompressionLZNT1, smb2.CompressionPatternV1}
	}
	dialects := map[string]smb2.Dialect{"2.0.2": smb2.SMB202, "2.1": smb2.SMB210, "3.0": smb2.SMB300, "3.0.2": smb2.SMB302, "3.1.1": smb2.SMB311}
	top, ok := dialects[*maxDialect]
	if !ok {
		log.Fatalf("smbserver: unknown dialect %q", *maxDialect)
	}
	for _, d := range []smb2.Dialect{smb2.SMB311, smb2.SMB302, smb2.SMB300, smb2.SMB210, smb2.SMB202} {
		if d <= top {
			srv.Dialects = append(srv.Dialects, d)
		}
	}
	var mems []*memfs.FS
	for _, spec := range shares {
		sh, mem, err := parseShare(spec)
		if err != nil {
			log.Fatalf("smbserver: %v", err)
		}
		if mem != nil {
			mems = append(mems, mem)
		}
		srv.Shares = append(srv.Shares, sh)
	}
	for _, spec := range links {
		if err := addLink(srv.Shares, spec); err != nil {
			log.Fatalf("smbserver: %v", err)
		}
	}
	if *domain != "" {
		d, err := dfsDomain(*domain, *dcs, namespaces)
		if err != nil {
			log.Fatalf("smbserver: %v", err)
		}
		srv.DFSDomain = d
	}
	if *verbose {
		srv.Logf = log.Printf
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *snapshot {
		go func() {
			t := time.NewTicker(time.Hour)
			defer t.Stop()
			for {
				for _, m := range mems {
					m.Snapshot(time.Now().UTC().Truncate(time.Second))
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe(*listen) }()
	log.Printf("smbserver: serving %d shares on %s", len(srv.Shares), *listen)
	select {
	case err := <-errc:
		log.Fatalf("smbserver: %v", err)
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		log.Printf("smbserver: shutdown: %v", err)
	}
	if err := <-errc; err != nil && !errors.Is(err, server.ErrServerClosed) {
		log.Printf("smbserver: %v", err)
	}
}

func parseShare(spec string) (*server.Share, *memfs.FS, error) {
	name, rest, ok := strings.Cut(spec, "=")
	if !ok || name == "" {
		return nil, nil, fmt.Errorf("share %q: want name=path", spec)
	}
	parts := strings.Split(rest, ",")
	sh := &server.Share{Name: name}
	for _, opt := range parts[1:] {
		switch opt {
		case "ro":
			sh.ReadOnly = true
		case "guest":
			sh.Guest = true
		case "encrypt":
			sh.Encrypt = true
		case "noacl":
			sh.NoACL = true
		default:
			return nil, nil, fmt.Errorf("share %q: unknown option %q", name, opt)
		}
	}
	var fsys vfs.FS
	var mem *memfs.FS
	switch {
	case parts[0] == "mem:":
		mem = memfs.New()
		fsys = mem
	case strings.HasPrefix(parts[0], "zip:"):
		z, err := zip.OpenReader(strings.TrimPrefix(parts[0], "zip:"))
		if err != nil {
			return nil, nil, fmt.Errorf("share %q: %w", name, err)
		}
		fsys, sh.ReadOnly = iofs.New(z), true
	default:
		root, err := osfs.New(parts[0])
		if err != nil {
			return nil, nil, fmt.Errorf("share %q: %w", name, err)
		}
		fsys = root
	}
	sh.FS = fsys
	return sh, mem, nil
}

// addLink adds a -dfs link, share/link=target[,target...], to its share.
func addLink(shares []*server.Share, spec string) error {
	where, targets, ok := strings.Cut(spec, "=")
	name, link, _ := strings.Cut(where, "/")
	if !ok || link == "" || targets == "" {
		return fmt.Errorf("dfs %q: want share/link=\\\\server\\share[\\path]", spec)
	}
	for _, sh := range shares {
		if strings.EqualFold(sh.Name, name) {
			if sh.DFS == nil {
				sh.DFS = map[string][]string{}
			}
			sh.DFS[link] = strings.Split(targets, ",")
			return nil
		}
	}
	return fmt.Errorf("dfs %q: no share %q", spec, name)
}

// dfsDomain builds the -dfs-domain, -dfs-dc and -dfs-namespace options.
func dfsDomain(names, dcs string, namespaces []string) (*server.DFSDomain, error) {
	d := &server.DFSDomain{Names: strings.Split(names, ","), Namespaces: map[string][]string{}}
	if dcs != "" {
		d.DCs = strings.Split(dcs, ",")
	}
	for _, spec := range namespaces {
		ns, targets, ok := strings.Cut(spec, "=")
		if !ok || ns == "" || targets == "" {
			return nil, fmt.Errorf("dfs-namespace %q: want ns=\\\\server\\share[,...]", spec)
		}
		d.Namespaces[ns] = strings.Split(targets, ",")
	}
	return d, nil
}
