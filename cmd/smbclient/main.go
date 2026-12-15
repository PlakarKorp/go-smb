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

// Command smbclient talks to SMB2/3 servers.
//
//	SMBCLIENT_PASSWORD=secret smbclient -user alice //host[:port]/share ls /
//	smbclient -kerberos -ccache /tmp/krb5cc_1000 //host/share demo
//
// Passwords are read from $SMBCLIENT_PASSWORD, never from the command
// line. Run without arguments for the command list; "demo" exercises the
// whole feature set in a scratch directory and leaves the share as found.
//
// File commands follow DFS referrals to whichever servers they lead to,
// with the same credentials: given //host/dfs/link, ls lists the link's
// target. Paths are relative to the path after the share, and a second
// path (mv, ln, copy) to the share the first one leads to. With -dc,
// //domain/namespace paths resolve through that domain controller.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"

	smb "github.com/PlakarKorp/go-smb/client"
	"github.com/PlakarKorp/go-smb/krb"
	"github.com/PlakarKorp/go-smb/smb2"
)

const usage = `usage: smbclient [flags] //host[:port][/share[/path]] command [args]

session:   info | shares | echo | interfaces | referral path
files:     ls [dir] | tree [dir] | stat path | cat path | get remote local
           put local remote | mkdir path | rm path | rmdir path | rmtree path
           mv old new | ln old new | symlink target link | readlink path
           chmod ro|rw path | touch path | truncate path size | glob pattern
           df | copy src dst
metadata:  streams path | eas path | setea path name value | sd path
           snapshots path | ranges path
watching:  notify dir | lock path offset length
tour:      demo

flags:
`

var (
	user     = flag.String("user", "", "user name, [domain\\]user; password in $SMBCLIENT_PASSWORD")
	anon     = flag.Bool("anonymous", false, "null session")
	kerberos = flag.Bool("kerberos", false, "authenticate with Kerberos")
	ccache   = flag.String("ccache", "", "Kerberos credential cache; otherwise log in with -user and $SMBCLIENT_PASSWORD")
	krb5conf = flag.String("krb5conf", "", "krb5.conf, $KRB5_CONFIG or /etc/krb5.conf by default")
	spn      = flag.String("spn", "", "service principal, cifs/<host> by default")
	maxProto = flag.String("max-protocol", "3.1.1", "highest dialect: 2.0.2, 2.1, 3.0, 3.0.2 or 3.1.1")
	sign     = flag.Bool("sign", false, "require signing")
	encrypt  = flag.Bool("encrypt", false, "require encryption")
	compress = flag.Bool("compress", false, "offer compression (3.1.1)")
	timeout  = flag.Duration("timeout", time.Minute, "overall deadline")
	dc       = flag.String("dc", "", "domain controller resolving //domain/namespace paths, dialed on the host's port")
)

func main() {
	flag.Usage = func() {
		fmt.Fprint(os.Stderr, usage)
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 2 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	if err := run(ctx, flag.Arg(0), flag.Arg(1), flag.Args()[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "smbclient:", err)
		os.Exit(1)
	}
}

// parseUNC splits //host[:port]/share/path into a dial address, a server
// name, a share and a path.
func parseUNC(unc string) (addr, host, share, base string, err error) {
	rest, ok := strings.CutPrefix(strings.ReplaceAll(unc, `\`, "/"), "//")
	if !ok {
		return "", "", "", "", fmt.Errorf("%q: want //host[:port][/share[/path]]", unc)
	}
	hostport, rest, _ := strings.Cut(rest, "/")
	share, base, _ = strings.Cut(strings.Trim(rest, "/"), "/")
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, "445"
	}
	return net.JoinHostPort(host, port), host, share, base, nil
}

func authenticator(host string) (smb.Authenticator, error) {
	if *anon {
		return smb.Anonymous{}, nil
	}
	if *kerberos {
		path := *krb5conf
		if path == "" {
			path = os.Getenv("KRB5_CONFIG")
		}
		if path == "" {
			path = "/etc/krb5.conf"
		}
		cfg, err := config.Load(path)
		if err != nil {
			return nil, fmt.Errorf("krb5.conf: %w", err)
		}
		var cl *client.Client
		if *ccache != "" {
			cc, err := credentials.LoadCCache(*ccache)
			if err != nil {
				return nil, fmt.Errorf("ccache: %w", err)
			}
			if cl, err = client.NewFromCCache(cc, cfg, client.DisablePAFXFAST(true)); err != nil {
				return nil, fmt.Errorf("ccache: %w", err)
			}
		} else {
			if *user == "" {
				return nil, errors.New("-kerberos needs -ccache or -user")
			}
			cl = client.NewWithPassword(*user, cfg.LibDefaults.DefaultRealm, os.Getenv("SMBCLIENT_PASSWORD"), cfg, client.DisablePAFXFAST(true))
			if err := cl.Login(); err != nil {
				return nil, fmt.Errorf("kerberos login: %w", err)
			}
		}
		a := krb.New(cl)
		a.SPN = *spn
		if a.SPN == "" {
			a.SPN = "cifs/" + host
		}
		return a, nil
	}
	domain, name, ok := strings.Cut(*user, `\`)
	if !ok {
		domain, name = "", *user
	}
	if name == "" {
		return smb.Anonymous{}, nil
	}
	return &smb.NTLM{User: name, Domain: domain, Password: os.Getenv("SMBCLIENT_PASSWORD")}, nil
}

func dialer(host string) (*smb.Dialer, error) {
	auth, err := authenticator(host)
	if err != nil {
		return nil, err
	}
	d := &smb.Dialer{Auth: auth, RequireSigning: *sign, RequireEncryption: *encrypt, ServerName: host}
	top := map[string]smb2.Dialect{"2.0.2": smb2.SMB202, "2.1": smb2.SMB210, "3.0": smb2.SMB300, "3.0.2": smb2.SMB302, "3.1.1": smb2.SMB311}[*maxProto]
	if top == 0 {
		return nil, fmt.Errorf("unknown dialect %q", *maxProto)
	}
	for _, v := range []smb2.Dialect{smb2.SMB311, smb2.SMB302, smb2.SMB300, smb2.SMB210, smb2.SMB202} {
		if v <= top {
			d.Dialects = append(d.Dialects, v)
		}
	}
	if *compress {
		d.Compression = []uint16{smb2.CompressionLZ77, smb2.CompressionLZ77Huff, smb2.CompressionLZNT1, smb2.CompressionPatternV1}
	}
	return d, nil
}

func run(ctx context.Context, unc, cmd string, args []string) error {
	addr, host, share, base, err := parseUNC(unc)
	if err != nil {
		return err
	}
	d, err := dialer(host)
	if err != nil {
		return err
	}
	switch cmd {
	case "demo":
		return demo(ctx, d, addr, share)
	case "info", "shares", "echo", "interfaces", "referral":
	default:
		if share == "" {
			return fmt.Errorf("%s needs a share in the path", cmd)
		}
		return poolCmd(ctx, d, addr, `//`+host+`/`+share+`/`+base, cmd, args)
	}
	s, err := d.Dial(ctx, addr)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }() // read-only or already reported
	switch cmd {
	case "info":
		return info(ctx, s)
	case "shares":
		return shares(ctx, s)
	case "echo":
		start := time.Now()
		if err := s.Echo(ctx); err != nil {
			return err
		}
		fmt.Println("echo", time.Since(start))
		return nil
	case "interfaces":
		ifs, err := s.Interfaces(ctx)
		if err != nil {
			return err
		}
		for _, i := range ifs {
			fmt.Printf("%d\t%s\t%d Mb/s\tcap %#x\n", i.IfIndex, net.IP(i.IP), i.LinkSpeed/1e6, i.Capability)
		}
		return nil
	case "referral":
		if len(args) != 1 {
			return errors.New("referral path")
		}
		refs, err := s.Referrals(ctx, args[0])
		if err != nil {
			return err
		}
		for _, r := range refs {
			target := r.Target
			if r.Flags&smb2.DFSReferralNameList != 0 {
				target = strings.Join(r.Names, " ")
			}
			fmt.Printf("%s -> %s (ttl %ds)\n", r.Path, target, r.TTL)
		}
		return nil
	}
	return fmt.Errorf("unknown command %q", cmd)
}

// poolCmd runs a file command through a pool, so that the path argument
// that picks the share follows DFS referrals. Every server the referrals
// lead to gets the same credentials and is dialed on the first one's port.
func poolCmd(ctx context.Context, d *smb.Dialer, addr, root, cmd string, args []string) error {
	_, host, _, _, _ := parseUNC(root) // root was built from a parsed path
	_, port, _ := net.SplitHostPort(addr)
	p := smb.NewPool(smb.PoolOptions{
		Dialer: *d,
		DC:     *dc,
		Credentials: func(_ context.Context, server string) (smb.Authenticator, error) {
			if strings.EqualFold(server, host) {
				return d.Auth, nil
			}
			return authenticator(server)
		},
		Addr: func(server string) string {
			if strings.EqualFold(server, host) {
				return addr
			}
			return net.JoinHostPort(server, port)
		},
	})
	defer func() { _ = p.Close() }() // read-only or already reported
	i := 0
	switch cmd {
	case "put", "symlink", "chmod":
		i = 1
	}
	rel := ""
	if i < len(args) {
		rel = args[i]
	}
	sh, name, err := p.Resolve(ctx, root+"/"+rel)
	if err != nil {
		return err
	}
	if name == "" {
		name = "."
	}
	args = slices.Clone(args)
	if i < len(args) {
		args[i] = name
	} else if i == 0 && name != "." {
		args = append(args, name)
	}
	return fileCmd(ctx, sh, cmd, args)
}

func info(ctx context.Context, s *smb.Session) error {
	fmt.Printf("dialect\t%s\ncipher\t%#x\nsigning\t%#x (signed %v)\nencrypted\t%v\nguest\t%v\nanonymous\t%v\n",
		s.Dialect(), s.Cipher(), s.SigningAlgorithm(), s.Signed(), s.Encrypted(), s.IsGuest(), s.IsAnonymous())
	si, err := s.ServerInfo(ctx)
	if err != nil {
		fmt.Println("server info\tunavailable:", err)
		return nil
	}
	fmt.Printf("server\t%s %d.%d %q\n", si.Name, si.VersionMajor, si.VersionMinor, si.Comment)
	return nil
}

func shares(ctx context.Context, s *smb.Session) error {
	list, err := s.ListShares(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	for _, sh := range list {
		_, _ = fmt.Fprintf(w, "%s\t%#x\t%s\n", sh.Name, sh.Type, sh.Comment)
	}
	return w.Flush()
}

func need(args []string, n int, form string) error {
	if len(args) != n {
		return fmt.Errorf("usage: %s", form)
	}
	return nil
}

func fileCmd(ctx context.Context, sh *smb.Share, cmd string, args []string) error {
	dir := "."
	if len(args) > 0 {
		dir = args[0]
	}
	switch cmd {
	case "ls":
		ents, err := sh.ReadDir(ctx, dir)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
		for _, e := range ents {
			fi, err := e.Info()
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", fi.Mode(), fi.Size(), fi.ModTime().Format(time.DateTime), e.Name())
		}
		return w.Flush()
	case "tree":
		return sh.WalkDir(ctx, dir, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			fmt.Println(p)
			return nil
		})
	case "glob":
		if err := need(args, 1, "glob pattern"); err != nil {
			return err
		}
		m, err := sh.Glob(ctx, args[0])
		for _, p := range m {
			fmt.Println(p)
		}
		return err
	case "df":
		st, err := sh.Statfs(ctx, ".")
		if err != nil {
			return err
		}
		unit := uint64(st.SectorsPerAllocationUnit) * uint64(st.BytesPerSector)
		fmt.Printf("total %d MiB, free %d MiB\n", st.TotalAllocationUnits*unit>>20, st.CallerAvailableUnits*unit>>20)
		return nil
	}
	if len(args) == 0 {
		return fmt.Errorf("%s: missing path", cmd)
	}
	p := args[0]
	switch cmd {
	case "stat":
		fi, err := sh.Lstat(ctx, p)
		if err != nil {
			return err
		}
		fmt.Printf("%s\t%d bytes\t%s\tmode %s\n", fi.Name(), fi.Size(), fi.ModTime().Format(time.RFC3339Nano), fi.Mode())
		return nil
	case "cat":
		f, err := sh.Open(ctx, p)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }() // read-only or already reported
		_, err = io.Copy(os.Stdout, f)
		return err
	case "get":
		if err := need(args, 2, "get remote local"); err != nil {
			return err
		}
		return get(ctx, sh, p, args[1])
	case "put":
		if err := need(args, 2, "put local remote"); err != nil {
			return err
		}
		return put(ctx, sh, p, args[1])
	case "mkdir":
		return sh.MkdirAll(ctx, p, 0o755)
	case "rm", "rmdir":
		return sh.Remove(ctx, p)
	case "rmtree":
		return sh.RemoveAll(ctx, p)
	case "mv":
		if err := need(args, 2, "mv old new"); err != nil {
			return err
		}
		return sh.Rename(ctx, p, args[1])
	case "ln":
		if err := need(args, 2, "ln old new"); err != nil {
			return err
		}
		return sh.Link(ctx, p, args[1])
	case "symlink":
		if err := need(args, 2, "symlink target link"); err != nil {
			return err
		}
		return sh.Symlink(ctx, p, args[1])
	case "readlink":
		t, err := sh.Readlink(ctx, p)
		if err == nil {
			fmt.Println(t)
		}
		return err
	case "chmod":
		if err := need(args, 2, "chmod ro|rw path"); err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if p == "ro" {
			mode = 0o444
		}
		return sh.Chmod(ctx, args[1], mode)
	case "touch":
		if _, err := sh.Stat(ctx, p); errors.Is(err, fs.ErrNotExist) {
			return sh.WriteFile(ctx, p, nil, 0o644)
		}
		now := time.Now()
		return sh.Chtimes(ctx, p, now, now)
	case "truncate":
		if err := need(args, 2, "truncate path size"); err != nil {
			return err
		}
		n, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return err
		}
		return sh.Truncate(ctx, p, n)
	case "copy":
		if err := need(args, 2, "copy src dst"); err != nil {
			return err
		}
		n, err := serverCopy(ctx, sh, p, args[1])
		if err == nil {
			fmt.Printf("copied %d bytes server-side\n", n)
		}
		return err
	}
	return handleCmd(ctx, sh, cmd, args)
}

// handleCmd runs the commands that work on an open handle.
func handleCmd(ctx context.Context, sh *smb.Share, cmd string, args []string) error {
	f, err := sh.OpenFile(ctx, args[0], os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // read-only or already reported
	switch cmd {
	case "streams":
		ss, err := f.Streams(ctx)
		for _, s := range ss {
			fmt.Printf("%s\t%d\n", s.Name, s.Size)
		}
		return err
	case "eas":
		eas, err := f.EAs(ctx)
		for _, ea := range eas {
			fmt.Printf("%s=%q\n", ea.Name, ea.Value)
		}
		return err
	case "setea":
		if err := need(args, 3, "setea path name value"); err != nil {
			return err
		}
		w, err := sh.OpenFile(ctx, args[0], os.O_RDWR, 0)
		if err != nil {
			return err
		}
		if err := w.SetEAs(ctx, []smb2.EA{{Name: args[1], Value: []byte(args[2])}}); err != nil {
			_ = w.Close() // the SetEAs error is the one to report
			return err
		}
		return w.Close()
	case "sd":
		sd, err := f.SecurityDescriptor(ctx, smb2.OwnerSecurityInformation|smb2.GroupSecurityInformation|smb2.DACLSecurityInformation)
		if err == nil {
			fmt.Println(hex.Dump(sd))
		}
		return err
	case "snapshots":
		toks, err := f.Snapshots(ctx)
		for _, t := range toks {
			fmt.Println(t)
		}
		return err
	case "ranges":
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		rs, err := f.AllocatedRanges(ctx, 0, fi.Size())
		for _, r := range rs {
			fmt.Printf("%d+%d\n", r.Offset, r.Length)
		}
		return err
	case "notify":
		for {
			evs, err := f.Notify(ctx, smb2.FileNotifyChangeFileName|smb2.FileNotifyChangeDirName|smb2.FileNotifyChangeLastWrite|smb2.FileNotifyChangeSize, true)
			if err != nil {
				return err
			}
			for _, e := range evs {
				fmt.Printf("action %d\t%s\n", e.Action, e.Name)
			}
		}
	case "lock":
		if err := need(args, 3, "lock path offset length"); err != nil {
			return err
		}
		off, err1 := strconv.ParseUint(args[1], 10, 64)
		n, err2 := strconv.ParseUint(args[2], 10, 64)
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		if err := f.Lock(ctx, off, n, false, true); err != nil {
			return err
		}
		fmt.Println("locked; interrupt to release")
		<-ctx.Done()
		return f.Unlock(context.Background(), off, n)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func get(ctx context.Context, sh *smb.Share, remote, local string) error {
	f, err := sh.Open(ctx, remote)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // read-only or already reported
	out, err := os.Create(local)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, f)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		fmt.Printf("%s: %d bytes\n", local, n)
	}
	return err
}

func put(ctx context.Context, sh *smb.Share, local, remote string) error {
	in, err := os.Open(local)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }() // read-only or already reported
	f, err := sh.OpenFile(ctx, remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, in)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		fmt.Printf("%s: %d bytes\n", remote, n)
	}
	return err
}

func serverCopy(ctx context.Context, sh *smb.Share, src, dst string) (int64, error) {
	in, err := sh.Open(ctx, src)
	if err != nil {
		return 0, err
	}
	defer func() { _ = in.Close() }() // read-only or already reported
	fi, err := in.Stat()
	if err != nil {
		return 0, err
	}
	out, err := sh.OpenFile(ctx, dst, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}
	n, err := in.CopyTo(ctx, out, 0, 0, fi.Size())
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// demo walks through the feature set in a scratch directory, reporting
// each step; steps a server does not support are reported, not fatal.
func demo(ctx context.Context, d *smb.Dialer, addr, share string) error {
	if share == "" {
		return errors.New("demo needs a share in the path")
	}
	breaks := make(chan any, 8)
	d.Breaks = func(b any) {
		select {
		case breaks <- b:
		default:
		}
	}
	s, err := d.Dial(ctx, addr)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }() // read-only or already reported
	step := func(name string, err error, detail string) {
		mark := "ok  "
		if err != nil {
			mark, detail = "FAIL", err.Error()
		}
		fmt.Printf("%s %-22s %s\n", mark, name, detail)
	}
	step("session", nil, fmt.Sprintf("dialect %s, cipher %#x, signing %#x, encrypted %v", s.Dialect(), s.Cipher(), s.SigningAlgorithm(), s.Encrypted()))
	step("echo", s.Echo(ctx), "")
	if list, err := s.ListShares(ctx); err == nil {
		names := make([]string, len(list))
		for i, l := range list {
			names[i] = l.Name
		}
		step("srvsvc share list", nil, strings.Join(names, " "))
	} else {
		step("srvsvc share list", err, "")
	}
	if ifs, err := s.Interfaces(ctx); err == nil {
		step("network interfaces", nil, fmt.Sprint(len(ifs), " advertised"))
	} else {
		step("network interfaces", err, "")
	}

	sh, err := s.Mount(ctx, share)
	if err != nil {
		return err
	}
	dir := fmt.Sprintf("smbclient-demo-%d", time.Now().UnixNano())
	if err := sh.Mkdir(ctx, dir, 0o755); err != nil {
		return err
	}
	defer func() { step("cleanup", sh.RemoveAll(context.Background(), dir), dir) }()
	p := func(name string) string { return dir + "/" + name }

	data := bytes.Repeat([]byte("go-smb demo "), 1<<16)
	step("write 768 KiB", sh.WriteFile(ctx, p("a"), data, 0o644), "")
	got, err := sh.ReadFile(ctx, p("a"))
	if err == nil && !bytes.Equal(got, data) {
		err = errors.New("content differs")
	}
	step("read back", err, "")
	step("mkdir -p", sh.MkdirAll(ctx, p("x/y/z"), 0o755), "")
	step("rename", sh.Rename(ctx, p("a"), p("x/b")), "")
	step("hard link", sh.Link(ctx, p("x/b"), p("x/c")), "")
	step("symlink", sh.Symlink(ctx, "b", p("x/l")), "")
	if t, err := sh.Readlink(ctx, p("x/l")); err == nil {
		step("readlink", nil, t)
	} else {
		step("readlink", err, "")
	}
	step("chtimes", sh.Chtimes(ctx, p("x/b"), time.Unix(1e9, 0), time.Unix(1e9, 0)), "")
	step("truncate", sh.Truncate(ctx, p("x/b"), 4096), "")
	if m, err := sh.Glob(ctx, p("x/*")); err == nil {
		step("glob", nil, strings.Join(m, " "))
	} else {
		step("glob", err, "")
	}
	n := 0
	err = sh.WalkDir(ctx, dir, func(string, fs.DirEntry, error) error { n++; return nil })
	step("walk", err, fmt.Sprint(n, " entries"))
	if st, err := sh.Statfs(ctx, "."); err == nil {
		step("statfs", nil, fmt.Sprintf("%d free units", st.CallerAvailableUnits))
	} else {
		step("statfs", err, "")
	}
	n64, err := serverCopy(ctx, sh, p("x/b"), p("copy"))
	step("server-side copy", err, fmt.Sprint(n64, " bytes"))

	step("alternate stream", sh.WriteFile(ctx, p("x/b:meta"), []byte("stream data"), 0o644), "")
	demoHandle(ctx, sh, p("x/b"), step)
	demoNotify(ctx, sh, dir, p, step)
	demoLease(ctx, d, addr, share, sh, p("lease"), breaks, step)
	demoDurable(ctx, d, addr, share, p("durable"), step)
	step("chmod read-only", sh.Chmod(ctx, p("x/c"), 0o444), "")
	step("chmod read-write", sh.Chmod(ctx, p("x/c"), 0o644), "")
	demoPosix(ctx, d, addr, share, dir, step)
	return nil
}

// demoPosix shows the SMB3 POSIX extensions, on a session of their own:
// they change how every name is read.
func demoPosix(ctx context.Context, d *smb.Dialer, addr, share, dir string, step stepFunc) {
	pd := *d
	pd.POSIX, pd.Breaks = true, nil
	s, err := pd.Dial(ctx, addr)
	if err == nil && !s.POSIX() {
		err = errors.New("not offered")
	}
	if err != nil {
		step("POSIX extensions", err, "")
		return
	}
	defer func() { _ = s.Logoff(context.Background()) }() // the demo is done
	sh, err := s.Mount(ctx, share)
	if err != nil {
		step("POSIX extensions", err, "")
		return
	}
	step("POSIX extensions", nil, "negotiated")
	name := dir + "/posix:Name"
	step("POSIX create 0640", sh.WriteFile(ctx, name, []byte("posix"), 0o640), name)
	step("POSIX chmod 0600", sh.Chmod(ctx, name, 0o600), "")
	if st, err := sh.Stat(ctx, name); err == nil {
		p := st.(*smb.FileInfo).Posix()
		step("POSIX stat", nil, fmt.Sprintf("%v links %d owner %s group %s", st.Mode(), p.NumberOfLinks, smb2.SIDString(p.Owner), smb2.SIDString(p.Group)))
	} else {
		step("POSIX stat", err, "")
	}
	step("POSIX remove", sh.Remove(ctx, name), "") // the tour's own cleanup cannot name it
}

type stepFunc func(name string, err error, detail string)

func demoHandle(ctx context.Context, sh *smb.Share, name string, step stepFunc) {
	f, err := sh.OpenFile(ctx, name, os.O_RDWR, 0)
	if err != nil {
		step("open", err, "")
		return
	}
	defer func() { _ = f.Close() }() // read-only or already reported
	if ss, err := f.Streams(ctx); err == nil {
		step("list streams", nil, fmt.Sprint(len(ss), " streams"))
	} else {
		step("list streams", err, "")
	}
	step("set EA", f.SetEAs(ctx, []smb2.EA{{Name: "user.demo", Value: []byte("1")}}), "")
	if eas, err := f.EAs(ctx); err == nil {
		step("read EAs", nil, fmt.Sprint(len(eas), " EAs"))
	} else {
		step("read EAs", err, "")
	}
	if sd, err := f.SecurityDescriptor(ctx, smb2.OwnerSecurityInformation|smb2.DACLSecurityInformation); err == nil {
		step("security descriptor", nil, fmt.Sprint(len(sd), " bytes"))
	} else {
		step("security descriptor", err, "")
	}
	step("byte-range lock", f.Lock(ctx, 0, 100, true, false), "")
	step("unlock", f.Unlock(ctx, 0, 100), "")
	step("sparse", f.SetSparse(ctx, true), "")
	step("zero range", f.ZeroRange(ctx, 0, 4096), "")
	if rs, err := f.AllocatedRanges(ctx, 0, 4096); err == nil {
		step("allocated ranges", nil, fmt.Sprint(rs))
	} else {
		step("allocated ranges", err, "")
	}
	if toks, err := f.Snapshots(ctx); err == nil {
		step("previous versions", nil, fmt.Sprint(len(toks), " snapshots"))
	} else {
		step("previous versions", err, "")
	}
}

func demoNotify(ctx context.Context, sh *smb.Share, dir string, p func(string) string, step stepFunc) {
	d, err := sh.Open(ctx, dir)
	if err != nil {
		step("change notify", err, "")
		return
	}
	defer func() { _ = d.Close() }() // read-only or already reported
	type result struct {
		evs []smb2.NotifyEvent
		err error
	}
	ch := make(chan result, 1)
	nctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	go func() {
		evs, err := d.Notify(nctx, smb2.FileNotifyChangeFileName, false)
		ch <- result{evs, err}
	}()
	// The watch is armed once the server holds the request; retry the
	// change until it is seen.
	var r result
	for i := 0; ; i++ {
		_ = sh.WriteFile(ctx, p(fmt.Sprintf("n%d", i)), nil, 0o644)
		select {
		case r = <-ch:
		case <-time.After(100 * time.Millisecond):
			continue
		}
		break
	}
	step("change notify", r.err, fmt.Sprint(r.evs))
}

func demoLease(ctx context.Context, d *smb.Dialer, addr, share string, sh *smb.Share, name string, breaks <-chan any, step stepFunc) {
	key := smb2.GUID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	f, err := sh.Create(ctx, name, &smb.OpenOptions{DesiredAccess: smb2.GenericRead | smb2.GenericWrite,
		ShareAccess: smb2.FileShareRead | smb2.FileShareWrite | smb2.FileShareDelete, CreateDisposition: smb2.FileOverwriteIf,
		Lease: smb2.LeaseReadCaching | smb2.LeaseWriteCaching | smb2.LeaseHandleCaching, LeaseKey: key})
	if err != nil {
		step("lease RWH", err, "")
		return
	}
	defer func() { _ = f.Close() }() // read-only or already reported
	step("lease RWH", nil, fmt.Sprintf("granted %#x", f.Lease()))
	other := *d
	other.Breaks, other.ClientGUID = nil, smb2.GUID{}
	s2, err := other.Dial(ctx, addr)
	if err != nil {
		step("lease break", err, "")
		return
	}
	defer func() { _ = s2.Close() }() // read-only or already reported
	sh2, err := s2.Mount(ctx, share)
	if err != nil {
		step("lease break", err, "")
		return
	}
	done := make(chan error, 1)
	go func() {
		g, err := sh2.OpenFile(ctx, name, os.O_RDWR, 0)
		if err == nil {
			err = g.Close()
		}
		done <- err
	}()
	select {
	case b := <-breaks:
		if lb, ok := b.(*smb2.LeaseBreakNotification); ok {
			step("lease break", sh.AckLeaseBreak(ctx, lb.LeaseKey, lb.NewLeaseState), fmt.Sprintf("%#x -> %#x", lb.CurrentLeaseState, lb.NewLeaseState))
		} else {
			step("lease break", nil, fmt.Sprintf("%T", b))
		}
	case err := <-done:
		step("lease break", err, "no break needed")
		return
	case <-time.After(5 * time.Second):
		step("lease break", errors.New("no break within 5s"), "")
	}
	step("second opener", <-done, "")
}

func demoDurable(ctx context.Context, d *smb.Dialer, addr, share, name string, step stepFunc) {
	cd := *d
	cd.Breaks = nil
	cd.ClientGUID = smb2.GUID{0x60, 0x5b, 0x1d, 0xe0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	s1, err := cd.Dial(ctx, addr)
	if err != nil {
		step("durable handle", err, "")
		return
	}
	sh1, err := s1.Mount(ctx, share)
	if err != nil {
		step("durable handle", err, "")
		return
	}
	f, err := sh1.Create(ctx, name, &smb.OpenOptions{DesiredAccess: smb2.GenericRead | smb2.GenericWrite,
		ShareAccess: smb2.FileShareRead, CreateDisposition: smb2.FileOverwriteIf, Durable: true,
		Lease: smb2.LeaseReadCaching | smb2.LeaseHandleCaching, LeaseKey: smb2.GUID{9, 9, 9}})
	if err != nil || !f.Durable() {
		step("durable handle", errors.Join(err, errors.New("not granted")), "")
		_ = s1.Close()
		return
	}
	_, _ = f.WriteAt([]byte("survives"), 0)
	_ = s1.Close() // drop the connection without closing the handle
	s2, err := cd.Dial(ctx, addr)
	if err != nil {
		step("durable reconnect", err, "")
		return
	}
	defer func() { _ = s2.Close() }() // read-only or already reported
	sh2, err := s2.Mount(ctx, share)
	if err != nil {
		step("durable reconnect", err, "")
		return
	}
	g, err := sh2.Reopen(ctx, f)
	if err != nil {
		step("durable reconnect", err, "")
		return
	}
	buf := make([]byte, 8)
	_, err = g.ReadAt(buf, 0)
	step("durable reconnect", errors.Join(err, g.Close()), string(buf))
}
