# go-smb

An SMB2/3 client and server in Go: dialects 2.0.2 to 3.1.1, NTLMv2 and
Kerberos through SPNEGO, signing, encryption and compression. SMB1 is not
supported beyond the negotiate upgrade.

| Package | |
|---|---|
| `client` | connections, sessions, shares, files; `io/fs.FS` over a share |
| `server` | the server, serving any `vfs.FS` |
| `vfs`, `vfs/osfs`, `vfs/memfs`, `vfs/iofs` | the backend interface, a directory (confined with `os.Root`), an in-memory filesystem and a read-only adapter for any `io/fs.FS` |
| `krb` | Kerberos initiator and keytab acceptor, on gokrb5 |
| `smb2`, `dcerpc`, `ntlm`, `spnego` | wire codecs and authentication |

## Client

```go
d := &client.Dialer{Auth: &client.NTLM{User: "alice", Password: pw}}
s, err := d.Dial(ctx, "nas.example.com")
if err != nil {
	return err
}
defer s.Logoff(ctx)
sh, err := s.Mount(ctx, "data")
if err != nil {
	return err
}
b, err := sh.ReadFile(ctx, "reports/q3.pdf")
```

`sh.DirFS(ctx)` returns an `fs.FS`. `client.Anonymous{}` and `krb.New`
(a gokrb5 client) are the other authenticators. `Dialer.POSIX` asks for the
SMB3 POSIX extensions: names become case-sensitive POSIX paths, `Stat` and
`ReadDir` report modes, link counts and owner SIDs (`FileInfo.Posix`), and
`Chmod` sets the mode.

When the server ends a session with its Kerberos ticket, the client
authenticates again with the same `Authenticator` and carries on: trees and
open files are kept. A credential cache lasts only as long as its TGT.

`client.NewPool` opens UNC paths on any number of servers, one session per
server and one tree per share, and follows DFS referrals:

```go
p := client.NewPool(client.PoolOptions{
	Credentials: func(ctx context.Context, server string) (client.Authenticator, error) { ... },
	IdleTimeout: 5 * time.Minute,
})
defer p.Close()
b, err := p.ReadFile(ctx, `\\corp\dfs\reports\q3.pdf`)
```

## Server

```go
root, err := osfs.New("/srv/share")
if err != nil {
	return err
}
srv := &server.Server{
	Accounts: func(user, domain string) ([]byte, bool) { ... }, // NT hash
	Shares:   []*server.Share{{Name: "data", FS: root}},
}
return srv.ListenAndServe(":445")
```

Add `Mechs: []func() spnego.Mech{(&krb.Acceptor{Keytab: kt}).Mech}` for
Kerberos. Optional backend interfaces (`vfs.XattrFS`, `StreamFS`,
`SecurityFS`, `SnapshotFS`…) light up EAs, streams, security descriptors
and previous versions. With `SecurityFS`, NT ACLs are enforced: users get
built-in SIDs unless `Server.Token` maps them to domain SIDs, and
`Share.NoACL` turns the checks off for a share. `Share.DFS` makes a share
a DFS root whose links refer clients to other shares. `Server.POSIX` offers
the SMB3 POSIX extensions; owners come from `vfs.Info.Owner`.

Any `io/fs.FS` serves read-only through `iofs.New`: an `embed.FS`, a
`zip.Reader`, or `(*os.Root).FS()` (`os.DirFS` follows symlinks out of its
directory). Set `ReadOnly` on its share.

## Demo programs

`cmd/smbclient` drives a server from the command line; `smbclient
//host/share demo` tours every feature. `cmd/smbserver` serves directories,
in-memory shares and zip archives. Passwords come from `SMBCLIENT_PASSWORD` and
`SMBSERVER_PASSWORD`, never from flags.

## Tests

`go test ./...` runs the unit tests and the end-to-end suite against this
server. The same suite runs against other servers when their address is set:

| Target | Start | Environment |
|---|---|---|
| Samba (also the POSIX suite, on its `posix` share) | `docker build -t go-smb-samba:e2e e2e/samba && docker run -d --hostname sambahost -p 14450:445 go-smb-samba:e2e` | `SMB_E2E_SAMBA=127.0.0.1:14450` |
| MIT KDC | `docker build -t go-smb-kdc:e2e e2e/kdc && docker run -d --name go-smb-kdc -p 18888:88 go-smb-kdc:e2e`, then `docker cp go-smb-kdc:/keytab/cifs.keytab .` | `SMB_E2E_KDC=127.0.0.1:18888 SMB_E2E_KDC_KEYTAB=$PWD/cifs.keytab` |
| Samba AD | `docker build -t go-smb-samba-ad:e2e e2e/samba-ad && docker run -d --privileged --hostname dc -p 14470:445 -p 18890:88 go-smb-samba-ad:e2e` | `SMB_E2E_SAMBA_AD=127.0.0.1:14470 SMB_E2E_SAMBA_AD_KDC=127.0.0.1:18890` |
| any server | | `SMB_E2E_NAS=host SMB_E2E_NAS_USER=… SMB_E2E_NAS_PASSWORD=… SMB_E2E_NAS_SHARE=…` |
