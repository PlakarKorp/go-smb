#!/bin/sh

# Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
set -e
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
	rm -f /etc/samba/smb.conf
	samba-tool domain provision --realm=GOSMBAD.TEST --domain=GOSMBAD --server-role=dc \
		--dns-backend=NONE --adminpass='Adminpass1!' --host-name=dc >/dev/null
	samba-tool domain passwordsettings set --complexity=off >/dev/null
	samba-tool user create testuser 'Testpass1!' >/dev/null
	samba-tool user setexpiry testuser --noexpiry >/dev/null
	mkdir -p /share && chmod 0777 /share
	printf '[data]\n\tpath = /share\n\tread only = no\n\tvfs objects = dfs_samba4 acl_xattr streams_xattr\n' >> /etc/samba/smb.conf
	printf '[libdefaults]\n\tdefault_realm = GOSMBAD.TEST\n\tdns_lookup_kdc = false\n[realms]\n\tGOSMBAD.TEST = {\n\t\tkdc = 127.0.0.1\n\t}\n' > /etc/krb5.conf
fi
exec samba -F --debug-stdout -d 1
