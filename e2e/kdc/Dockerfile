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

# A throwaway MIT KDC for the e2e tests: realm GOSMB.TEST, user testuser
# (password testpass) and the service principals cifs/localhost and
# cifs/127.0.0.1 and cifs/host.docker.internal, exported to /keytab/cifs.keytab.
FROM alpine:3.22
RUN apk add --no-cache krb5 krb5-server
COPY krb5.conf /etc/krb5.conf
COPY kdc.conf /var/lib/krb5kdc/kdc.conf
ENV KRB5_KDC_PROFILE=/var/lib/krb5kdc/kdc.conf
RUN kdb5_util create -s -r GOSMB.TEST -P masterpass \
 && kadmin.local -q "addprinc -pw testpass testuser" \
 && kadmin.local -q "addprinc -randkey cifs/localhost" \
 && kadmin.local -q "addprinc -randkey cifs/127.0.0.1" \
 && kadmin.local -q "addprinc -randkey cifs/host.docker.internal" \
 && mkdir /keytab \
 && kadmin.local -q "ktadd -k /keytab/cifs.keytab cifs/localhost cifs/127.0.0.1 cifs/host.docker.internal"
EXPOSE 88
CMD ["krb5kdc", "-n"]
