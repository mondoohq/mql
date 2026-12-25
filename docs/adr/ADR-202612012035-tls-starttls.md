# ADR-202612012035: STARTTLS in the `tls` resource

## Status

Proposed. Date: 2026-12-01, revised 2026-12-21. Deciders: mql provider owners. Consulted: cnspec policy maintainers.

Revision 2026-12-21: `main` meanwhile added the `smtp` resource, the field
`tls.startTls` and a connection hook `tlsshake.Tester.StartTLS` for SMTP
(network provider 14.5.1). This ADR now builds on that model: the protocol is
named explicitly and never derived from the port, and the decisions that
assumed a port convention (former 3, 4, 5 and 8) are withdrawn, see
"Alternatives considered".

## Context

The `tls` resource of the network provider inspects an endpoint that speaks TLS
from the first byte: accepted versions, cipher suites, the certificate chain and,
through one Go standard library handshake, the negotiated version, cipher and
key-exchange group. `negotiatedGroup` reports hybrid post-quantum groups such as
`X25519MLKEM768`.

A large share of TLS endpoints does not start with TLS. Mail and directory
services open in cleartext and upgrade on request: SMTP on 25 and 587, IMAP on
143, POP3 on 110, LDAP on 389. On those ports `tls` reports nothing, because the
first bytes it sends are a ClientHello and the server answers with a protocol
greeting. An inventory of the cryptography a network offers therefore has no
version, cipher, certificate or post-quantum statement for any of these ports.

The resource has two handshake paths, and both dial the socket themselves:

- `tlsshake.Tester` writes its own ClientHello to enumerate versions, ciphers and
  extensions and to collect the certificates. It already separates the dial from
  the handshake: `testTLS` dials, `testTLSWithConn` works on an open connection.
- `mqlTls.getConnectionState` calls `tls.DialWithDialer` once and feeds
  `negotiatedGroup`, `negotiatedVersion` and `negotiatedCipher`.

Measured on 2026-12-01 against Postfix 3.10.6, Dovecot 2.4.2 and OpenLDAP 2.6.10
on Ubuntu 26.04 (OpenSSL 3.5.5), one ECDSA P-256 certificate on all services,
client Go 1.27 `crypto/tls` with its default configuration:

| Service | Cleartext exchange before the handshake | Negotiated |
| --- | --- | --- |
| Postfix, 25 and 587 | `220 localhost ESMTP Postfix (Ubuntu)`; `EHLO` answered with eleven `250` lines, one of them `250-STARTTLS`; `STARTTLS` answered with `220 2.0.0 Ready to start TLS` | TLS 1.3, `X25519` |
| Postfix with `tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1` | the same | TLS 1.3, `X25519MLKEM768` |
| Postfix with `smtpd_tls_security_level = none` | `EHLO` reply has no `STARTTLS` line; `STARTTLS` answered with `502 5.5.1 Error: command not implemented` | none |
| Dovecot IMAP, 143 | `* OK [CAPABILITY IMAP4rev1 ... STARTTLS LOGINDISABLED] Dovecot ready.`; `a2 STARTTLS` answered with `a2 OK Begin TLS negotiation now.` | TLS 1.3, `X25519MLKEM768` |
| Dovecot POP3, 110 | `+OK Dovecot ready.`; `CAPA` lists `STLS`; `STLS` answered with `+OK Begin TLS negotiation now.` | TLS 1.3, `X25519MLKEM768` |
| Dovecot 2.4.1 with `ssl = no` (Debian trixie, measured 2026-12-21), 143 and 110 | the IMAP greeting and the POP3 `CAPA` list are the ones above without `STARTTLS` and `STLS`; asked anyway, `a2 STARTTLS` is answered with `a2 BAD TLS support isn't enabled.` and `STLS` with `-ERR TLS support isn't enabled.` | none |
| OpenLDAP, 389 | extended request `1.3.6.1.4.1.1466.20037` (31 bytes) answered with an extended response of 14 bytes, `resultCode` 0 | TLS 1.3, `X25519MLKEM768` |
| OpenLDAP without a certificate | the same request answered with `resultCode` 2, `unsupported extended operation` | none |
| Samba 4.22.11 Active Directory domain controller (Debian trixie, measured 2026-12-21), 389 | the same request answered with an extended response of 38 bytes: `resultCode` 0 followed by the `responseName` `1.3.6.1.4.1.1466.20037` | TLS 1.3, `secp384r1` |

Three facts from this measurement shape the decision:

- A stock Postfix 3.10 on OpenSSL 3.5 does not offer a hybrid group, a stock
  Dovecot and OpenLDAP on the same host do. The answer differs per service on one
  machine, so it has to be measured per port.
- After the server's go-ahead line no further cleartext byte was buffered on any
  of the four protocols. The TLS handshake can start on the same connection.
- A server that does not offer the upgrade says so in the protocol (no capability,
  `502`, `resultCode` 2). That is a result, not a failure of the scan.

## Decision

1. **One package negotiates the cleartext upgrade, for every caller.**
   `providers/network/resources/tlsshake/starttls` exports `Negotiate(conn,
   protocol)`, which runs the exchange on an open `net.Conn` and returns when
   the next byte belongs to TLS, and `Upgrade(protocol)`, which returns it as
   the `func(net.Conn) error` that `tlsshake.Tester.StartTLS` and the dial
   helpers of `tls.go` take. The `tls` resource, `smtp.tls` and scanners that
   use `tlsshake` as a library go through the same code; the SMTP exchange that
   `smtp.go` carried moves into the package.
2. **Four protocols:** `smtp` (RFC 3207), `imap` (RFC 9051), `pop3` (RFC 2595)
   and `ldap` (RFC 4511, StartTLS extended operation). The LDAP request is a
   fixed 31-byte message and the response is read with a minimal BER decoder for
   the message envelope and `resultCode`; no LDAP library is added.
   The decoder reads a definite length in the short form and in a long form
   of up to four length octets (`30 84 00 00 00 20`), because BER leaves the
   form to the encoder; the content of the message stays bounded at 4096
   bytes, and the indefinite form is refused. OpenLDAP and Samba answer in
   the short form. A Windows Server 2022 domain controller, measured on
   2026-12-23, writes the lengths of the envelope and of the ExtendedResponse
   in the four-octet form (`30 84 00 00 00 28 02 01 01 78 84 00 00 00 1f ...`),
   with a certificate (resultCode 0) and without one (resultCode 52,
   unavailable); the two-octet reader refused both as malformed. The other
   long forms are covered by hand-built responses (added 2026-12-23).
3. **The protocol is named, never guessed.** `tls.startTls` keeps the meaning
   it has on `main`: empty for TLS from the first byte, otherwise the protocol
   that upgrades the connection. It can now be set at init for every protocol,
   `tls("mail.example.com:143", startTls: "imap")`, and `initTls` refuses any
   other value before it dials. `smtp.tls` sets it as before. The value is part
   of the resource identity (as on `main`).
4. **There is no fallback.** A `tls` with `startTls` set is never retried with
   a plain ClientHello, and the reverse.
5. **A port convention is offered as a hint, not applied.**
   `starttls.ForPort` maps 25 and 587 to `smtp`, 143 to `imap`, 110 to `pop3`
   and 389 to `ldap`, for scanners that choose the protocol per discovered port.
   The `tls` resource does not consult it.
6. **A refused upgrade and a malformed reply are distinguishable.** The package
   returns `ErrNotOffered` when the server answers within its protocol and does
   not offer or refuses the upgrade, and `ErrMalformed` for a reply that is not
   valid for the protocol or exceeds the reader's bounds. Callers that report
   "no TLS on this endpoint" use the first; everything else is an error.
   An SMTP server that turns the session away before the upgrade is a
   question (a greeting or `EHLO` reply that is not a success) is a third
   case, `ErrRefused`, and its error carries the server's reply. Measured on
   Postfix 3.10.13 (2026-12-21): a server over its connection count or rate
   limit greets with `421 4.7.0 ... too many connections`, and one that
   rejects the client greets with `554 5.7.1 ... Client host rejected`. Both
   servers offer `STARTTLS` to a client they accept, so reporting them as
   "does not offer the upgrade" would be wrong. A refused `STARTTLS` command
   stays `ErrNotOffered`, with the reply in the message.
   IMAP and POP3 have the same case. Measured on Dovecot 2.4.1 (2026-12-21)
   with `process_limit = 2` and `client_limit = 1` on its login services:
   every client is greeted, and when a new connection finds the limit
   reached, Dovecot ends the oldest session that has not logged in with
   `* BYE Connection queue full` or `-ERR Connection queue full` and closes
   it. An IMAP `BYE`, a POP3 `-ERR` greeting, and a POP3 `-ERR` after which
   the server closes the connection are `ErrRefused` with that line. A full
   scan of that Dovecot through `tls` completed with the same result as
   against an unlimited one, so the lines were read with a plain socket that
   opened five connections; no scan ran into them.
7. **The exchange sends nothing that identifies the scanned organization and
   never authenticates.** SMTP sends `EHLO` with the address literal of the
   local end (RFC 5321 4.1.4, as `smtp` on `main` does) and `STARTTLS`, IMAP
   sends `STARTTLS` (and `CAPABILITY` first when the greeting carries no
   capabilities), POP3 sends `CAPA` and `STLS`, LDAP sends the extended request.
   No `MAIL`, `LOGIN`, `USER` or bind is ever sent.
8. **The exchange keeps the time budget of `main`** (`tlsshake.StartTLSTimeout`,
   30 seconds per connection), separate from the connect timeout, because mail
   servers delay their greeting on purpose.

Out of scope, each with its own decision later:

- Several ports of one host in one `tls` scan. Today the default `tls` of an asset
  is one host and one port.
- Other upgrade protocols: FTP `AUTH TLS`, XMPP, PostgreSQL `SSLRequest`, MySQL.
  They fit the same function and are added when a check needs them. FTP,
  XMPP and PostgreSQL were added by ADR-202612231552.
- A CLI flag for the protocol. The init argument covers the known cases; a
  flag is a public interface and is added only on a concrete need.

### Implementation

- `providers/network/resources/tlsshake/starttls/starttls.go`: `Negotiate`,
  `Upgrade`, `Valid`, `ForPort`, `EHLOName`, one function per protocol, a line
  reader bounded to 4096 bytes per line and 64 lines per reply, `ErrNotOffered`,
  `ErrRefused` and `ErrMalformed`.
- `tls.go`: `initTls` validates `startTls`; `upgrade()` returns
  `starttls.Upgrade(startTls)`. The dial helpers and the `Tester.StartTLS` hook
  of `main` are unchanged.
- `smtp.go`: uses `starttls.EHLOName`; its own STARTTLS function is gone.
- `network.lr`: `init(target string, startTls? string)` on `tls`, the field
  description lists the four values. No new field, so no `.lr.versions` entry.
- `tlsshake/starttls/starttlstest`: the in-process servers the tests use, with
  the measured exchanges as named scripts.

### Tests

Tests live in the `_test.go` file of the source file they exercise
(`starttls_test.go`, `tlsshake_test.go`, `tls_internal_test.go`) and run in
process. No new test reaches the network.

A fake server per protocol listens on `127.0.0.1:0`, replays a scripted cleartext
exchange and then hands the connection to a `crypto/tls` server with a test
certificate. The Go server offers `X25519MLKEM768`, so the same test asserts the
upgrade and the negotiated group.

Measured cases, with the server lines copied from the exchange in the Context
table and labelled `// Measured: <product, version>, Ubuntu 26.04, 2026-12-01`:

| Case | Asserts |
| --- | --- |
| Postfix `EHLO` reply with eleven continuation lines, then `220 2.0.0 Ready to start TLS` | upgrade succeeds, `negotiatedGroup == "X25519MLKEM768"` |
| Postfix with a server limited to `X25519` | `negotiatedGroup == "X25519"` |
| Postfix without `STARTTLS` in the reply and `502 5.5.1` on the command | TLS not enabled, negotiated fields null, no error |
| Dovecot IMAP greeting with capabilities, `a2 OK Begin TLS negotiation now.` | upgrade succeeds |
| Dovecot POP3 `CAPA` list ending in `.`, `+OK Begin TLS negotiation now.` | upgrade succeeds |
| OpenLDAP 14-byte response `300c02010178070a010004000400` | upgrade succeeds |
| OpenLDAP 44-byte response with `resultCode` 2 | TLS not enabled, no error |

Synthetic cases, labelled `// Synthetic: <behaviour>; no target showed this`:

| Case | Asserts |
| --- | --- |
| Multi-line SMTP greeting (`220-` lines before `220 `) | all lines consumed before `EHLO` |
| `454 4.7.0 TLS not available due to temporary reason` | TLS not enabled, no error |
| IMAP greeting without capabilities, `STARTTLS` only in the `CAPABILITY` reply | upgrade succeeds |
| IMAP `a2 BAD`, POP3 `-ERR` | TLS not enabled |
| Bytes following the go-ahead line in the same segment | malformed; the handshake does not start on a connection with unread cleartext |
| A reply line of 5000 bytes; a reply of 100 lines | malformed, bounded read |
| A greeting of another protocol on the port | `MalformedData` on the `tls` fields |
| Server accepts and sends nothing | the exchange ends at its deadline |
| LDAP response delivered in two segments | upgrade succeeds |
| LDAP response with a long-form length and with a wrong message id | first succeeds, second is malformed |
| A `tls` resource with `startTls` set to `imap`, `pop3` and `ldap` | certificates and `negotiatedGroup` are read behind the upgrade |
| A `tls` resource without `startTls` | no cleartext command is sent |
| `initTls` with `startTls: "ftp"` | refused before any dial |
| A full `tlsshake.Test` with the IMAP hook against the fake Dovecot | versions and certificate are found behind the upgrade; the same server without the hook shows no TLS; the number of connections stays under a bound of 80 |

Each case can fail. Checked by editing the implementation and running the
tests (2026-12-01, on the first version of the package): removing the
unread-cleartext check fails the two injection cases, ending an SMTP reply at
its first line fails the Postfix cases, ignoring the LDAP result code fails the
OpenLDAP case without a certificate, sending `STARTTLS` to a server that does
not list it fails the Postfix case without TLS.

### Test environment

mql keeps no service environments in the repository. Unit tests run against
in-process fakes, and a provider change is verified once against a real target
that is created for the verification and removed afterwards. This change follows
that:

- **In this repository:** the fakes above. Their scripts are the measured
  exchange, so the unit tests fail when the parsing no longer matches what real
  servers send.
- **Verification before merge:** one container with Postfix, Dovecot and OpenLDAP
  from Ubuntu 26.04 packages, the three states measured in the Context table
  (default, Postfix with a hybrid group, upgrade switched off). The queries of
  the PR run against ports 25, 587, 143, 110 and 389, and the results go into
  the PR description. The container definition is given in the appendix so the measurement can be
  repeated (built and probed as written there on 2026-12-01); it is not built
  by CI.
- **Standing coverage:** belongs to the policies that read the fields, not to
  the provider. No new check is needed: the TLS policy and the post-quantum
  readiness policy already assess `tls` on a scanned host port, the latter
  through `negotiatedGroup`. Their container test bed gains mail and directory
  endpoints in a passing and a failing state once the provider is released.

## Security implications

- **New parser for untrusted input.** The exchange reads server-controlled text
  and, for LDAP, BER. Reads are bounded (line length, line count, total bytes,
  deadline), the BER decoder accepts only definite lengths up to the bound, and
  malformed input is an error, never a panic. The parser tests include a
  malformed-input case per protocol, as the existing `tlsshake` parsers do.
- **Cleartext before TLS is not trusted.** The capability list is read only to
  decide whether to send the upgrade command. A network attacker can strip
  `STARTTLS` from it; `tls` then reports "TLS not enabled", which is what a mail
  client without enforced TLS would experience and is the correct finding.
- **No unread cleartext is carried into the handshake.** If bytes follow the
  go-ahead line, the scan stops with an error. This is the client side of the
  STARTTLS command-injection class.
- **Nothing is authenticated and nothing is delivered.** No credentials, sender,
  recipient or bind DN is sent. The `EHLO` name is the address literal of the
  scanning host's own end of the connection.
- **The scan becomes visible to mail servers.** Each connection is logged by the
  server (`connect from`, `lost connection after STARTTLS`). Operators who scan
  third-party mail servers should expect this to count against reputation and
  rate limits.
- The threat model of scanned data does not change: the fields returned are the
  ones `tls` returns today.

## Performance implications

- The exchange adds server replies to wait for on every connection: three for
  SMTP (greeting, `EHLO`, `STARTTLS`), two for IMAP when the greeting carries
  the capabilities and three otherwise, three for POP3 and one for LDAP.
- `tlsshake` opens one connection per probe. A full scan of an in-process
  server that accepts TLS 1.2 and 1.3 with the Go default cipher suites opened
  56 connections, each with the exchange: the version and cipher probes plus
  the group, signature scheme and TLS 1.2 key exchange probes. A server that
  also accepts older versions and more suites needs more; that was not counted.
- Mail servers limit connections per client. Postfix defaults allow 50
  concurrent connections per client and apply no rate limit unless configured;
  a site with a lower limit refuses probes midway. Measured on Postfix 3.10.13
  with `smtpd_client_connection_count_limit = 2` and with
  `smtpd_client_connection_rate_limit = 10`: the refused probes fail the scan,
  so every `tls` field reports the error with the server's `421` reply; no
  field reports a reduced set of versions or ciphers. Running the probes of a
  `starttls` target sequentially would stay under a concurrency limit but not
  under a rate limit; that is not part of this change.
- A `startTls` that names a protocol the port does not speak is slow when the
  server stays silent: each probe waits for a reply until `StartTLSTimeout`
  (30 seconds) and the fields are then null. Measured: `startTls: "imap"`
  against the LDAP port of OpenLDAP 2.6.10 returned after 30.6 seconds, and
  the same against Samba's LDAP and SMB ports timed out the same way. The
  timeout stays at 30 seconds because mail servers delay their greeting; the
  field description says what to expect.
- A `tls` without `startTls` is unaffected: no extra round trip, no extra
  connection, because there is no fallback.

## Consequences

### Positive

- `tls` covers SMTP, submission, IMAP, POP3 and LDAP with every field it has,
  including the post-quantum group, once a query names the protocol.
- Scanners that use `tlsshake` as a library get the same four upgrades through
  `starttls.Upgrade`, and the port hint through `starttls.ForPort`, without a
  handshake implementation of their own.
- The upgrade logic exists once, for the `tls` resource, `smtp.tls` and library
  callers.

### Negative

- A policy that walks ports and reads `tls` per port does not cover mail and
  directory ports unless it names the protocol per port. That is the price of
  never guessing.
- A BER decoder and four text parsers are new code to maintain in a security
  scanner.

### Follow-up

- Mail and directory endpoints in the test bed of the TLS and post-quantum
  readiness policies, and audit texts that name `openssl s_client -starttls`.
- Several ports per host in one scan.
- FTP, XMPP and database upgrade protocols (FTP, XMPP and PostgreSQL:
  ADR-202612231552).

## Alternatives considered

### Implement the handshake in each network scanner

A scanner that discovers services could carry its own upgrade and handshake
code. It would duplicate `tlsshake`, and the result would be scanner output
rather than MQL fields, so no policy could assess it and each consumer would
model the data again. Rejected: one implementation, in the layer policies read.

### Shell out to `openssl s_client -starttls`

OpenSSL supports all four protocols. It is not present on every scanning host,
the group line exists only from 3.2, its output is not a stable interface, and
providers do not run local commands. Rejected.

### Derive the protocol from the port and the connection scheme

The first version of this ADR did that: 25 and 587 as SMTP, 143 as IMAP, 110
as POP3, 389 as LDAP, and a scheme such as `smtp://` on any port, with `none`
to force TLS from the first byte. It lets the existing TLS policy assess
`host:25` with no change. `main` chose the explicit model for `smtp.tls` in the
meantime, and a convention changes the result of `tls` on five ports for every
existing check. Withdrawn in the 2026-12-21 revision; the mapping remains as a
hint (`starttls.ForPort`) for callers that want it.

### Try the upgrade, then fall back to a direct handshake

Removes the need for a port mapping. It doubles the connections on ports that
speak neither, makes the result depend on which attempt timed out, and hides a
misconfigured server behind a successful second attempt. Rejected in favour of
an explicit override.

### A separate resource `starttls` or `tls.starttls(...)`

Keeps `tls` unchanged. Every existing check on `tls` would have to be written
twice, and an asset scanned as `host:25` would still show no TLS on its default
`tls`. Rejected: the endpoint is a TLS endpoint, and the upgrade is a property
of how it is reached.

### Use `net/smtp` and an LDAP library

`net/smtp.Client.StartTLS` performs the handshake itself and does not hand back
the raw connection that `tlsshake` needs for its own ClientHello. An LDAP
library is a dependency for one fixed request and a 14-byte reply. Rejected.

## References

- RFC 3207 (SMTP), RFC 9051 (IMAP4rev2), RFC 2595 (POP3), RFC 4511 section 4.14 (LDAP)
- ADR 046, structured provider errors
- `providers/network/resources/tlsshake/tlsshake.go`, `providers/network/resources/tls.go`

## Appendix: verification container

```dockerfile
FROM ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
 && echo "postfix postfix/main_mailer_type string Internet Site" | debconf-set-selections \
 && echo "postfix postfix/mailname string mail.lab.test" | debconf-set-selections \
 && apt-get install -y -qq postfix dovecot-imapd dovecot-pop3d slapd ldap-utils openssl
RUN mkdir -p /etc/lab-tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
      -subj "/CN=mail.lab.test" -addext "subjectAltName=DNS:mail.lab.test" \
      -keyout /etc/lab-tls/lab.key -out /etc/lab-tls/lab.pem \
 && chmod 644 /etc/lab-tls/lab.key
COPY start.sh /start.sh
CMD ["bash", "/start.sh"]
```

```bash
# start.sh
postconf -e smtpd_tls_cert_file=/etc/lab-tls/lab.pem smtpd_tls_key_file=/etc/lab-tls/lab.key \
  smtpd_tls_security_level=may inet_protocols=ipv4
postconf -M submission/inet="submission inet n - n - - smtpd -o smtpd_tls_security_level=encrypt"
postfix start
printf 'listen = *\nssl = yes\nssl_server_cert_file = /etc/lab-tls/lab.pem\nssl_server_key_file = /etc/lab-tls/lab.key\nprotocols = imap pop3\n' \
  > /etc/dovecot/local.conf
dovecot
mkdir -p /var/run/slapd && chown openldap:openldap /var/run/slapd
slapd -h "ldap://0.0.0.0/ ldapi:///" -u openldap -g openldap
sleep 2
ldapmodify -Q -Y EXTERNAL -H ldapi:/// <<'LDIF'
dn: cn=config
changetype: modify
add: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/lab-tls/lab.key
-
add: olcTLSCertificateFile
olcTLSCertificateFile: /etc/lab-tls/lab.pem
LDIF
sleep infinity
```

States: default as above; hybrid group on Postfix with
`postconf -e "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1"` and
`postfix reload`; upgrade switched off with
`postconf -e smtpd_tls_security_level=none` and by starting slapd without the
`ldapmodify` step.
