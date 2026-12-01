# ADR-202612012035: STARTTLS in the `tls` resource

## Status

Proposed. Date: 2026-12-01. Deciders: mql provider owners. Consulted: cnspec policy maintainers.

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
| OpenLDAP, 389 | extended request `1.3.6.1.4.1.1466.20037` (31 bytes) answered with an extended response of 14 bytes, `resultCode` 0 | TLS 1.3, `X25519MLKEM768` |
| OpenLDAP without a certificate | the same request answered with `resultCode` 2, `unsupported extended operation` | none |

Three facts from this measurement shape the decision:

- A stock Postfix 3.10 on OpenSSL 3.5 does not offer a hybrid group, a stock
  Dovecot and OpenLDAP on the same host do. The answer differs per service on one
  machine, so it has to be measured per port.
- After the server's go-ahead line no further cleartext byte was buffered on any
  of the four protocols. The TLS handshake can start on the same connection.
- A server that does not offer the upgrade says so in the protocol (no capability,
  `502`, `resultCode` 2). That is a result, not a failure of the scan.

## Decision

1. **`tls` negotiates the cleartext upgrade itself, in front of both handshake
   paths.** A new package `providers/network/resources/tlsshake/starttls` exports
   one function that takes an open `net.Conn` and a protocol name, runs the
   exchange and returns when the next byte on the connection belongs to TLS.
   `tlsshake.Tester` and `getConnectionState` both dial through one function that
   calls it. No other code in the resource changes.
2. **Four protocols in the first version:** `smtp` (RFC 3207), `imap` (RFC 9051),
   `pop3` (RFC 2595) and `ldap` (RFC 4511, StartTLS extended operation). The LDAP
   request is a fixed 31-byte message and the response is read with a minimal BER
   decoder for the message envelope and `resultCode`; no LDAP library is added.
3. **A new field `starttls string` on `tls`**, part of the resource identity.
   It holds the upgrade protocol that was used, or an empty string for TLS from
   the first byte. It can be set at init:
   `tls("mail.example.com:25", starttls: "smtp")`. The value `none` forces TLS
   from the first byte and is reported as `none`, so a forced choice stays
   visible next to the default one.
4. **Without an explicit value the protocol follows the scheme of the
   connection, then the port.** 25 and 587 are `smtp`, 143 is `imap`, 110 is
   `pop3`, 389 is `ldap`. A connection scheme `smtp`, `submission`, `imap`,
   `pop3` or `ldap` selects the protocol on any port, and a scheme that names
   TLS (`https`, `smtps`, `imaps`, `pop3s`, `ldaps`) selects TLS from the first
   byte on any port. The scheme describes the scanned endpoint only: a `tls`
   on another host or port of the same asset goes by its port. Every other port
   is TLS from the first byte, including 465, 993, 995 and 636. `cnspec scan host mail.example.com:25` therefore works with no new
   CLI flag, and the existing TLS policy assesses the port.
   The mapping applies wherever a `tls` resource is created, including the one
   `port.tls` builds from a listening socket: `initTls` returns early when a
   socket is passed in, so the protocol is resolved from the socket's port in
   that path too. Checks that walk `ports.listening` and read `tls` per port
   then cover a local mail or directory service.
5. **The choice is deterministic. There is no fallback.** A port mapped to
   `smtp` is never retried with a plain ClientHello, and the reverse. A fallback
   would double the connections on every non-TLS port and make the reported
   `starttls` value depend on timing. An endpoint that deviates from the port
   convention is scanned with an explicit value.
6. **A refused upgrade is "TLS not enabled", an unreachable server is an error.**
   When the server does not advertise the upgrade or answers it negatively, `tls`
   behaves as on a port without TLS today: the negotiated fields are null and the
   lists are empty. A reply that is not valid for the protocol is returned as a
   `MalformedData` error (ADR 046). A server that accepts the connection and
   does not answer the exchange is reported the way an unanswered ClientHello
   is today; this ADR does not change that path.
7. **The exchange sends nothing that identifies the scanned organization and
   never authenticates.** SMTP sends `EHLO mql.invalid` and `STARTTLS`, IMAP
   sends `STARTTLS` (and `CAPABILITY` first when the greeting carries no
   capabilities), POP3 sends `CAPA` and `STLS`, LDAP sends the extended request.
   No `MAIL`, `LOGIN`, `USER` or bind is ever sent.
8. **`CommonPorts` gains `submission` (587), `imap` (143) and `ldap` (389)**, so a
   scheme alone resolves to the right port.
9. **The exchange has its own time budget of 10 seconds per connection**,
   separate from the 2-second connect timeout. Mail servers delay their
   greeting on purpose for clients they do not know, and a scan that gives up
   after 2 seconds would report such a server as having no TLS.

Out of scope, each with its own decision later:

- Several ports of one host in one `tls` scan. Today the default `tls` of an asset
  is one host and one port.
- Other upgrade protocols: FTP `AUTH TLS`, XMPP, PostgreSQL `SSLRequest`, MySQL.
  They fit the same function and are added when a check needs them.
- A CLI flag for the protocol. The init argument and the port mapping cover the
  known cases; a flag is a public interface and is added only on a concrete need.

### Implementation

- `providers/network/resources/tlsshake/starttls/starttls.go`: `Negotiate(conn,
  protocol)`, one function per protocol, a line reader bounded to 4096 bytes per
  line and 64 lines per reply, `ErrNotOffered` for a refused upgrade and
  `ErrMalformed` for a reply outside the protocol.
- `tlsshake.Dial` connects and runs the exchange; the probes of
  `tlsshake.Tester` (`SetStartTLS`) and the standard library handshakes in
  `tls.go` (`dialTLS`) all go through it.
- `tls.go`: `initTls` validates an explicit value; the computed field
  `starttls(socket)` resolves scheme and port, so it also applies to a `tls`
  that is created from a socket; an explicit value is part of the resource id.
- `network.lr`: `starttls(socket) string` on `tls`,
  `init(target string, starttls? string)`. `.lr.versions` entry at the next
  patch version of the provider.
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
| Postfix `EHLO` reply with eleven continuation lines, then `220 2.0.0 Ready to start TLS` | upgrade succeeds, `starttls == "smtp"`, `negotiatedGroup == "X25519MLKEM768"`, certificate subject read through `tlsshake` |
| Postfix with a server limited to `X25519` | `negotiatedGroup == "X25519"` |
| Postfix without `STARTTLS` in the reply and `502 5.5.1` on the command | TLS not enabled, negotiated fields null, no error |
| Dovecot IMAP greeting with capabilities, `a2 OK Begin TLS negotiation now.` | upgrade succeeds, `starttls == "imap"` |
| Dovecot POP3 `CAPA` list ending in `.`, `+OK Begin TLS negotiation now.` | upgrade succeeds, `starttls == "pop3"` |
| OpenLDAP 14-byte response `300c02010178070a010004000400` | upgrade succeeds, `starttls == "ldap"` |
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
| Port 465 with no explicit value | no cleartext exchange, `starttls == ""` |
| Port 25 with `starttls: "none"` against the fake SMTP server | TLS not enabled, exactly one ClientHello sent, no retry |
| Port 2525 with scheme `smtp` | `starttls == "smtp"` |
| A `tls` resource created from a socket on port 143, as `port.tls` does | `starttls == "imap"`, upgrade succeeds |
| Two `tls` resources on one socket, with and without `starttls` | two cache entries, different results |
| A full `tlsshake.Test` against the fake SMTP server | versions and certificate are found behind the upgrade; the same server scanned with `none` shows no TLS and receives no `EHLO`; the number of connections stays under a bound (17 measured, bound 40) |

Each case can fail. Checked by editing the implementation and running the
tests: removing the unread-cleartext check fails the two injection cases,
ending an SMTP reply at its first line fails the Postfix cases, ignoring the
LDAP result code fails the OpenLDAP case without a certificate, sending
`STARTTLS` to a server that does not list it fails the Postfix case without
TLS, never upgrading in the resource fails four resource tests, and leaving
the explicit value out of the id fails the identity test.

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
  recipient or bind DN is sent. The `EHLO` name is the constant `mql.invalid`.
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
  17 connections, each with the exchange. A server that also accepts older
  versions and more suites needs more; that was not counted.
- Mail servers limit connections per client. Postfix defaults allow 50
  concurrent connections per client and apply no rate limit unless configured;
  a site with a rate limit can refuse probes midway, which shows as missing
  versions or ciphers. This is read from the Postfix documentation, not
  measured. If verification shows refused probes, the probes for a `starttls`
  target run sequentially.
- Ports without a mapping are unaffected: no extra round trip, no extra
  connection, because there is no fallback.

## Consequences

### Positive

- `tls` covers SMTP, submission, IMAP, POP3 and LDAP with every field it has,
  including the post-quantum group, and existing TLS checks apply to those ports
  unchanged.
- Tools that run the TLS policy per discovered port get these ports by passing
  the port, without a handshake implementation of their own.
- The upgrade logic exists once, for both handshake paths.

### Negative

- `tls` on port 25, 587, 143, 110 or 389 changes behaviour: it used to report
  no TLS, it now reports the upgraded endpoint. A check that relied on "no TLS
  on port 25" changes its result. The `starttls` field makes the cause visible.
- A service that speaks TLS from the first byte on one of the five mapped ports
  is reported as "TLS not enabled" until it is scanned with `starttls: "none"`.
  This is the cost of having no fallback.
- A BER decoder and four text parsers are new code to maintain in a security
  scanner.

### Follow-up

- Mail and directory endpoints in the test bed of the TLS and post-quantum
  readiness policies, and audit texts that name `openssl s_client -starttls`.
- Several ports per host in one scan.
- FTP, XMPP and database upgrade protocols.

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
