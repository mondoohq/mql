# ADR-202612231552: STARTTLS for FTP, XMPP and PostgreSQL in the `tls` resource

## Status

Proposed. Date: 2026-12-23. Deciders: mql provider owners.

Extends ADR-202612012035, which listed these protocols as out of scope with
"each with its own decision later". This is that decision. Everything
ADR-202612012035 decided stays: the protocol is named and never guessed, there
is no fallback, the exchange never authenticates.

## Context

`tls(target, startTls: ...)` upgrades SMTP, IMAP, POP3 and LDAP connections
before it inspects TLS. File transfer, chat and database servers open in
cleartext in the same way: FTP on 21 (`AUTH TLS`, RFC 4217), XMPP on 5222 and
5269 (`<starttls/>`, RFC 6120) and PostgreSQL on 5432 (`SSLRequest`). On those
ports `tls` reports nothing, so an inventory of the TLS versions, certificates
and key exchange groups of a network has a gap wherever one of them listens.

Measured on 2026-12-23 with a plain socket against servers from Debian trixie
packages (OpenSSL 3.5) in one container, each with one ECDSA P-256 certificate
and again with TLS switched off:

| Server | Cleartext exchange before the handshake |
| --- | --- |
| vsftpd 3.0.5, `ssl_enable=YES` | `220 (vsFTPd 3.0.5)`; `AUTH TLS` answered with `234 Proceed with negotiation.` |
| vsftpd 3.0.5, `ssl_enable=NO` | `AUTH TLS` answered with `530 Please login with USER and PASS.` |
| ProFTPD 1.3.8c with `mod_tls` and a `DisplayConnect` file | greeting over three lines, `220-Welcome to the lab`, ` Second line of the banner` (no code), `220 ProFTPD Server (Debian) [...]`; `AUTH TLS` answered with `234 AUTH TLS successful` |
| ProFTPD 1.3.8c as packaged, `mod_tls` not loaded | `AUTH TLS` answered with `500 AUTH not understood` |
| Prosody 13.0.1, port 5222, stream opened for a host it serves | stream header and `<stream:features>` with `<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>` in one segment; `<starttls/>` answered with `<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>` |
| Prosody 13.0.1, port 5269, `jabber:server`, with and without a `from` | the same, the features also list dialback |
| Prosody 13.0.1, stream opened for another domain or for the IP address | `<stream:error><host-unknown/>` with the text `This server does not serve ...`, then the connection is closed |
| Prosody 13.0.1, stream header without `to` | `<stream:error><improper-addressing/>`, then closed |
| Prosody 13.0.1 with its module `tls` disabled, port 5222 | `<stream:error><undefined-condition/>` with the text `No stream features to proceed with`, then closed |
| Prosody 13.0.1 with its module `tls` disabled, port 5269 | features without `starttls`; `<starttls/>` sent anyway is answered with `<stream:error><unsupported-stanza-type/>` |
| PostgreSQL 17.12, `ssl = on` | the 8-byte SSLRequest answered with the one byte `S` |
| PostgreSQL 17.12, `ssl = off` | answered with the one byte `N` |

No server sent a byte behind its go-ahead.

## Decision

1. **Four more values of `startTls`:** `ftp`, `xmpp`, `xmpp-server` and
   `postgres`, in the package `tlsshake/starttls` next to the existing four.
   `starttls.Protocols` lists all values; `initTls` and `starttls.Upgrade`
   build their error message from it.
2. **FTP** reads the greeting as an RFC 959 reply (lines between `220-` and
   `220 ` need not carry the code), sends `AUTH TLS` and expects `234`. It
   does not send `FEAT` first, because `FEAT` is optional. Only the control
   connection is inspected; data connections need a login.
3. **XMPP** opens a stream, reads the features, and sends `<starttls/>` only
   when they list it. `xmpp` uses the namespace `jabber:client` (port 5222),
   `xmpp-server` uses `jabber:server` (port 5269); they are two values
   because a server may hold different certificates and settings for the two.
   The stream header carries `to` and `version` and no `from`, so it names no
   account and no sending domain.
4. **The XMPP stream is opened for the domain name of the resource.**
   `starttls.Options.ServerName` carries it; `tls` passes its `domainName`,
   else the host of the socket when that is not an IP address. With neither,
   the exchange uses the remote IP address, which a server answers with
   `host-unknown` unless it serves that address. An XMPP server answers for
   the domains it hosts, not for the name of its machine, so the caller has
   to name the XMPP domain.
5. **PostgreSQL** sends the SSLRequest and reads exactly one byte from the
   connection, without a buffered reader: `S` goes on, `N` is "not offered".
6. **Refusals keep the three kinds of ADR-202612012035.**
   - `ErrNotOffered`: FTP answers `AUTH TLS` with anything but `234` or
     `421`; XMPP features without `starttls`, or `<failure/>`; PostgreSQL
     `N`.
   - `ErrRefused`, with the server's reply: an FTP greeting that is not
     `220`, `421` on the command; an XMPP stream error, or a stream the server
     closes; a PostgreSQL error message (`E`) in place of the answer. The
     PostgreSQL documentation names `E` for a server that predates SSL
     support, but the byte does not say why it was sent, so it is not
     reported as a statement about TLS.
   - `ErrMalformed`: a reply that is not the protocol, XML that is not well
     formed, an XMPP stream of more than 64 KiB before TLS, an FTP reply of
     more than 64 lines, bytes behind the go-ahead of FTP or XMPP.
   Prosody without TLS on 5222 is `ErrRefused` with its text, not
   `ErrNotOffered`: it sends a stream error and never says what it offers.
7. **`starttls.ForPort`** adds 21, 5222, 5269 and 5432 as hints. `tls` still
   does not consult it.

### Tests

In `starttls_test.go` and `tls_internal_test.go`, against the in-process
servers of `starttlstest`. The measured exchanges above are scripts there,
labelled `// Measured`; everything else is labelled `// Synthetic`: `504`
and `421` from FTP, `<failure/>`, a stream error on the command, PostgreSQL
error messages of both wire formats (hand-built from the documented format),
other valid shapes, malformed replies and replies cut off by the server.

Verified once with a provider built from this change against the container
above: `tls(..., startTls: ...)` returned versions, certificate and negotiated
group for vsftpd, Prosody (5222 and 5269) and PostgreSQL, and the errors named
above with TLS switched off.

Not measured: ejabberd and Openfire, Pure-FTPd, PostgreSQL connection poolers,
and a PostgreSQL `E` reply.

## Security implications

- **New parsers for untrusted input.** FTP uses the bounded line reader. XMPP
  uses `encoding/xml` as a tokenizer over a reader that hands out one byte at
  a time and stops at 64 KiB; nothing is unmarshalled into types, and Go's
  decoder does not expand entity declarations. PostgreSQL reads one byte, and
  at most 1024 bytes of an error message.
- **No unread cleartext is carried into the handshake.** FTP and XMPP stop
  with an error when bytes follow the go-ahead. For PostgreSQL the single
  byte is read straight from the connection, so nothing behind `S` is held
  outside TLS: such bytes reach the TLS client as a record and fail the
  handshake. This is the client side of the flaw fixed in PostgreSQL as
  CVE-2021-23214 and in libpq as CVE-2021-23222. The exchange does not wait
  to see whether more bytes arrive, which would delay every probe.
- **Server text in errors** is cut to 200 bytes and stripped of control
  characters.
- **The server name is written into XML.** It is escaped as XML text.
- **The scan is visible in server logs**, as for mail servers, and an XMPP
  server sees the domain it was asked for.

## Performance implications

- Replies to wait for per connection: two for FTP, two for XMPP, one for
  PostgreSQL. A full scan opens one connection per probe, as before.
- No startup packet is sent to PostgreSQL, so no probe connection becomes a
  database session.
- An XMPP server that speaks the protocol before XMPP 1.0 sends no features;
  the exchange then ends at the 30-second deadline with a timeout.

## Consequences

### Positive

- `tls` covers FTP, XMPP and PostgreSQL with every field it has.
- Scanners that use `tlsshake` as a library get the upgrades through
  `starttls.UpgradeWith` and the port hints through `starttls.ForPort`.

### Negative

- XMPP needs the right domain. A scan by IP address or by machine name gets
  `host-unknown` from a server that hosts another domain.
- Three more parsers to maintain, one of them over XML.

### Follow-up

- MySQL, whose upgrade is part of its binary handshake.
- XMPP domains from SRV records (`_xmpp-client._tcp`, `_xmpp-server._tcp`).

## Alternatives considered

### One value `xmpp` for both stream types

A server-to-server port answered a `jabber:client` header in the measurement,
so one value would have worked against Prosody. RFC 6120 does not promise
that, and the two ports can differ in certificate and policy. Rejected.

### Ask `FEAT` before `AUTH TLS`

It would avoid sending a command the server does not know. `FEAT` is optional
(RFC 2389), vsftpd lists `AUTH TLS` in it only implicitly through `PBSZ` and
`PROT`, and the reply to `AUTH TLS` itself is the authoritative answer.
Rejected.

### Wait briefly after PostgreSQL's `S` to detect injected bytes

It would turn injected bytes into `ErrMalformed` as for the text protocols. It
costs a delay on every probe connection and depends on timing. The handshake
already fails on such bytes. Rejected.

### An XMPP library, or a hand-written scanner for the stream

A library is a dependency for two elements. A hand-written scanner for
`<proceed` in the byte stream would accept input that is not XML. The
standard library tokenizer over a bounded reader does the job. Rejected both.

## References

- RFC 4217 (FTP over TLS), RFC 959 section 4.2 (FTP replies), RFC 6120
  sections 4 and 5 (XMPP streams and STARTTLS)
- PostgreSQL documentation, "Frontend/Backend Protocol", SSL session
  encryption
- ADR-202612012035, STARTTLS in the `tls` resource
