# LDAP Provider

The `ldap` provider connects to an LDAP directory server (OpenLDAP, 389 Directory Server, Active Directory or Samba Active Directory, or any other LDAPv3 server) and reports its posture: the root DSE, the transport and TLS session, whether anonymous and unauthenticated binds are accepted, and the users, groups, organizational units and password policies under a base DN. It only reads. Password material (userPassword, unicodePwd, LAPS passwords, replication credentials and similar) is never read into a resource.

## Prerequisites

Network access to the server's LDAP port (389) or LDAPS port (636). Without a bind DN the provider binds anonymously and sees what an anonymous client sees. A read-only account sees more. Reading account lock state and password policies usually needs an account that may read operational attributes, and the default ppolicy policy of OpenLDAP is only visible to a DN that may read `cn=config`.

## Authentication

Arguments:

- `--host` - host name or address, or an `ldap://` or `ldaps://` URL (`LDAP_HOST`).
- `--port` - port, defaults to 636 with LDAPS and 389 otherwise (`LDAP_PORT`).
- `--bind-dn` - DN to bind as; for Active Directory a user principal name such as `reader@example.com` also works (`LDAP_BIND_DN`).
- `--password` / `--ask-pass` - password of the bind DN (`LDAP_BIND_PASSWORD`).
- `--base-dn` - DN searches start from; defaults to the server's default naming context, otherwise its first naming context (`LDAP_BASE_DN`).
- `--ldaps` - TLS from the first byte.
- `--starttls` - upgrade a plain connection with StartTLS.
- `--ca-cert` - CA certificate to trust, as PEM or a path to a PEM file (`LDAP_CA_CERT`).
- `-k`, `--insecure` - skip TLS certificate verification.

Without `--ldaps` or `--starttls` the connection is not encrypted, and a bind sends the password in the clear.

```shell
mql shell ldap --host ldap.example.com --starttls --bind-dn "cn=reader,dc=example,dc=com" --ask-pass
mql shell ldap --host ldaps://dc1.example.com --bind-dn reader@example.com --ask-pass --ca-cert ca.pem
```

## Usage

```shell
mql shell ldap --host ldap.example.com --starttls
```

## Examples

**Server, transport and anonymous access**

```shell
mql> ldap.server { product vendorVersion transport tlsVersion startTlsSupported anonymousBindAllowed anonymousReadAllowed unauthenticatedBindAllowed }
ldap.server: {
  product: "OpenLDAP"
  vendorVersion: "2.6.10+dfsg-0ubuntu0.24.04.1"
  transport: "starttls"
  tlsVersion: "TLS 1.3"
  startTlsSupported: true
  anonymousBindAllowed: true
  anonymousReadAllowed: true
  unauthenticatedBindAllowed: false
}
```

**Locked and disabled accounts**

```shell
mql> ldap.users.where(disabled || locked) { uid disabled locked lockedAt }
```

**Accounts whose password never expires (Active Directory)**

```shell
mql> ldap.users.where(passwordNeverExpires && !disabled) { uid passwordChangedAt }
```

**Password policies and who they apply to**

```shell
mql> ldap.passwordPolicies { name kind isDefault minLength maxAgeSeconds lockoutEnabled maxFailedAttempts users { uid } }
```

**One user, its groups and primary group**

```shell
mql> ldap.user(dn: "uid=alice,ou=people,dc=example,dc=org") { uid groups { name } primaryGroup { name } passwordPolicy { name } }
```

**Everyone in a privileged group, including nested groups**

```shell
mql> ldap.group(dn: "cn=admins,ou=groups,dc=example,dc=org").allMembers { uid email }
mql> ldap.users.where(allGroups.any(name == "admins")) { uid }
```

**Group members that point at deleted entries**

```shell
mql> ldap.groups.where(unresolvedMembers.length > 0) { name unresolvedMembers }
```

**Any search**

```shell
mql> ldap.entries(baseDn: "ou=people,dc=example,dc=org", filter: "(objectClass=posixAccount)") { dn attributes["uidNumber"] }
mql> ldap.entry(dn: "uid=alice,ou=people,dc=example,dc=org").attributes
mql> ldap.entries(filter: "(objectClass=*)", sizeLimit: 50000).length
```

`ldap.entries` stops at 10000 entries unless `sizeLimit` says otherwise, and fails rather than returning a partial list. A search that reaches the server's own size limit fails with an error that names how many entries came back; raise the limit for the bind DN (`olcLimits` on OpenLDAP, `nsSizeLimit` on 389 Directory Server, `MaxPageSize` on Active Directory).

## Resources

- `ldap`: base DN, authorization identity, and the typed lists below.
- `ldap.server`: root DSE (vendor, version, controls, extensions, SASL mechanisms, naming contexts, Active Directory functional levels), TLS session and certificates, anonymous and unauthenticated bind probes.
- `ldap.entries` and `ldap.entry`: generic search and entry, with DN, object classes and attributes.
- `ldap.user`, `ldap.group`, `ldap.organizationalUnit`, `ldap.passwordPolicy`: typed entries with references between them (group members direct and nested, a user's direct and nested groups and primary group, an organizational unit's parent, the policy in effect for a user and the users of a policy). Each can be selected by its `dn`.

## Verification

`ldap.server.namingContexts` and `ldap.authzId` confirm the connection and the identity the server sees. An empty `ldap.users` with a bind DN usually means the account may not read below the base DN, or the base DN is wrong. A `user.passwordPolicy` that fails with "not readable with these credentials" names a policy entry the bind DN may not read; on OpenLDAP and 389 Directory Server, a refused read of `cn=config` makes the default policy unknown rather than absent.

## Troubleshooting

- `tls: failed to verify certificate`: pass the CA with `--ca-cert`, or `-k` for a lab server.
- `Transport encryption required` or `Confidentiality required` on bind: the server refuses simple binds without TLS; add `--ldaps` or `--starttls`.
