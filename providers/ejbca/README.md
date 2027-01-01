# EJBCA Provider

The `ejbca` provider connects to an EJBCA instance through its REST API and
inventories its certificate authorities, the certificates they issued, their
certificate revocation lists and the certificate profiles in use. It only
reads.

## Prerequisites

- EJBCA with the REST APIs **REST Certificate Management** and **REST
  Certificate Management V2** enabled (**System Configuration > Protocol
  Configuration**). Both are off on a new instance.
- A client certificate that EJBCA accepts as an administrator, and its key,
  both as PEM files. The key must not be encrypted.
- The CA certificate of the instance's TLS certificate, unless the system
  already trusts it.

EJBCA hands out administrator credentials as a PKCS #12 keystore. To split
one into the PEM files:

```shell
openssl pkcs12 -in admin.p12 -clcerts -nokeys -out admin.pem
openssl pkcs12 -in admin.p12 -nocerts -nodes -out admin.key
openssl pkcs12 -in admin.p12 -cacerts -nokeys -out management-ca.pem
```

## Authentication

The address of the instance is the argument: a URL, or a host with a port.
The provider adds `/ejbca/ejbca-rest-api` unless the URL already ends with
it.

Flags:

- `--client-cert` - path of the client certificate. Defaults to the
  `EJBCA_CLIENT_CERT` environment variable.
- `--client-key` - path of its key. Defaults to `EJBCA_CLIENT_KEY`.
- `--ca-cert` - path of the CA certificates to verify the server with, in
  place of the system's. Defaults to `EJBCA_CA_CERT`.
- `--insecure` - skip the verification of the server's certificate.

```shell
mql shell ejbca https://ca.example.com:8443 --client-cert admin.pem --client-key admin.key --ca-cert management-ca.pem
```

### A role that only reads

The roles of the client certificate decide what a scan sees. A role with
these access rules was enough on EJBCA 9.6.3 to read one CA, its CRL, its
certificates and their profiles:

| Rule | State |
| ---- | ----- |
| `/administrator/` | Accept |
| `/ca/<CA name>/` | Accept, once per CA to inventory |
| `/ca_functionality/view_certificate/` | Accept |
| `/ra_functionality/view_end_entity/` | Accept |
| `/endentityprofilesrules/<profile>/view_end_entity/` | Accept, once per end entity profile |

What the roles leave out is missing from the result without an error: a CA
is not listed, and its certificates are not returned. A certificate in no
role at all cannot connect.

## Examples

Certificate authorities and when they expire:

```shell
mql run ejbca https://ca.example.com:8443 -c "ejbca.certificateAuthorities { name subjectDn expiresAt external }"
```

CAs whose revocation list is out of date:

```shell
mql run ejbca https://ca.example.com:8443 -c "ejbca.certificateAuthorities.where(crlNextUpdateAt < time.now) { name crlNextUpdateAt }"
```

Active certificates that expire within 30 days:

```shell
mql run ejbca https://ca.example.com:8443 -c "ejbca.certificates.where(status == 'active' && notAfter - time.now < 30 * time.day) { subjectDn notAfter certificateAuthority.name }"
```

Key algorithm and size of every issued certificate:

```shell
mql run ejbca https://ca.example.com:8443 -c "ejbca.certificates { subjectDn certificate { publicKeyAlgorithm publicKeyBits publicKeyCurve signingAlgorithm spkiSha256 } }"
```

Profiles that accept 1024 bit keys:

```shell
mql run ejbca https://ca.example.com:8443 -c "ejbca.certificateProfiles.where(keySizesBits.contains(1024)) { name validity }"
```

## Notes

- `ejbca.certificates` holds active and revoked certificates. Certificates
  that EJBCA archived are not read.
- `ejbca.certificateProfiles` lists the profiles that at least one
  certificate names. The REST API of EJBCA Community has no call that lists
  every profile.
- Crypto tokens, end entities and the system configuration are not read:
  EJBCA Community does not offer them over REST.
- Login with an OAuth token is not supported.

## Local test instance

EJBCA Community runs in a container:

```shell
docker run -d --name ejbca -h localhost -p 127.0.0.1:8443:8443 -e TLS_SETUP_ENABLED=true keyfactor/ejbca-ce:latest
docker exec ejbca /opt/keyfactor/bin/ejbca.sh config protocols enable --name "REST Certificate Management"
docker exec ejbca /opt/keyfactor/bin/ejbca.sh config protocols enable --name "REST Certificate Management V2"
```

`TLS_SETUP_ENABLED=simple` does not accept client certificates, so the
provider cannot log in to an instance started that way.
