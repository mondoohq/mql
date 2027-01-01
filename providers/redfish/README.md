# Redfish Provider

The `redfish` provider queries a server's baseboard management controller (BMC) over the DMTF Redfish REST API, including HPE iLO and Dell iDRAC: systems with their boot and Secure Boot settings, managers with their network services, accounts, sessions, and firmware.

## Usage

```shell
mql shell redfish <USER>@<HOST> --ask-pass
cnspec scan redfish <USER>@<HOST> --ask-pass
```

BMCs ship with self-signed certificates. Add `--insecure` to connect without verifying the certificate.

## Testing with Docker

The [Redfish Mockup Server](https://github.com/DMTF/Redfish-Mockup-Server) of the DMTF serves a recorded BMC. The provider connects over HTTPS, so the server needs a certificate:

```shell
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=localhost \
  -keyout certs/key.pem -out certs/cert.pem
chmod 644 certs/key.pem

docker run -d --rm --name redfish -p 127.0.0.1:8443:8000 -v "$PWD/certs:/certs:ro" \
  dmtf/redfish-mockup-server:latest --ssl --cert /certs/cert.pem --key /certs/key.pem

mql run redfish admin@127.0.0.1:8443 -p any --insecure \
  -c 'redfish.systems { manufacturer model powerState }'
```

The server accepts any user name and password. To see what it returns without going through this provider:

```shell
curl -sk https://127.0.0.1:8443/redfish/v1/Systems
```

To test against another BMC, mount a directory with its recorded responses and pass it with `--dir`.

## Development

`go test ./...` runs in `providers/redfish`.
