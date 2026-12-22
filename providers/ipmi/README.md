# IPMI Provider

The `ipmi` provider queries a server's baseboard management controller (BMC) over the Intelligent Platform Management Interface: the device and its firmware, the chassis status, and the configuration of users, channels, LAN access and the event log.

## Usage

```shell
mql shell ipmi <USER>@<HOST> --ask-pass
cnspec scan ipmi <USER>@<HOST> --ask-pass
```

The provider uses IPMI 1.5 sessions (the `lan` interface of `ipmitool`) with MD5 authentication. A BMC that offers only IPMI 2.0 sessions (`lanplus`) cannot be queried.

## Testing with Docker

`vaporio/ipmi-simulator` runs a simulated BMC:

```shell
docker run -d --rm --name ipmi --platform linux/amd64 -p 127.0.0.1:10623:623/udp \
  vaporio/ipmi-simulator:latest

mql run ipmi ADMIN@127.0.0.1:10623 -p ADMIN -c 'ipmi.chassis { status }'
```

The image exists for amd64 only. `--platform linux/amd64` runs it on ARM machines too.

`ipmitool` shows what the BMC answers without going through this provider:

```shell
docker run --rm --add-host host.docker.internal:host-gateway alpine:3 sh -c \
  'apk add -q ipmitool; ipmitool -I lan -H host.docker.internal -p 10623 -U ADMIN -P ADMIN mc info'
```

## Development

`go test ./...` runs in `providers/ipmi`.
