# vSphere Provider

The `vsphere` provider connects to a VMware vCenter Server or directly to an ESXi host and inventories its datacenters, clusters, hosts, virtual machines, datastores and networks, together with the settings that matter for an audit: roles and permissions, certificates, host services and firewall rules, switch policies, and VM encryption.

## Usage

```shell
mql shell vsphere <USER>@<HOST> --ask-pass
cnspec scan vsphere <USER>@<HOST> --ask-pass
```

`--discover` selects the assets a scan reports:

| Target | Assets |
| --- | --- |
| `auto` (default) | the vSphere API and the ESXi hosts |
| `api` | the vSphere API |
| `host-machines` | the ESXi hosts |
| `instances` | the virtual machines |
| `all` | all of them |

## Testing with Docker

[vcsim](https://github.com/vmware/govmomi/tree/main/vcsim) simulates the API of a vCenter Server or an ESXi host. It needs no license, and it accepts any user name and password.

```shell
docker run -d --rm --name vcsim --platform linux/amd64 -p 127.0.0.1:8989:8989 \
  vmware/vcsim:latest -l 0.0.0.0:8989 -dc 2 -folder 1 -cluster 1 -host 2 -vm 2

mql run vsphere user@127.0.0.1:8989 -p pass --insecure --discover api \
  -c 'vsphere.datacenters { inventoryPath hosts.length vms.length }'
```

```
datacenters: [
  0: {
    vms.length: 4
    hosts.length: 3
    inventoryPath: "/DC0"
  }
  1: {
    vms.length: 4
    hosts.length: 3
    inventoryPath: "/F0/DC1"
  }
]
```

The image exists for amd64 only. `--platform linux/amd64` runs it on ARM machines too.

These options shape the inventory:

| Option | Meaning |
| --- | --- |
| `-dc`, `-cluster` | number of datacenters, and of clusters per datacenter |
| `-host`, `-standalone-host` | number of hosts per cluster, and of hosts outside a cluster |
| `-vm`, `-app`, `-pool` | number of VMs, vApps and resource pools |
| `-ds`, `-pg` | number of datastores and distributed port groups |
| `-folder` | puts objects into folders; use it to test that nothing is missed there |
| `-esx` | simulates a single ESXi host instead of a vCenter |

### Comparing with govc

`govc` is VMware's command line client. It shows what the simulator (or a real vCenter) holds without going through this provider:

```shell
docker run --rm --platform linux/amd64 --add-host host.docker.internal:host-gateway \
  -e GOVC_URL=https://user:pass@host.docker.internal:8989 -e GOVC_INSECURE=1 \
  --entrypoint /govc vmware/govc:latest find / -type h
```

It also changes settings, for example to test the HA and DRS fields. Replace the last line with:

```shell
  --entrypoint /govc vmware/govc:latest cluster.change -drs-enabled -ha-enabled /DC0/host/DC0_C0
```

### Limits of the simulator

- Hosts do not support `esxcli`. Fields that need it, such as `packages`, `kernelModules`, `snmp` and `acceptanceLevel`, report an error.
- Hosts have a single advanced setting, so fields such as `accountLockFailures` have no value.
- The appliance API is incomplete, and there are no SSO password and lockout policies.
- vcsim announces its SSO service under the address of its container. If your machine cannot reach that address, the SSO fields are slow.

Verify changes to these fields against a real vCenter or ESXi host.

## Development

`go test ./...` runs in `providers/vsphere`. The tests start the same simulator inside the test process, see `connection/vsimulator`. Notes on `govc` and PowerCLI are in [resources/resourceclient/README.md](resources/resourceclient/README.md).
