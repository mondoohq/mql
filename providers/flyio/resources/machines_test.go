// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://docs.fly.io/api/machines/openapi.json, the Machine
// and fly.MachineConfig schemas of GET /v1/apps/{app_name}/machines. No live
// account was available.
const machinePayload = `{
  "id": "148e4d55f36278",
  "name": "web-1",
  "state": "started",
  "region": "ams",
  "instance_id": "01H3JK",
  "version": "01H3JK",
  "private_ip": "fdaa:0:1234:a7b:1f2:3c4d:5e6f:2",
  "created_at": "2026-11-02T10:00:00Z",
  "updated_at": "2026-11-03T11:30:00Z",
  "host_status": "ok",
  "image_ref": {"registry": "registry.fly.io", "repository": "my-app", "tag": "deployment-01H", "digest": "sha256:abc", "labels": {}},
  "checks": [{"name": "servicecheck-00-http-8080", "status": "passing", "output": "OK", "updated_at": "2026-11-03T11:31:00Z"}],
  "config": {
    "image": "registry.fly.io/my-app:deployment-01H",
    "env": {"PORT": "8080", "DATABASE_URL": "placeholder-value"},
    "metadata": {"fly_process_group": "app", "fly_platform_version": "v2"},
    "auto_destroy": false,
    "guest": {"cpu_kind": "shared", "cpus": 1, "memory_mb": 256},
    "services": [{
      "protocol": "tcp",
      "internal_port": 8080,
      "autostop": "suspend",
      "autostart": true,
      "min_machines_running": 0,
      "ports": [
        {"port": 80, "handlers": ["http"], "force_https": true},
        {"port": 443, "handlers": ["tls", "http"], "tls_options": {"versions": ["TLSv1.2", "TLSv1.3"]}}
      ],
      "checks": [{"type": "http", "port": 8080, "interval": "15s", "timeout": "2s", "method": "GET", "path": "/healthz"}]
    }],
    "checks": {
      "zz-tcp": {"type": "tcp", "port": 8080, "interval": "10s"},
      "aa-ready": {"type": "http", "kind": "readiness", "port": 8080, "path": "/ready"}
    },
    "restart": {"policy": "on-failure", "max_retries": 3},
    "mounts": [{"volume": "vol_1", "path": "/data", "name": "data"}]
  }
}`

// Synthetic: machinePayload, built from the Machines API OpenAPI schema.
func TestMachineRecordDecodesPostureFields(t *testing.T) {
	var rec machineRecord
	require.NoError(t, json.Unmarshal([]byte(machinePayload), &rec))

	assert.Equal(t, "148e4d55f36278", rec.ID)
	assert.Equal(t, "ams", rec.Region)
	assert.Equal(t, "fdaa:0:1234:a7b:1f2:3c4d:5e6f:2", rec.PrivateIP)
	assert.Equal(t, "ok", rec.HostStatus)
	require.NotNil(t, rec.ImageRef)
	assert.Equal(t, "sha256:abc", rec.ImageRef.Digest)

	cfg := rec.config()
	assert.Equal(t, "registry.fly.io/my-app:deployment-01H", cfg.Image)
	require.NotNil(t, cfg.Guest)
	assert.Equal(t, "shared", cfg.Guest.CPUKind)
	assert.Equal(t, int64(256), *cfg.Guest.MemoryMB)
	require.NotNil(t, cfg.Restart)
	assert.Equal(t, "on-failure", cfg.Restart.Policy)
	assert.Equal(t, int64(3), *cfg.Restart.MaxRetries)
	require.NotNil(t, cfg.AutoDestroy)
	assert.False(t, *cfg.AutoDestroy)
	assert.Equal(t, "vol_1", cfg.Mounts[0].Volume)

	require.Len(t, cfg.Services, 1)
	svc := cfg.Services[0]
	assert.Equal(t, int64(8080), svc.InternalPort)
	assert.Equal(t, autostop("suspend"), *svc.Autostop)
	assert.True(t, svc.Ports[0].ForceHTTPS)
	assert.Equal(t, []string{"TLSv1.2", "TLSv1.3"}, svc.Ports[1].TLSOptions.Versions)
}

// Synthetic: a machine whose host is unreachable has a null config and the
// partial incomplete_config in its place (Machine schema description).
func TestMachineConfigFallsBackToIncompleteConfig(t *testing.T) {
	var rec machineRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id":"m","host_status":"unreachable","config":null,
		"incomplete_config":{"image":"nginx:1.27","guest":{"cpu_kind":"performance","cpus":2,"memory_mb":4096}},
		"updated_at":"0001-01-01T00:00:00Z"}`), &rec))
	assert.Equal(t, "nginx:1.27", rec.config().Image)
	assert.Equal(t, "performance", rec.config().Guest.CPUKind)
	assert.Nil(t, parseTime("0001-01-01T00:00:00Z"))

	// Synthetic: neither config present reads as an empty config, not a panic.
	var bare machineRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id":"m"}`), &bare))
	assert.Empty(t, bare.config().Image)
	assert.Nil(t, bare.config().AutoDestroy)
}

// Synthetic: the spec documents autostop as off, stop or suspend, but the API
// still answers false and true (fly-go machine_types.go MachineAutostop).
func TestAutostopAcceptsBooleanAndString(t *testing.T) {
	cases := map[string]autostop{
		`false`:     "off",
		`true`:      "stop",
		`"off"`:     "off",
		`"stop"`:    "stop",
		`"suspend"`: "suspend",
	}
	for in, want := range cases {
		var a autostop
		require.NoError(t, json.Unmarshal([]byte(in), &a), in)
		assert.Equal(t, want, a, in)
	}
	var a autostop
	assert.Error(t, json.Unmarshal([]byte(`3`), &a))
}

// Synthetic: machinePayload, built from the Machines API OpenAPI schema.
func TestServicesToDicts(t *testing.T) {
	var rec machineRecord
	require.NoError(t, json.Unmarshal([]byte(machinePayload), &rec))

	dicts := servicesToDicts(rec.config().Services)
	require.Len(t, dicts, 1)
	svc := dicts[0].(map[string]any)
	assert.Equal(t, "tcp", svc["protocol"])
	assert.Equal(t, int64(8080), svc["internalPort"])
	assert.Equal(t, "suspend", svc["autostop"])
	assert.Equal(t, true, svc["autostart"])
	assert.Equal(t, int64(0), svc["minMachinesRunning"])

	ports := svc["ports"].([]any)
	require.Len(t, ports, 2)
	p80 := ports[0].(map[string]any)
	assert.Equal(t, int64(80), p80["port"])
	assert.Equal(t, true, p80["forceHttps"])
	assert.Nil(t, p80["startPort"])
	assert.Nil(t, p80["tlsVersions"])
	assert.Equal(t, []any{"TLSv1.2", "TLSv1.3"}, ports[1].(map[string]any)["tlsVersions"])

	checks := svc["checks"].([]any)
	require.Len(t, checks, 1)
	assert.Equal(t, "/healthz", checks[0].(map[string]any)["path"])
	assert.NotContains(t, checks[0].(map[string]any), "name")

	// Synthetic: an absent autostop and autostart read as null, not off.
	bare := servicesToDicts([]machineService{{Protocol: "udp", InternalPort: 53}})
	assert.Nil(t, bare[0].(map[string]any)["autostop"])
	assert.Nil(t, bare[0].(map[string]any)["autostart"])
}

// Synthetic: machinePayload, built from the Machines API OpenAPI schema.
func TestPublicPortRanges(t *testing.T) {
	var rec machineRecord
	require.NoError(t, json.Unmarshal([]byte(machinePayload), &rec))
	assert.Equal(t, []portRange{{80, 80}, {443, 443}}, publicPortRanges(rec.config().Services))

	p := func(v int64) *int64 { return &v }

	// Synthetic: overlapping and adjacent ranges and single ports across
	// services merge, in order.
	services := []machineService{
		{Ports: []machinePort{{StartPort: p(8000), EndPort: p(8002)}, {Port: p(443)}}},
		{Ports: []machinePort{{Port: p(8001)}, {Port: p(22)}, {Port: p(8003)}, {StartPort: p(9000), EndPort: p(9001)}}},
	}
	ranges := publicPortRanges(services)
	assert.Equal(t, []portRange{{22, 22}, {443, 443}, {8000, 8003}, {9000, 9001}}, ranges)
	assert.Equal(t, []any{
		map[string]any{"start": int64(22), "end": int64(22)},
		map[string]any{"start": int64(443), "end": int64(443)},
		map[string]any{"start": int64(8000), "end": int64(8003)},
		map[string]any{"start": int64(9000), "end": int64(9001)},
	}, portRangesToDicts(ranges))
	assert.Equal(t, []any{int64(22), int64(443), int64(8000), int64(8001), int64(8002), int64(8003), int64(9000), int64(9001)},
		expandPortRanges(ranges))

	// Synthetic: a malformed range is clamped to valid ports, and an inverted
	// one is dropped.
	clamped := publicPortRanges([]machineService{{Ports: []machinePort{
		{StartPort: p(65534), EndPort: p(70000)},
		{StartPort: p(500), EndPort: p(400)},
	}}})
	assert.Equal(t, []portRange{{65534, 65535}}, clamped)

	// Synthetic: a service that accepts every port is one range, not 65536
	// entries, until publicPorts is read.
	all := publicPortRanges([]machineService{{Ports: []machinePort{{StartPort: p(0), EndPort: p(65535)}, {Port: p(80)}}}})
	assert.Equal(t, []portRange{{0, 65535}}, all)
	assert.Len(t, expandPortRanges(all), 65536)

	// Synthetic: a machine with no services exposes nothing.
	assert.Empty(t, publicPortRanges(nil))
	assert.Empty(t, expandPortRanges(nil))
}

// Synthetic: machinePayload, built from the Machines API OpenAPI schema.
func TestChecksToDictsSortsByName(t *testing.T) {
	var rec machineRecord
	require.NoError(t, json.Unmarshal([]byte(machinePayload), &rec))
	checks := checksToDicts(rec.config().Checks)
	require.Len(t, checks, 2)
	first := checks[0].(map[string]any)
	assert.Equal(t, "aa-ready", first["name"])
	assert.Equal(t, "readiness", first["kind"])
	assert.Equal(t, "zz-tcp", checks[1].(map[string]any)["name"])
	assert.Equal(t, int64(8080), checks[1].(map[string]any)["port"])
}

// Synthetic: machinePayload. The environment's values never leave the
// record: only the names do.
func TestEnvironmentVariableNamesCarryNoValues(t *testing.T) {
	var rec machineRecord
	require.NoError(t, json.Unmarshal([]byte(machinePayload), &rec))
	names := rec.config().Env
	assert.Equal(t, envNames{"DATABASE_URL", "PORT"}, names)
	for _, n := range names {
		assert.NotContains(t, n, "placeholder-value")
	}

	// Synthetic: a non-string value (the schema says string, a number must not
	// fail the machine) still yields its name.
	var odd machineRecord
	require.NoError(t, json.Unmarshal([]byte(`{"config":{"env":{"N":1,"S":"x"}}}`), &odd))
	assert.Equal(t, envNames{"N", "S"}, odd.config().Env)
}

// Synthetic: from https://docs.fly.io/api/machines/openapi.json, the Volume
// schema of GET /v1/apps/{app_name}/volumes.
func TestVolumeRecordDecodes(t *testing.T) {
	var rec volumeRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "vol_1", "name": "data", "state": "created", "type": "local",
		"size_gb": 10, "region": "ams", "zone": "a1b2", "encrypted": true,
		"created_at": "2026-10-01T00:00:00Z", "attached_machine_id": "148e4d55f36278",
		"attached_alloc_id": null, "snapshot_retention": 5, "auto_backup_enabled": true,
		"fstype": "ext4", "block_size": 4096, "host_status": "ok"
	}`), &rec))
	assert.Equal(t, int64(10), *rec.SizeGB)
	assert.True(t, *rec.Encrypted)
	assert.Equal(t, int64(5), *rec.SnapshotRetention)
	assert.True(t, *rec.AutoBackupEnabled)
	assert.Equal(t, "148e4d55f36278", *rec.AttachedMachineID)

	// Synthetic: an unencrypted, detached volume reads false and nil, and an
	// absent encrypted flag stays nil rather than false.
	var detached volumeRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id":"vol_2","encrypted":false,"attached_machine_id":null}`), &detached))
	assert.False(t, *detached.Encrypted)
	assert.Nil(t, detached.AttachedMachineID)
	var absent volumeRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id":"vol_3"}`), &absent))
	assert.Nil(t, absent.Encrypted)
}

// Synthetic: from https://docs.fly.io/api/machines/openapi.json. A machine
// mounting a volume and the volume attached to it resolve to each other
// through the app's cached lists: one request per list, however many
// references are followed.
func TestMachineAndVolumeReferences(t *testing.T) {
	calls := map[string]int{}
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		calls[r.URL.Path]++
		switch r.URL.Path {
		case "/v1/apps":
			_, _ = io.WriteString(w, `{"apps":[{"id":"app_1","name":"my-app","status":"deployed"}]}`)
		case "/v1/apps/my-app/machines":
			_, _ = io.WriteString(w, `[`+machinePayload+`,{"id":"m2","name":"worker","config":{"image":"worker:1"}}]`)
		case "/v1/apps/my-app/volumes":
			_, _ = io.WriteString(w, `[{"id":"vol_1","name":"data","encrypted":true,"size_gb":10,"attached_machine_id":"148e4d55f36278"},
				{"id":"vol_2","name":"spare","encrypted":false,"attached_machine_id":null}]`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	apps, err := listApps(runtime)
	require.NoError(t, err)
	app := apps[0].(*mqlFlyioApp)

	machines, err := app.machines()
	require.NoError(t, err)
	require.Len(t, machines, 2)
	web := machines[0].(*mqlFlyioMachine)
	assert.Equal(t, "shared", web.CpuKind.Data)
	ports, err := web.publicPorts()
	require.NoError(t, err)
	assert.Equal(t, []any{int64(80), int64(443)}, ports)
	assert.Equal(t, "on-failure", web.RestartPolicy.Data)

	vols, err := web.volumes()
	require.NoError(t, err)
	require.Len(t, vols, 1)
	assert.Equal(t, "vol_1", vols[0].(*mqlFlyioVolume).Id.Data)

	// A machine without mounts has no volumes and needs no volume request.
	worker := machines[1].(*mqlFlyioMachine)
	none, err := worker.volumes()
	require.NoError(t, err)
	assert.Empty(t, none)

	all, err := app.volumes()
	require.NoError(t, err)
	require.Len(t, all, 2)
	attached, err := all[0].(*mqlFlyioVolume).attachedMachine()
	require.NoError(t, err)
	assert.Same(t, web, attached)

	spare := all[1].(*mqlFlyioVolume)
	detached, err := spare.attachedMachine()
	require.NoError(t, err)
	assert.Nil(t, detached)
	assert.True(t, spare.AttachedMachine.IsNull())

	owner, err := web.app()
	require.NoError(t, err)
	assert.Same(t, app, owner)

	// The lists are built once: a second read returns the same resources.
	again, err := app.machines()
	require.NoError(t, err)
	assert.Same(t, web, again[0])

	assert.Equal(t, 1, calls["/v1/apps"])
	assert.Equal(t, 1, calls["/v1/apps/my-app/machines"])
	assert.Equal(t, 1, calls["/v1/apps/my-app/volumes"])
}
