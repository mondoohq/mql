// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/flyio/connection"
	"go.mondoo.com/mql/types"
)

// machineRecord is a Machine from GET /v1/apps/{app}/machines.
type machineRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	State      string `json:"state"`
	Region     string `json:"region"`
	PrivateIP  string `json:"private_ip"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
	HostStatus string `json:"host_status"`
	ImageRef   *struct {
		Registry   string `json:"registry"`
		Repository string `json:"repository"`
		Tag        string `json:"tag"`
		Digest     string `json:"digest"`
	} `json:"image_ref"`
	Checks []struct {
		Name      string `json:"name"`
		Status    string `json:"status"`
		UpdatedAt string `json:"updated_at"`
	} `json:"checks"`
	Config *machineConfig `json:"config"`
	// IncompleteConfig stands in for config when the host is unreachable.
	IncompleteConfig *machineConfig `json:"incomplete_config"`
}

// config returns the machine's configuration, falling back to the partial
// configuration the API returns when the host cannot be reached.
func (m *machineRecord) config() *machineConfig {
	if m.Config != nil {
		return m.Config
	}
	if m.IncompleteConfig != nil {
		return m.IncompleteConfig
	}
	return &machineConfig{}
}

type machineConfig struct {
	Image string `json:"image"`
	// Env holds only the names of the environment variables; the values are
	// dropped while decoding and never kept.
	Env      envNames          `json:"env"`
	Metadata map[string]string `json:"metadata"`
	Schedule string            `json:"schedule"`
	// AutoDestroy is a pointer so an absent value reads as null, not false.
	AutoDestroy *bool `json:"auto_destroy"`
	Guest       *struct {
		CPUKind  string `json:"cpu_kind"`
		CPUs     *int64 `json:"cpus"`
		MemoryMB *int64 `json:"memory_mb"`
	} `json:"guest"`
	Services []machineService        `json:"services"`
	Checks   map[string]machineCheck `json:"checks"`
	Restart  *struct {
		Policy     string `json:"policy"`
		MaxRetries *int64 `json:"max_retries"`
	} `json:"restart"`
	Mounts []struct {
		Volume string `json:"volume"`
		Path   string `json:"path"`
		Name   string `json:"name"`
	} `json:"mounts"`
}

type machineService struct {
	Protocol           string         `json:"protocol"`
	InternalPort       int64          `json:"internal_port"`
	Autostop           *autostop      `json:"autostop"`
	Autostart          *bool          `json:"autostart"`
	MinMachinesRunning *int64         `json:"min_machines_running"`
	Ports              []machinePort  `json:"ports"`
	Checks             []machineCheck `json:"checks"`
}

type machinePort struct {
	Port       *int64   `json:"port"`
	StartPort  *int64   `json:"start_port"`
	EndPort    *int64   `json:"end_port"`
	Handlers   []string `json:"handlers"`
	ForceHTTPS bool     `json:"force_https"`
	TLSOptions *struct {
		Versions []string `json:"versions"`
	} `json:"tls_options"`
}

type machineCheck struct {
	Type        string `json:"type"`
	Kind        string `json:"kind"`
	Port        *int64 `json:"port"`
	Interval    string `json:"interval"`
	Timeout     string `json:"timeout"`
	GracePeriod string `json:"grace_period"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Protocol    string `json:"protocol"`
}

// envNames decodes a machine's env object into its sorted keys. The values
// are skipped, so they are not kept in memory with the machine.
type envNames []string

func (e *envNames) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	names := make([]string, 0, len(raw))
	for k := range raw {
		names = append(names, k)
	}
	sort.Strings(names)
	*e = names
	return nil
}

// autostop is a service's autostop setting. The API documents it as one of
// off, stop or suspend, but still answers false and true for off and stop.
type autostop string

func (a *autostop) UnmarshalJSON(b []byte) error {
	var asBool bool
	if err := json.Unmarshal(b, &asBool); err == nil {
		if asBool {
			*a = "stop"
		} else {
			*a = "off"
		}
		return nil
	}
	var asString string
	if err := json.Unmarshal(b, &asString); err != nil {
		return fmt.Errorf("autostop: expected a boolean or a string, got %s", string(b))
	}
	*a = autostop(asString)
	return nil
}

func intPtrToAny(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func boolPtrToAny(v *bool) any {
	if v == nil {
		return nil
	}
	return *v
}

func checkToDict(name string, c machineCheck) map[string]any {
	d := map[string]any{
		"type":        c.Type,
		"kind":        c.Kind,
		"port":        intPtrToAny(c.Port),
		"interval":    c.Interval,
		"timeout":     c.Timeout,
		"gracePeriod": c.GracePeriod,
		"method":      c.Method,
		"path":        c.Path,
		"protocol":    c.Protocol,
	}
	if name != "" {
		d["name"] = name
	}
	return d
}

// servicesToDicts renders the services as the dicts the `services` field
// documents.
func servicesToDicts(services []machineService) []any {
	out := make([]any, 0, len(services))
	for _, s := range services {
		ports := make([]any, 0, len(s.Ports))
		for _, p := range s.Ports {
			var tlsVersions []any
			if p.TLSOptions != nil {
				tlsVersions = strSliceToAny(p.TLSOptions.Versions)
			}
			ports = append(ports, map[string]any{
				"port":        intPtrToAny(p.Port),
				"startPort":   intPtrToAny(p.StartPort),
				"endPort":     intPtrToAny(p.EndPort),
				"handlers":    strSliceToAny(p.Handlers),
				"forceHttps":  p.ForceHTTPS,
				"tlsVersions": tlsVersions,
			})
		}
		checks := make([]any, 0, len(s.Checks))
		for _, c := range s.Checks {
			checks = append(checks, checkToDict("", c))
		}
		var stop any
		if s.Autostop != nil {
			stop = string(*s.Autostop)
		}
		out = append(out, map[string]any{
			"protocol":           s.Protocol,
			"internalPort":       s.InternalPort,
			"autostop":           stop,
			"autostart":          boolPtrToAny(s.Autostart),
			"minMachinesRunning": intPtrToAny(s.MinMachinesRunning),
			"ports":              ports,
			"checks":             checks,
		})
	}
	return out
}

// maxPort is the highest valid TCP or UDP port; ranges are clamped to it.
const maxPort = 65535

// portRange is an inclusive range of ports.
type portRange struct {
	start, end int64
}

// publicPortRanges returns the ports the services accept through the Fly proxy
// as sorted ranges, with overlapping and adjacent ranges merged. A range is
// kept as its two ends, so a service that accepts 1-65535 costs one entry,
// not 65535.
func publicPortRanges(services []machineService) []portRange {
	var ranges []portRange
	add := func(start, end int64) {
		if start < 0 {
			start = 0
		}
		if end > maxPort {
			end = maxPort
		}
		if start > end {
			return
		}
		ranges = append(ranges, portRange{start, end})
	}
	for _, s := range services {
		for _, p := range s.Ports {
			if p.Port != nil {
				add(*p.Port, *p.Port)
			}
			if p.StartPort != nil && p.EndPort != nil {
				add(*p.StartPort, *p.EndPort)
			}
		}
	}
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	merged := []portRange{ranges[0]}
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end+1 {
			if r.end > last.end {
				last.end = r.end
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

func portRangesToDicts(ranges []portRange) []any {
	out := make([]any, 0, len(ranges))
	for _, r := range ranges {
		out = append(out, map[string]any{"start": r.start, "end": r.end})
	}
	return out
}

// expandPortRanges lists every port of the ranges, in order. The ranges
// come from publicPortRanges, clamped to 0-65535 and merged, so the list
// holds at most 65536 ports per machine however many services overlap.
// publicPorts is computed, so this runs only when a query reads it.
func expandPortRanges(ranges []portRange) []any {
	n := 0
	for _, r := range ranges {
		n += int(r.end-r.start) + 1
	}
	out := make([]any, 0, n)
	for _, r := range ranges {
		for p := r.start; p <= r.end; p++ {
			out = append(out, p)
		}
	}
	return out
}

// checksToDicts renders the machine-level checks map as a list sorted by name.
func checksToDicts(checks map[string]machineCheck) []any {
	names := make([]string, 0, len(checks))
	for name := range checks {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]any, 0, len(names))
	for _, name := range names {
		out = append(out, checkToDict(name, checks[name]))
	}
	return out
}

type mqlFlyioMachineInternal struct {
	appName      string
	mountVolumes []string
	portRanges   []portRange
}

func fetchMachines(ctx context.Context, conn *connection.FlyioConnection, app string) ([]machineRecord, error) {
	q := url.Values{}
	q.Set("limit", "1000")
	return connection.GetHeaderPaged[machineRecord](ctx, conn, appPath(app, "/machines"), q)
}

func newMachine(runtime *plugin.Runtime, appName string, rec machineRecord) (*mqlFlyioMachine, error) {
	cfg := rec.config()

	var imageRef any
	if rec.ImageRef != nil {
		imageRef = map[string]any{
			"registry":   rec.ImageRef.Registry,
			"repository": rec.ImageRef.Repository,
			"tag":        rec.ImageRef.Tag,
			"digest":     rec.ImageRef.Digest,
		}
	}

	var cpuKind *string
	var cpus, memory *int64
	if cfg.Guest != nil {
		cpuKind, cpus, memory = &cfg.Guest.CPUKind, cfg.Guest.CPUs, cfg.Guest.MemoryMB
	}

	var restartPolicy *string
	var restartRetries *int64
	if cfg.Restart != nil {
		restartPolicy, restartRetries = &cfg.Restart.Policy, cfg.Restart.MaxRetries
	}

	statuses := make([]any, 0, len(rec.Checks))
	for _, c := range rec.Checks {
		statuses = append(statuses, map[string]any{
			"name":      c.Name,
			"status":    c.Status,
			"updatedAt": c.UpdatedAt,
		})
	}

	mounts := make([]any, 0, len(cfg.Mounts))
	mountVolumes := make([]string, 0, len(cfg.Mounts))
	for _, m := range cfg.Mounts {
		mounts = append(mounts, map[string]any{"volume": m.Volume, "path": m.Path, "name": m.Name})
		mountVolumes = append(mountVolumes, m.Volume)
	}

	metadata := map[string]any{}
	for k, v := range cfg.Metadata {
		metadata[k] = v
	}
	ranges := publicPortRanges(cfg.Services)

	res, err := CreateResource(runtime, "flyio.machine", map[string]*llx.RawData{
		"__id":                     llx.StringData("flyio.machine/" + rec.ID),
		"id":                       llx.StringData(rec.ID),
		"name":                     llx.StringData(rec.Name),
		"state":                    llx.StringData(rec.State),
		"region":                   llx.StringData(rec.Region),
		"privateIp":                llx.StringData(rec.PrivateIP),
		"createdAt":                llx.TimeDataPtr(parseTime(rec.CreatedAt)),
		"updatedAt":                llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
		"image":                    llx.StringData(cfg.Image),
		"imageRef":                 llx.DictData(imageRef),
		"cpuKind":                  llx.StringDataPtr(cpuKind),
		"cpus":                     llx.IntDataPtr(cpus),
		"memoryMb":                 llx.IntDataPtr(memory),
		"services":                 llx.ArrayData(servicesToDicts(cfg.Services), types.Dict),
		"publicPortRanges":         llx.ArrayData(portRangesToDicts(ranges), types.Dict),
		"checks":                   llx.ArrayData(checksToDicts(cfg.Checks), types.Dict),
		"checkStatuses":            llx.ArrayData(statuses, types.Dict),
		"restartPolicy":            llx.StringDataPtr(restartPolicy),
		"restartMaxRetries":        llx.IntDataPtr(restartRetries),
		"autoDestroy":              llx.BoolDataPtr(cfg.AutoDestroy),
		"schedule":                 llx.StringData(cfg.Schedule),
		"environmentVariableNames": llx.ArrayData(strSliceToAny(cfg.Env), types.String),
		"metadata":                 llx.MapData(metadata, types.String),
		"hostStatus":               llx.StringData(rec.HostStatus),
		"mounts":                   llx.ArrayData(mounts, types.Dict),
	})
	if err != nil {
		return nil, err
	}
	machine := res.(*mqlFlyioMachine)
	machine.appName = appName
	machine.mountVolumes = mountVolumes
	machine.portRanges = ranges
	return machine, nil
}

// publicPorts expands the machine's port ranges only when it is queried.
func (m *mqlFlyioMachine) publicPorts() ([]any, error) {
	return expandPortRanges(m.portRanges), nil
}

// machineIndex holds an app's machines, built once per connection, with a
// lookup by id. Only the built resources are kept, not the API records.
type machineIndex struct {
	list []*mqlFlyioMachine
	byID map[string]*mqlFlyioMachine
}

func loadMachines(runtime *plugin.Runtime, appName string) (*machineIndex, error) {
	conn := flyConn(runtime)
	return connection.Memoized(conn, "machines/"+appName, func() (*machineIndex, error) {
		recs, err := fetchMachines(context.Background(), conn, appName)
		if err != nil {
			return nil, connection.Classify(err)
		}
		idx := &machineIndex{
			list: make([]*mqlFlyioMachine, 0, len(recs)),
			byID: make(map[string]*mqlFlyioMachine, len(recs)),
		}
		for _, rec := range recs {
			m, err := newMachine(runtime, appName, rec)
			if err != nil {
				return nil, err
			}
			idx.list = append(idx.list, m)
			idx.byID[rec.ID] = m
		}
		return idx, nil
	})
}

func (a *mqlFlyioApp) machines() ([]any, error) {
	idx, err := loadMachines(a.MqlRuntime, a.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(idx.list))
	for _, m := range idx.list {
		out = append(out, m)
	}
	return out, nil
}

func (m *mqlFlyioMachine) app() (*mqlFlyioApp, error) {
	return appByName(m.MqlRuntime, m.appName)
}

// volumes resolves the machine's mounts against the app's cached volume list.
// A mount names its volume by id; a mount whose volume is gone is skipped.
func (m *mqlFlyioMachine) volumes() ([]any, error) {
	out := []any{}
	if len(m.mountVolumes) == 0 {
		return out, nil
	}
	idx, err := loadVolumes(m.MqlRuntime, m.appName)
	if err != nil {
		return nil, err
	}
	for _, ref := range m.mountVolumes {
		if v, ok := idx.byID[ref]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}

// --- volumes ---------------------------------------------------------------

// volumeRecord is a Volume from GET /v1/apps/{app}/volumes.
type volumeRecord struct {
	ID                string  `json:"id"`
	Name              string  `json:"name"`
	State             string  `json:"state"`
	SizeGB            *int64  `json:"size_gb"`
	Region            string  `json:"region"`
	Zone              string  `json:"zone"`
	Encrypted         *bool   `json:"encrypted"`
	CreatedAt         string  `json:"created_at"`
	SnapshotRetention *int64  `json:"snapshot_retention"`
	AutoBackupEnabled *bool   `json:"auto_backup_enabled"`
	Fstype            string  `json:"fstype"`
	AttachedMachineID *string `json:"attached_machine_id"`
}

type mqlFlyioVolumeInternal struct {
	appName           string
	attachedMachineID string
}

func fetchVolumes(ctx context.Context, conn *connection.FlyioConnection, app string) ([]volumeRecord, error) {
	q := url.Values{}
	q.Set("limit", "1000")
	return connection.GetHeaderPaged[volumeRecord](ctx, conn, appPath(app, "/volumes"), q)
}

// volumeIndex holds an app's volumes, built once per connection, with a
// lookup by id for the machines' mounts.
type volumeIndex struct {
	list []*mqlFlyioVolume
	byID map[string]*mqlFlyioVolume
}

func loadVolumes(runtime *plugin.Runtime, appName string) (*volumeIndex, error) {
	conn := flyConn(runtime)
	return connection.Memoized(conn, "volumes/"+appName, func() (*volumeIndex, error) {
		recs, err := fetchVolumes(context.Background(), conn, appName)
		if err != nil {
			return nil, connection.Classify(err)
		}
		list, err := newVolumes(runtime, appName, recs)
		if err != nil {
			return nil, err
		}
		idx := &volumeIndex{list: list, byID: make(map[string]*mqlFlyioVolume, len(list))}
		for _, v := range list {
			idx.byID[v.Id.Data] = v
		}
		return idx, nil
	})
}

func newVolumes(runtime *plugin.Runtime, appName string, recs []volumeRecord) ([]*mqlFlyioVolume, error) {
	out := make([]*mqlFlyioVolume, 0, len(recs))
	for _, rec := range recs {
		res, err := CreateResource(runtime, "flyio.volume", map[string]*llx.RawData{
			"__id":                  llx.StringData("flyio.volume/" + rec.ID),
			"id":                    llx.StringData(rec.ID),
			"name":                  llx.StringData(rec.Name),
			"state":                 llx.StringData(rec.State),
			"sizeGb":                llx.IntDataPtr(rec.SizeGB),
			"region":                llx.StringData(rec.Region),
			"zone":                  llx.StringData(rec.Zone),
			"encrypted":             llx.BoolDataPtr(rec.Encrypted),
			"createdAt":             llx.TimeDataPtr(parseTime(rec.CreatedAt)),
			"snapshotRetentionDays": llx.IntDataPtr(rec.SnapshotRetention),
			"autoBackupEnabled":     llx.BoolDataPtr(rec.AutoBackupEnabled),
			"filesystemType":        llx.StringData(rec.Fstype),
		})
		if err != nil {
			return nil, err
		}
		vol := res.(*mqlFlyioVolume)
		vol.appName = appName
		if rec.AttachedMachineID != nil {
			vol.attachedMachineID = *rec.AttachedMachineID
		}
		out = append(out, vol)
	}
	return out, nil
}

func (a *mqlFlyioApp) volumes() ([]any, error) {
	idx, err := loadVolumes(a.MqlRuntime, a.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(idx.list))
	for _, v := range idx.list {
		out = append(out, v)
	}
	return out, nil
}

func (v *mqlFlyioVolume) app() (*mqlFlyioApp, error) {
	return appByName(v.MqlRuntime, v.appName)
}

func (v *mqlFlyioVolume) attachedMachine() (*mqlFlyioMachine, error) {
	if v.attachedMachineID != "" {
		idx, err := loadMachines(v.MqlRuntime, v.appName)
		if err != nil {
			return nil, err
		}
		if m, ok := idx.byID[v.attachedMachineID]; ok {
			return m, nil
		}
	}
	v.AttachedMachine.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
