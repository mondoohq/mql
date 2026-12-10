// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
)

const (
	cgroupRoot = "/sys/fs/cgroup"

	// cgroupControllersFile marks a directory as a cgroup v2 node. Its
	// presence at the mount point also identifies the unified hierarchy.
	cgroupControllersFile = "cgroup.controllers"

	// cgroupV1MemoryDir is the per-controller hierarchy that only exists
	// under cgroup v1.
	cgroupV1MemoryDir = "memory"

	// procCgroupsPath lists the controllers the kernel knows and the v1
	// hierarchy each one is attached to.
	procCgroupsPath = "/proc/cgroups"

	// procMountinfoPath lists the filesystems mounted in the scanning
	// process's mount namespace, including every cgroup hierarchy.
	procMountinfoPath = "/proc/self/mountinfo"

	// cgroupHybridUnifiedDir is where systemd and OpenRC mount the cgroup v2
	// hierarchy next to the v1 hierarchies in hybrid mode.
	cgroupHybridUnifiedDir = cgroupRoot + "/unified"
)

// cgroupAttrFiles are the v2 attribute files read for every cgroup, in
// addition to cgroupControllersFile. Files that are absent (the root
// cgroup, or a cgroup without that controller enabled) are skipped, and
// the builder reports their fields as null.
var cgroupAttrFiles = []string{
	"cgroup.type",
	"memory.max",
	"memory.current",
	"memory.high",
	"memory.swap.max",
	"cpu.max",
	"cpu.weight",
	"pids.max",
	"pids.current",
	"cgroup.procs",
}

type mqlCgroupsInternal struct {
	lock     sync.Mutex
	probed   atomic.Bool
	detected *cgroupDetection
	probeErr error
}

// mqlCgroupInternal holds a cgroup's children, read from its directory the
// first time they are asked for. Only the root is read up front, so version
// and controllers cost one directory on a node with thousands of pod
// cgroups, and the whole tree is read only for list or a walk down to the
// leaves.
type mqlCgroupInternal struct {
	fs             afero.Fs
	childLock      sync.Mutex
	childrenLoaded bool
	childResources []any
	childErr       error
}

type cgroupDetection struct {
	version     int64
	controllers []string
	// controllersErr is why controllers could not be read, when they could
	// not; it fails only that field, not the version.
	controllersErr error
	root           *mqlCgroup
}

func (c *mqlCgroups) id() (string, error) {
	return "cgroups", nil
}

func (c *mqlCgroups) probe() (*cgroupDetection, error) {
	if c.probed.Load() {
		return c.detected, c.probeErr
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.probed.Load() {
		return c.detected, c.probeErr
	}
	c.detected, c.probeErr = c.doProbe()
	c.probed.Store(true)
	return c.detected, c.probeErr
}

func (c *mqlCgroups) doProbe() (*cgroupDetection, error) {
	det := &cgroupDetection{controllers: []string{}}

	conn, ok := c.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return det, fmt.Errorf("cgroups requires a filesystem connection, got %T", c.MqlRuntime.Connection)
	}
	fs := conn.FileSystem()

	det.version = detectCgroupVersion(fs)
	if det.version == 1 {
		// v1 has no cgroup.controllers file; the kernel lists its
		// controllers in /proc/cgroups instead. The per-controller
		// hierarchies themselves are not modeled, so root and list stay
		// null rather than reading as a host with no cgroups.
		content, err := afero.ReadFile(fs, procCgroupsPath)
		if err != nil {
			det.controllersErr = fmt.Errorf("cannot read the cgroup v1 controllers from %s: %w", procCgroupsPath, err)
			return det, nil
		}
		det.controllers = parseProcCgroups(string(content))
		// On a hybrid host the unified hierarchy holds the controllers no v1
		// hierarchy has (memory and cpuset on an OpenRC host whose kernel
		// lacks the v1 memory controller). systemd's hybrid mode binds every
		// controller to v1, so this file is empty there.
		if unified, err := afero.ReadFile(fs, path.Join(cgroupHybridUnifiedDir, cgroupControllersFile)); err == nil {
			det.controllers = appendMissing(det.controllers, strings.Fields(string(unified)))
		}
		return det, nil
	}
	if det.version != 2 {
		// version 0 means there is no cgroup mount to walk
		return det, nil
	}

	// A root that cannot be read is an error rather than an empty result:
	// reporting "v2 with no controllers" would assert something false about
	// the target.
	parsed, ok := readCgroupDir(fs, cgroupRoot)
	if !ok {
		return det, fmt.Errorf("cannot read the cgroup v2 root at %s", cgroupRoot)
	}
	root, err := buildCgroupResource(c.MqlRuntime, fs, "/", parsed)
	if err != nil {
		return det, err
	}
	det.root = root

	if det.root != nil {
		// Copy out controllers as []string so we don't share the backing
		// array with the resource's RawData (mutating one would mutate
		// the other).
		raw := det.root.Controllers.Data
		det.controllers = make([]string, 0, len(raw))
		for _, v := range raw {
			if s, ok := v.(string); ok {
				det.controllers = append(det.controllers, s)
			}
		}
	}
	// If the v2 probe matched but the root has no controllers, the
	// unified hierarchy is effectively unusable from a query
	// standpoint. Report version=0 so callers don't see a confusing
	// "v2 with no controllers" state.
	if det.root != nil && len(det.controllers) == 0 {
		det.version = 0
	}
	return det, nil
}

// parseProcCgroups returns the controllers /proc/cgroups lists as enabled
// and attached to a v1 hierarchy, in the kernel's order. A controller with
// hierarchy 0 is not mounted on any v1 hierarchy (on a hybrid host it may
// sit on the unified one), so it is not available to v1 cgroups.
//
//	#subsys_name	hierarchy	num_cgroups	enabled
//	cpuset	3	1	1
func parseProcCgroups(content string) []string {
	controllers := []string{}
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fields[1] == "0" || fields[3] != "1" {
			continue
		}
		controllers = append(controllers, fields[0])
	}
	return controllers
}

// appendMissing appends the entries of add that list does not hold yet.
func appendMissing(list []string, add []string) []string {
	for _, s := range add {
		if !slices.Contains(list, s) {
			list = append(list, s)
		}
	}
	return list
}

// detectCgroupVersion reports what cgroup mode the target is running in.
// It returns 2 when the unified hierarchy is mounted at /sys/fs/cgroup,
// 1 when v1 hierarchies are in use (alone, or next to a unified hierarchy
// at /sys/fs/cgroup/unified in hybrid mode), and 0 when no cgroup
// filesystem is mounted.
func detectCgroupVersion(fs afero.Fs) int64 {
	// Open rather than Stat: an unreadable marker file is not a usable
	// unified hierarchy, and the v1 fallback may still apply.
	if f, err := fs.Open(path.Join(cgroupRoot, cgroupControllersFile)); err == nil {
		f.Close()
		return 2
	}
	if fi, err := fs.Stat(path.Join(cgroupRoot, cgroupV1MemoryDir)); err == nil && fi.IsDir() {
		return 1
	}
	// A kernel built without the v1 memory controller has no memory
	// hierarchy even when every other controller is on v1, so the mounts
	// decide.
	if content, err := afero.ReadFile(fs, procMountinfoPath); err == nil && hasCgroupV1Mount(string(content)) {
		return 1
	}
	return 0
}

// hasCgroupV1Mount reports whether a /proc/<pid>/mountinfo lists a cgroup
// v1 hierarchy. The filesystem type follows the " - " separator:
//
//	26 25 0:22 / /sys/fs/cgroup/systemd rw,nosuid shared:10 - cgroup cgroup rw,name=systemd
func hasCgroupV1Mount(mountinfo string) bool {
	for line := range strings.SplitSeq(mountinfo, "\n") {
		_, after, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		fields := strings.Fields(after)
		if len(fields) > 0 && fields[0] == "cgroup" {
			return true
		}
	}
	return false
}

// readCgroupChildren reads the cgroups directly below dir, in directory
// order. A subdirectory that is not a cgroup node is left out.
func readCgroupChildren(fs afero.Fs, dir string) ([]parsedCgroup, error) {
	entries, err := afero.ReadDir(fs, dir)
	if err != nil {
		return nil, fmt.Errorf("cannot list the cgroup at %s: %w", dir, err)
	}
	var out []parsedCgroup
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if cg, ok := readCgroupDir(fs, path.Join(dir, entry.Name())); ok {
			out = append(out, cg)
		}
	}
	return out, nil
}

// readCgroupDir reads one cgroup directory's attribute files. A
// directory without a readable cgroup.controllers is not a cgroup node
// and reports false.
func readCgroupDir(fs afero.Fs, dir string) (parsedCgroup, bool) {
	controllers, err := afero.ReadFile(fs, path.Join(dir, cgroupControllersFile))
	if err != nil {
		return parsedCgroup{}, false
	}

	cg := parsedCgroup{
		rawPath: dir,
		attrs:   map[string]string{cgroupControllersFile: flattenCgroupAttr(controllers)},
	}
	for _, name := range cgroupAttrFiles {
		data, err := afero.ReadFile(fs, path.Join(dir, name))
		if err != nil {
			continue
		}
		cg.attrs[name] = flattenCgroupAttr(data)
	}
	return cg, true
}

// flattenCgroupAttr collapses a cgroup attribute file into the
// single-line form the resource builder expects. cgroup.procs is one
// PID per line and callers split it on whitespace, so newlines become
// spaces and the surrounding whitespace is trimmed.
func flattenCgroupAttr(data []byte) string {
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\n", " "))
}

func (c *mqlCgroups) version() (int64, error) {
	d, err := c.probe()
	if err != nil {
		return 0, err
	}
	return d.version, nil
}

func (c *mqlCgroups) controllers() ([]any, error) {
	d, err := c.probe()
	if err != nil {
		return nil, err
	}
	if d.controllersErr != nil {
		return nil, classifyFsError(d.controllersErr)
	}
	out := make([]any, len(d.controllers))
	for i, s := range d.controllers {
		out[i] = s
	}
	return out, nil
}

func (c *mqlCgroups) root() (*mqlCgroup, error) {
	d, err := c.probe()
	if err != nil {
		return nil, err
	}
	if d.root == nil {
		c.Root.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d.root, nil
}

// list walks the whole tree, root first and then depth-first in directory
// order. A subtree the scan cannot list is left out, so a single delegated
// cgroup the scanner cannot enter does not discard the rest of the tree;
// that cgroup's children report the error.
func (c *mqlCgroups) list() ([]any, error) {
	d, err := c.probe()
	if err != nil {
		return nil, err
	}
	if d.version == 1 {
		// the v1 hierarchies are not walked, so the list is unknown, not empty
		c.List.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	out := []any{}
	if d.root == nil {
		return out, nil
	}
	if _, err := d.root.loadChildren(); err != nil {
		return nil, err
	}
	var walk func(cg *mqlCgroup)
	walk = func(cg *mqlCgroup) {
		out = append(out, cg)
		children, _ := cg.loadChildren()
		for _, child := range children {
			walk(child.(*mqlCgroup))
		}
	}
	walk(d.root)
	return out, nil
}

func (cg *mqlCgroup) id() (string, error) {
	return "cgroup:" + cg.Path.Data, nil
}

func (cg *mqlCgroup) children() ([]any, error) {
	children, err := cg.loadChildren()
	if err != nil {
		// v13 reported a cgroup it could not list as having no children
		if !plugin.StructuredErrors() {
			return []any{}, nil
		}
		return nil, classifyFsError(err)
	}
	return children, nil
}

// loadChildren reads the cgroups directly below this one, once.
func (cg *mqlCgroup) loadChildren() ([]any, error) {
	cg.childLock.Lock()
	defer cg.childLock.Unlock()
	if cg.childrenLoaded {
		return cg.childResources, cg.childErr
	}
	cg.childrenLoaded = true
	cg.childResources = []any{}
	if cg.fs == nil {
		// not created by a walk of the cgroup filesystem (e.g. a recording)
		return cg.childResources, nil
	}
	parsed, err := readCgroupChildren(cg.fs, cgroupAbsPath(cg.Path.Data))
	if err != nil {
		cg.childErr = err
		return nil, err
	}
	for _, p := range parsed {
		child, err := buildCgroupResource(cg.MqlRuntime, cg.fs, normalizeCgroupPath(p.rawPath), p)
		if err != nil {
			cg.childErr = err
			cg.childResources = nil
			return nil, err
		}
		cg.childResources = append(cg.childResources, child)
	}
	return cg.childResources, nil
}

// parsedCgroup is the raw key/value capture from one cgroup directory.
// Conversion to numeric fields happens in buildCgroupResource so the
// walk stays a flat string-to-string map.
type parsedCgroup struct {
	rawPath string
	attrs   map[string]string
}

func buildCgroupResource(runtime *plugin.Runtime, fs afero.Fs, relPath string, p parsedCgroup) (*mqlCgroup, error) {
	controllers := stringsAsAny(strings.Fields(p.attrs["cgroup.controllers"]))
	pids := pidsAsAny(strings.Fields(p.attrs["cgroup.procs"]))

	var cpuQuota, cpuPeriod *int64
	if cpuMax, ok := p.attrs["cpu.max"]; ok {
		quota, period := parseCpuMax(cpuMax)
		cpuQuota, cpuPeriod = &quota, &period
	}

	resource, err := CreateResource(runtime, "cgroup", map[string]*llx.RawData{
		"path":             llx.StringData(relPath),
		"type":             llx.StringData(strings.TrimSpace(p.attrs["cgroup.type"])),
		"unitType":         llx.StringData(cgroupUnitTypeFromPath(relPath)),
		"controllers":      llx.ArrayData(controllers, types.String),
		"memoryMax":        llx.IntDataPtr(cgroupLimitAttr(p.attrs, "memory.max")),
		"memoryHigh":       llx.IntDataPtr(cgroupLimitAttr(p.attrs, "memory.high")),
		"memoryCurrent":    llx.IntDataPtr(cgroupIntAttr(p.attrs, "memory.current")),
		"memorySwapMax":    llx.IntDataPtr(cgroupLimitAttr(p.attrs, "memory.swap.max")),
		"cpuMaxQuotaUSec":  llx.IntDataPtr(cpuQuota),
		"cpuMaxPeriodUSec": llx.IntDataPtr(cpuPeriod),
		"cpuWeight":        llx.IntDataPtr(cgroupIntAttr(p.attrs, "cpu.weight")),
		"pidsMax":          llx.IntDataPtr(cgroupLimitAttr(p.attrs, "pids.max")),
		"pidsCurrent":      llx.IntDataPtr(cgroupIntAttr(p.attrs, "pids.current")),
		"pids":             llx.ArrayData(pids, types.Int),
	})
	if err != nil {
		return nil, err
	}
	cg := resource.(*mqlCgroup)
	cg.fs = fs
	return cg, nil
}

// normalizeCgroupPath converts an absolute filesystem path under
// /sys/fs/cgroup into a path relative to the cgroup root. The root
// itself becomes "/".
func normalizeCgroupPath(absPath string) string {
	rel := strings.TrimPrefix(absPath, cgroupRoot)
	if rel == "" {
		return "/"
	}
	return rel
}

// cgroupAbsPath is the inverse of normalizeCgroupPath.
func cgroupAbsPath(relPath string) string {
	if relPath == "/" {
		return cgroupRoot
	}
	return cgroupRoot + relPath
}

// cgroupUnitTypeFromPath infers the systemd unit kind from the leaf
// name. This is distinct from the kernel's `cgroup.type` (which
// reports domain/threaded/etc.). We don't model arbitrary cgroup
// directories created outside systemd (e.g. Docker without
// systemd-cgroup) as a distinct kind — they get `other`.
func cgroupUnitTypeFromPath(path string) string {
	if path == "/" {
		return "root"
	}
	leaf := path
	if _, after, ok := strings.CutLast(path, "/"); ok {
		leaf = after
	}
	switch {
	case strings.HasSuffix(leaf, ".slice"):
		return "slice"
	case strings.HasSuffix(leaf, ".scope"):
		return "scope"
	case strings.HasSuffix(leaf, ".service"):
		return "service"
	default:
		return "other"
	}
}

// cgroupLimitAttr parses the limit file name of a cgroup, nil when the
// cgroup has no such file.
func cgroupLimitAttr(attrs map[string]string, name string) *int64 {
	s, ok := attrs[name]
	if !ok {
		return nil
	}
	v := parseCgroupMax(s)
	return &v
}

// cgroupIntAttr parses the counter or setting file name of a cgroup
// (memory.current, pids.current, cpu.weight), nil when the cgroup has no
// such file or its content is not a number.
func cgroupIntAttr(attrs map[string]string, name string) *int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(attrs[name]), 10, 64)
	if err != nil {
		return nil
	}
	return &v
}

// parseCgroupMax parses the content of a cgroup limit file. `max` (the
// kernel's literal for "no limit") becomes -1; anything else parses as an
// int64. Empty or unparseable content becomes -1 too.
func parseCgroupMax(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" || s == "max" {
		return -1
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return -1
	}
	return v
}

// parseCpuMax parses the two-value `cpu.max` file (`<quota> <period>`).
// quota may be the literal `max` meaning unlimited (-1). period
// defaults to the kernel default of 100000 microseconds when absent.
func parseCpuMax(s string) (quota, period int64) {
	quota = -1
	period = 100000
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return
	}
	if fields[0] != "max" {
		if v, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
			quota = v
		}
	}
	if len(fields) >= 2 {
		if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
			period = v
		}
	}
	return
}

func stringsAsAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func pidsAsAny(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			out = append(out, v)
		}
	}
	return out
}

// runShellCmd executes a command via the command resource. Returns
// (stdout, true, nil) on success and (empty, false, nil) when the
// command exits non-zero (e.g. a tool that is not installed, /sys/fs/cgroup
// inaccessible). A command that could not run at all is an error. This
// matches the pattern used by lvm.go and the systemd resources.
func runShellCmd(runtime *plugin.Runtime, cmdline string) (string, bool, error) {
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(cmdline),
	})
	if err != nil {
		return "", false, err
	}
	run, err := commandResult(o.(*mqlCommand))
	if err != nil {
		return "", false, err
	}
	if run.exitcode != 0 {
		return "", false, nil
	}
	return run.stdout, true, nil
}
