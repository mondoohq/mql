// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/kballard/go-shellquote"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
)

// containerInfo represents the parsed JSON output from ctr containers info
type containerInfo struct {
	ID      string `json:"ID"`
	Image   string `json:"Image"`
	Runtime struct {
		Name string `json:"Name"`
	} `json:"Runtime"`
	Snapshotter string            `json:"Snapshotter"`
	Labels      map[string]string `json:"Labels"`
	SandboxID   string            `json:"SandboxID"`
	Spec        json.RawMessage   `json:"Spec"`
}

// taskData holds information about a containerd task
type taskData struct {
	pid    int64
	status string
}

// parseNamespaceList parses the output of "ctr namespaces list -q"
func parseNamespaceList(output string) []string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	var namespaces []string
	for _, line := range lines {
		if line != "" {
			namespaces = append(namespaces, line)
		}
	}
	return namespaces
}

// parseContainerIDList parses the output of "ctr -n <ns> containers list -q"
func parseContainerIDList(output string) []string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	var containerIDs []string
	for _, line := range lines {
		if line != "" {
			containerIDs = append(containerIDs, line)
		}
	}
	return containerIDs
}

// parseTaskList parses the output of "ctr -n <ns> tasks list"
// Format: TASK    PID    STATUS
func parseTaskList(output string) map[string]taskData {
	taskInfo := make(map[string]taskData)
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for i, line := range lines {
		if i == 0 { // Skip header
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 {
			taskID := fields[0]
			pid, _ := strconv.ParseInt(fields[1], 10, 64)
			status := fields[2]
			taskInfo[taskID] = taskData{pid, status}
		}
	}
	return taskInfo
}

// parseContainerInfo parses the JSON output from "ctr -n <ns> containers info <id>"
func parseContainerInfo(jsonData []byte) (*containerInfo, error) {
	var info containerInfo
	if err := json.Unmarshal(jsonData, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// ctrBinaries are the containerd CLIs to try, in order. SUSE packages ctr as
// containerd-ctr in /usr/sbin, which is not on a non-root PATH. Docker 18.09
// and older bundle their own CLI as docker-containerd-ctr. A tarball or static
// bundle install puts ctr in /usr/local/bin, which RHEL's sudo secure_path
// leaves off root's PATH. The Kubernetes distributions that run their own
// containerd ship ctr on no PATH: RKE2 in /var/lib/rancher/rke2/bin,
// Canonical Kubernetes and MicroK8s in their snaps, and k0s only as a
// subcommand of the k0s binary. K3s links ctr onto PATH.
var ctrBinaries = [][]string{
	{"ctr"},
	{"containerd-ctr"},
	{"/usr/sbin/containerd-ctr"},
	{"docker-containerd-ctr"},
	{"/var/lib/rancher/rke2/bin/ctr"},
	{"/snap/k8s/current/bin/ctr"},
	{"/snap/microk8s/current/bin/ctr"},
	{"k0s", "ctr"},
	{"/usr/local/bin/ctr"},
}

const (
	// containerdSocket is where a standalone containerd listens by default.
	// Canonical Kubernetes uses it too.
	containerdSocket = "/run/containerd/containerd.sock"
	// dockerContainerdSocket is where dockerd's own containerd listens. dockerd
	// starts one when no containerd serves containerdSocket (SUSE's
	// containerd.service conflicts with docker.service, and Docker 18.09 and
	// older always bundle one).
	dockerContainerdSocket = "/run/docker/containerd/containerd.sock"
	// rke2ContainerdSocket is where the containerd that RKE2 and K3s run
	// listens.
	rke2ContainerdSocket = "/run/k3s/containerd/containerd.sock"
	// microk8sContainerdSocket is where MicroK8s's containerd listens.
	microk8sContainerdSocket = "/var/snap/microk8s/common/run/containerd.sock"
	// k0sContainerdSocket is where k0s's containerd listens.
	k0sContainerdSocket = "/run/k0s/containerd.sock"
)

// otherContainerdSockets are the sockets of containerds that do not serve
// containerdSocket, in order of preference.
var otherContainerdSockets = []string{
	dockerContainerdSocket,
	rke2ContainerdSocket,
	microk8sContainerdSocket,
	k0sContainerdSocket,
}

// containerdAddressArgs returns the ctr arguments that select the containerd
// socket. The default socket wins whenever it may exist, since dockerd adopts
// a running containerd's socket. Only when it is missing does ctr need
// --address, for the first other socket that is there (or hidden from this
// user, whom ctr will then report as refused).
func containerdAddressArgs(stat func(path string) error) []string {
	if err := stat(containerdSocket); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	for _, socket := range otherContainerdSockets {
		if err := stat(socket); !errors.Is(err, fs.ErrNotExist) {
			return []string{"--address", socket}
		}
	}
	return nil
}

// ctrCLIs returns the containerd command lines to try, in order.
func ctrCLIs(addressArgs []string) [][]string {
	clis := make([][]string, 0, len(ctrBinaries))
	for _, bin := range ctrBinaries {
		clis = append(clis, append(append([]string{}, bin...), addressArgs...))
	}
	return clis
}

// ctrCommand builds the command line that runs ctr with the given arguments.
func ctrCommand(cli []string, args ...string) string {
	return shellquote.Join(append(append([]string{}, cli...), args...)...)
}

// containerdTaskState returns the status and pid of a container from its task.
// A container without a task was created but never started. A stopped task
// keeps the pid of its exited process, which is no process anymore.
func containerdTaskState(task taskData, ok bool) (string, int64) {
	if !ok {
		return "created", 0
	}
	status := strings.ToLower(task.status)
	switch status {
	case "running", "paused", "pausing":
		return status, task.pid
	default:
		return status, 0
	}
}

// listContainerdNamespaces lists the containerd namespaces with the first ctr
// CLI that is installed, and returns that CLI for every later call.
func (p *mqlContainerd) listContainerdNamespaces() ([]string, []string, error) {
	conn := p.MqlRuntime.Connection.(shared.Connection)
	addressArgs := containerdAddressArgs(func(path string) error {
		_, err := conn.FileSystem().Stat(path)
		return err
	})
	var firstErr error
	for _, cli := range ctrCLIs(addressArgs) {
		o, err := CreateResource(p.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData(ctrCommand(cli, "namespaces", "list", "-q")),
		})
		if err != nil {
			return nil, nil, err
		}
		run, err := commandResult(o.(*mqlCommand))
		if err != nil {
			return nil, nil, err
		}
		if run.exitcode == 0 {
			return cli, parseNamespaceList(run.stdout), nil
		}
		listErr := errors.New("failed to list namespaces: " + run.stderr)
		if !isCtrNotInstalled(cli[0], run.exitcode, run.stderr) {
			return nil, nil, listErr
		}
		if firstErr == nil {
			firstErr = listErr
		}
	}
	return nil, nil, firstErr
}

// isCtrNotInstalled reports whether a ctr call failed because the binary is
// missing, rather than because containerd refused or is down. Shells exit with
// 127 for a command they cannot find, but sudo exits with 1 and says so on
// stderr as "sudo: <bin>: " followed by "command not found" in the remote's
// language.
func isCtrNotInstalled(bin string, exitCode int64, stderr string) bool {
	if exitCode == 127 {
		return true
	}
	return strings.HasPrefix(strings.TrimSpace(stderr), "sudo: "+bin+": ") ||
		strings.Contains(stderr, bin+": command not found") ||
		strings.Contains(stderr, bin+": not found")
}

func (p *mqlContainerd) containers() ([]any, error) {
	ctr, namespaces, err := p.listContainerdNamespaces()
	if err != nil {
		return nil, err
	}
	containers := []any{}
	// incomplete records that at least one namespace or container could not be
	// read. Combined with an empty result it means "unknown", not "none".
	incomplete := false

	for _, ns := range namespaces {
		if ns == "" {
			continue
		}

		// List containers in namespace
		o, err := CreateResource(p.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData(ctrCommand(ctr, "-n", ns, "containers", "list", "-q")),
		})
		if err != nil {
			log.Debug().Str("namespace", ns).Err(err).Msg("skipping namespace, failed to create command")
			incomplete = true
			continue
		}
		cmd := o.(*mqlCommand)
		nsRun, err := commandResult(cmd)
		if err != nil {
			return nil, err
		}
		if nsRun.exitcode != 0 {
			log.Debug().Str("namespace", ns).Str("stderr", nsRun.stderr).Msg("skipping namespace, failed to list containers")
			incomplete = true
			continue
		}

		containerIDs := parseContainerIDList(nsRun.stdout)

		// Get tasks info for this namespace to map PIDs and status
		var taskInfo map[string]taskData

		o, err = CreateResource(p.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData(ctrCommand(ctr, "-n", ns, "tasks", "list")),
		})
		if err == nil {
			cmd := o.(*mqlCommand)
			// exitcode reads as 0 on a command that never ran; parsing that
			// would report every container as taskless.
			if taskRun, taskErr := commandResult(cmd); taskErr == nil && taskRun.exitcode == 0 {
				taskInfo = parseTaskList(taskRun.stdout)
			}
		}

		type listed struct {
			id   string
			info *containerInfo
			spec *ociSpec
		}
		var infos []listed
		specs := map[string]*ociSpec{}
		for _, containerID := range containerIDs {
			if containerID == "" {
				continue
			}

			// Get container info as JSON
			o, err := CreateResource(p.MqlRuntime, "command", map[string]*llx.RawData{
				"command": llx.StringData(ctrCommand(ctr, "-n", ns, "containers", "info", containerID)),
			})
			if err != nil {
				log.Debug().Str("namespace", ns).Str("container", containerID).Err(err).Msg("skipping container, failed to create command")
				incomplete = true
				continue
			}
			cmd := o.(*mqlCommand)
			infoRun, err := commandResult(cmd)
			if err != nil {
				return nil, err
			}
			if infoRun.exitcode != 0 {
				log.Debug().Str("namespace", ns).Str("container", containerID).Str("stderr", infoRun.stderr).Msg("skipping container, failed to get info")
				incomplete = true
				continue
			}

			// Parse JSON output from ctr
			info, err := parseContainerInfo([]byte(infoRun.stdout))
			if err != nil {
				log.Debug().Str("namespace", ns).Str("container", containerID).Err(err).Msg("skipping container, failed to parse info")
				incomplete = true
				continue
			}
			spec, err := parseOCISpec(info.Spec)
			if err != nil {
				// the container is still listed, without the fields its spec gives
				log.Debug().Str("namespace", ns).Str("container", containerID).Err(err).Msg("cannot parse the container's spec")
			}
			specs[containerID] = spec
			infos = append(infos, listed{id: containerID, info: info, spec: spec})
		}

		for _, l := range infos {
			info := l.info
			containerID := l.id

			// Convert labels to map[string]any
			labels := make(map[string]any)
			for k, v := range info.Labels {
				labels[k] = v
			}

			task, ok := taskInfo[containerID]
			status, pid := containerdTaskState(task, ok)

			// Create resource with unique ID combining namespace and container ID
			resourceID := fmt.Sprintf("%s/%s", ns, containerID)

			containerRes, err := CreateResource(p.MqlRuntime, "containerd.container", map[string]*llx.RawData{
				"__id":        llx.StringData(resourceID),
				"id":          llx.StringData(containerID),
				"image":       llx.StringData(info.Image),
				"status":      llx.StringData(status),
				"labels":      llx.MapData(labels, types.String),
				"pid":         llx.IntData(pid),
				"namespace":   llx.StringData(ns),
				"runtime":     llx.StringData(info.Runtime.Name),
				"snapshotter": llx.StringData(info.Snapshotter),
			})
			if err != nil {
				return nil, err
			}

			c := containerRes.(*mqlContainerdContainer)
			c.spec = l.spec
			c.infoSandboxID = info.SandboxID
			if l.spec != nil {
				sandboxID := l.spec.Annotations[criSandboxIDAnnotation]
				if sandboxID == "" {
					sandboxID = info.SandboxID
				}
				c.sandbox = specs[sandboxID]
			}
			containers = append(containers, c)
		}
	}

	if len(containers) == 0 && incomplete {
		// Every namespace or container we tried to read was skipped, so we
		// measured nothing. An empty list would pass
		// `containerd.containers.none(...)` on a host we never managed to
		// inspect.
		p.Containers.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	return containers, nil
}

func (p *mqlContainerdContainer) id() (string, error) {
	return p.Id.Data, nil
}

// initContainerdContainer finds the container an id names in the containers
// containerd lists, across its namespaces. A unique start of an id is
// enough. When the id is used in more than one namespace, the namespace
// argument picks one.
func initContainerdContainer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// A listing creates the resource with all its fields.
	for key := range args {
		if key != "id" && key != "namespace" {
			return args, nil, nil
		}
	}

	raw, ok := args["id"]
	if !ok {
		return nil, nil, errors.New("cannot initialize containerd.container, need at least an id")
	}
	id, ok := raw.Value.(string)
	if !ok || id == "" {
		return nil, nil, errors.New("cannot look for a containerd.container with an empty id")
	}
	namespace := ""
	if raw, ok := args["namespace"]; ok {
		namespace, _ = raw.Value.(string)
	}

	containerd, err := CreateResource(runtime, "containerd", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := containerd.(*mqlContainerd).GetContainers()
	if list.Error != nil {
		return nil, nil, list.Error
	}

	return resolveContainerdContainer(list.Data, id, namespace)
}

// resolveContainerdContainer picks the container id names among the listed
// ones, in one namespace when namespace is not empty.
func resolveContainerdContainer(listed []any, id string, namespace string) (map[string]*llx.RawData, plugin.Resource, error) {
	containers := make([]*mqlContainerdContainer, 0, len(listed))
	for _, x := range listed {
		c, ok := x.(*mqlContainerdContainer)
		if ok && (namespace == "" || c.Namespace.Data == namespace) {
			containers = append(containers, c)
		}
	}

	resource := "containerd.container"
	if namespace != "" {
		resource = "containerd.container in namespace " + namespace
	}
	match, err := resolveContainerID(resource, id, containers, func(c *mqlContainerdContainer) string {
		return c.Id.Data
	})
	if err != nil {
		return nil, nil, err
	}

	namespaces := []string{}
	for _, c := range containers {
		if c.Id.Data == match.Id.Data {
			namespaces = append(namespaces, c.Namespace.Data)
		}
	}
	if len(namespaces) > 1 {
		return nil, nil, fmt.Errorf("containerd.container id %q is ambiguous, it is used in namespaces %s; select one with namespace",
			match.Id.Data, strings.Join(namespaces, ", "))
	}
	return nil, match, nil
}

func (c *mqlContainerd) socket() (*mqlFile, error) {
	addr := c.GetGrpcAddress()
	if addr.Error != nil {
		return nil, addr.Error
	}
	// On Windows containerd listens on a named pipe, which is not a file.
	if addr.IsNull() || addr.Data == "" || runtimeOSFamily(c.MqlRuntime) == "windows" {
		c.Socket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := singleSocketFile(c.MqlRuntime, strings.TrimPrefix(addr.Data, "unix://"))
	if err != nil {
		return nil, err
	}
	if f == nil {
		c.Socket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return f, nil
}
