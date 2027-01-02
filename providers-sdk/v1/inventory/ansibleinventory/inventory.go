// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package ansibleinventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	mapstructure "github.com/go-viper/mapstructure/v2"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"sigs.k8s.io/yaml"
)

type Group struct {
	Hosts    []string
	Children []string
}

type Groups map[string]Group

type Meta struct {
	HostVars map[string]map[string]any
}

type All struct {
	Children []string
}

func Parse(data []byte) (*Inventory, error) {
	if !IsInventory(data) {
		return nil, errors.New("unsupported ansible inventory, use `ansible-inventory -i {inventory} --list` to convert it first")
	}

	inventory := Inventory{}
	err := inventory.Decode(data)
	if err != nil {
		return nil, err
	}
	return &inventory, nil
}

type Inventory struct {
	Meta Meta
	All  All
	Groups
}

func IsInventory(data []byte) bool {
	// parse json to map[string]any
	var raw map[string]any
	err := yaml.Unmarshal(data, &raw)
	if err != nil {
		return false
	}

	// if the all key is there, its a ansible format
	// NOTE: as this point we only support fully resolved ansible config
	_, ok := raw["all"]
	if !ok {
		return false
	}

	_, ok = raw["_meta"]
	return ok
}

func (i *Inventory) Decode(data []byte) error {
	if i == nil {
		return errors.New("object cannot be nil")
	}

	// parse json to map[string]any
	var raw map[string]any
	// Numbers keep all their digits: a password can be a number too.
	// ansible-inventory prints JSON, which is read as such: the YAML parser
	// makes a float of an integer beyond 64 bits.
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&raw); err != nil {
		raw = nil
		err := yaml.Unmarshal(data, &raw, func(d *json.Decoder) *json.Decoder {
			d.UseNumber()
			return d
		})
		if err != nil {
			return err
		}
	}

	var meta Meta
	err := mapstructure.Decode(raw["_meta"], &meta)
	if err != nil {
		return err
	}
	delete(raw, "_meta")
	i.Meta = meta

	// List cannot return an error, so invalid host variables are reported here
	for _, alias := range slices.Sorted(maps.Keys(meta.HostVars)) {
		if _, _, err := newHost(alias, meta.HostVars[alias]); err != nil {
			return err
		}
	}

	var all All
	err = mapstructure.Decode(raw["all"], &all)
	if err != nil {
		return err
	}
	delete(raw, "all")
	i.All = all

	// assign all other entries to groups
	var groups Groups
	err = mapstructure.Decode(raw, &groups)
	if err != nil {
		return err
	}
	i.Groups = groups

	return nil
}

type Host struct {
	Alias      string
	Host       string // ansible_host
	Port       string // ansible_port
	User       string // ansible_user
	Password   string // ansible_password
	Identity   string // ansible_ssh_private_key_file
	Become     bool   // ansible_become
	Connection string // ansible_connection: ssh, local, docker
	Groups     []string
	Labels     []string

	BecomeUser       string // ansible_become_user
	BecomeExecutable string // ansible_become_exe, or derived from ansible_become_method
}

// withChildren returns the given groups and all groups nested below them, each
// group once. Groups that contain each other do not loop.
func (inventory *Inventory) withChildren(groups []string) []string {
	res := []string{}
	seen := map[string]struct{}{}
	pending := slices.Clone(groups)
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		res = append(res, name)
		pending = append(pending, inventory.Groups[name].Children...)
	}
	return res
}

// List returns the hosts of the given groups and of all groups nested below
// them, or every host when no group is given. A host in several groups is
// returned once.
//
// https://docs.ansible.com/projects/ansible/latest/user_guide/intro_inventory.html
func (inventory *Inventory) List(groups ...string) []*Host {
	if inventory == nil {
		return nil
	}

	list := inventory.withChildren(inventory.All.Children)
	if len(groups) > 0 {
		list = inventory.withChildren(Filter(list, func(x string) bool {
			return slices.Contains(groups, x)
		}))
	}

	hostMap := map[string]*Host{}
	for i := range list {
		groupname := list[i]
		hosts := inventory.Groups[groupname].Hosts
		for j := range hosts {
			alias := hosts[j]

			host, warning, err := newHost(alias, inventory.Meta.HostVars[alias])
			if err != nil {
				log.Error().Err(err).Msg("skip host of the ansible inventory")
				continue
			}
			if warning != "" {
				log.Warn().Str("host", alias).Msg(warning)
			}

			hostMap[alias] = host
		}
	}

	res := []*Host{}

	for k := range hostMap {
		res = append(res, hostMap[k])
	}

	return res
}

// newHost reads the connection variables of a host. The warning is set when
// privilege escalation is requested in a way that cannot be carried over.
func newHost(alias string, vars map[string]any) (host *Host, warning string, err error) {
	host = &Host{
		Alias:      alias,
		Host:       alias,
		Connection: "ssh",
	}

	for _, v := range []struct {
		name   string
		target *string
	}{
		{"ansible_host", &host.Host},
		{"ansible_port", &host.Port},
		{"ansible_user", &host.User},
		{"ansible_password", &host.Password},
		{"ansible_ssh_private_key_file", &host.Identity},
		{"ansible_connection", &host.Connection},
	} {
		if err := readString(alias, vars, v.name, v.target); err != nil {
			return nil, "", err
		}
	}

	if vars["ansible_port"] != nil {
		if _, err := strconv.ParseUint(host.Port, 10, 16); err != nil {
			return nil, "", fmt.Errorf("ansible host %q: ansible_port is not a port number: %q", alias, host.Port)
		}
	}

	if warning, err = host.readBecome(vars); err != nil {
		return nil, "", err
	}

	if labels, ok := vars["tags"].([]any); ok {
		for i := range labels {
			if key, ok := labels[i].(string); ok {
				host.Labels = append(host.Labels, key)
			}
		}
	}

	return host, warning, nil
}

// readString stores a string or number variable in target. A variable that is
// missing or null leaves target as it is. The error does not contain the
// value, which can be a password.
func readString(alias string, vars map[string]any, name string, target *string) error {
	switch v := vars[name].(type) {
	case nil:
	case string:
		*target = v
	case json.Number:
		*target = v.String()
	case bool:
		return fmt.Errorf("ansible host %q: %s must be a string, not a boolean", alias, name)
	case map[string]any:
		if _, ok := v["__ansible_vault"]; ok {
			return fmt.Errorf("ansible host %q: %s is encrypted with Ansible Vault, which is not supported", alias, name)
		}
		return fmt.Errorf("ansible host %q: %s must be a string, not an object", alias, name)
	default:
		return fmt.Errorf("ansible host %q: %s must be a string, not a list", alias, name)
	}
	return nil
}

// readBecome reads the privilege escalation variables. Escalation that needs a
// playbook run or a method other than the supported ones stays off, with a
// warning.
//
// https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_privilege_escalation.html
func (host *Host) readBecome(vars map[string]any) (warning string, err error) {
	var become string
	if v, ok := vars["ansible_become"].(bool); ok {
		become = strconv.FormatBool(v)
	} else if f, err := strconv.ParseFloat(fmt.Sprint(vars["ansible_become"]), 64); err == nil && (f == 0 || f == 1) {
		// Ansible reads the number 1.0 like 1
		become = strconv.FormatBool(f == 1)
	} else if err := readString(host.Alias, vars, "ansible_become", &become); err != nil {
		return "", err
	}
	if isTemplate(become) {
		return "ansible_become is a template, connecting without privilege escalation", nil
	}

	// the values that Ansible accepts
	switch strings.ToLower(strings.TrimSpace(become)) {
	case "y", "yes", "on", "1", "true", "t":
	case "n", "no", "off", "0", "false", "f":
		return "", nil
	default:
		if vars["ansible_become"] == nil {
			return "", nil
		}
		return "", fmt.Errorf("ansible host %q: ansible_become is not a boolean: %q", host.Alias, become)
	}

	var method, user, executable string
	if err := readString(host.Alias, vars, "ansible_become_method", &method); err != nil {
		return "", err
	}
	// plugins can be given by their full name, such as community.general.doas
	plugin := method[strings.LastIndex(method, ".")+1:]
	switch plugin {
	case "", "sudo", "doas", "pfexec":
	default:
		return fmt.Sprintf("ansible_become_method %q is not supported, connecting without privilege escalation", method), nil
	}

	if err := readString(host.Alias, vars, "ansible_become_user", &user); err != nil {
		return "", err
	}
	if err := readString(host.Alias, vars, "ansible_become_exe", &executable); err != nil {
		return "", err
	}
	if isTemplate(user) || isTemplate(executable) {
		return "ansible_become_user or ansible_become_exe is a template, connecting without privilege escalation", nil
	}

	host.Become = true
	// Without a method, the connection picks sudo or doas from what the target has.
	host.BecomeExecutable = plugin
	if executable != "" {
		host.BecomeExecutable = executable
	}
	// pfexec takes the user from the execution profile, Ansible ignores it too
	if plugin != "pfexec" {
		host.BecomeUser = user
	}

	if vars["ansible_become_password"] != nil || vars["ansible_become_pass"] != nil {
		return "the ansible_become password is not used, privilege escalation must work without a password", nil
	}
	return "", nil
}

// isTemplate reports whether a value is only known once Ansible runs.
func isTemplate(s string) bool {
	return strings.Contains(s, "{{") || strings.Contains(s, "{%")
}

func Filter(vs []string, f func(string) bool) []string {
	vsf := make([]string, 0)
	for _, v := range vs {
		if f(v) {
			vsf = append(vsf, v)
		}
	}
	return vsf
}

func (i *Inventory) ToV1Inventory() *inventory.Inventory {
	out := inventory.New()

	// convert assets
	hosts := i.List()
	for i := range hosts {
		host := hosts[i]

		name := host.Host
		if host.Alias != "" {
			name = host.Alias
		}

		asset := &inventory.Asset{
			Name:        name,
			Connections: ansibleConnections(host),
			Labels:      map[string]string{},
		}

		for l := range host.Labels {
			key := host.Labels[l]
			asset.Labels[key] = ""
		}

		out.Spec.Assets = append(out.Spec.Assets, asset)
	}

	// move credentials out into credentials section
	// TODO: check on this error
	_ = out.PreProcess()

	return out
}

// ansibleBackend maps an ansible connection to mondoo backend
// https://docs.ansible.com/projects/ansible/latest/plugins/connection.html
// quickly get a list of available plugins via `ansible-doc -t connection -l`
func ansibleBackend(connection string) string {
	switch strings.TrimSpace(connection) {
	case "local":
		break
	case "ssh":
		break
	case "winrm":
		break
	case "docker":
		break
	default:
		log.Warn().Str("ansible-connection", connection).Msg("unknown connection, fallback to ssh")
		return "ssh"
	}
	return connection
}

func ansibleConnections(host *Host) []*inventory.Config {
	backend := ansibleBackend(host.Connection)

	// in the case where the port is 0, we will fallback to default ports (eg 22)
	// further down in the execution chain
	port, _ := strconv.Atoi(host.Port)

	res := &inventory.Config{
		Type: backend,
		Host: host.Host,
		Port: int32(port),
		Sudo: &inventory.Sudo{
			Active:     host.Become,
			User:       host.BecomeUser,
			Executable: host.BecomeExecutable,
		},
	}

	credentials := []*vault.Credential{}

	if host.Password != "" {
		credentials = append(credentials, &vault.Credential{
			Type:     vault.CredentialType_password,
			User:     host.User,
			Password: host.Password,
		})
	}

	if host.Identity != "" {
		credentials = append(credentials, &vault.Credential{
			Type:           vault.CredentialType_private_key,
			User:           host.User,
			PrivateKeyPath: host.Identity,
		})
	}

	// fallback to ssh agent as default in case nothing was provided
	if len(credentials) == 0 && backend == "ssh" {
		credentials = append(credentials, &vault.Credential{
			Type: vault.CredentialType_ssh_agent,
			User: host.User,
		})
	}

	res.Credentials = credentials
	return []*inventory.Config{res}
}
