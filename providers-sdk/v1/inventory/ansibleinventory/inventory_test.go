// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package ansibleinventory_test

import (
	"os"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/inventory/ansibleinventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestValidInventory(t *testing.T) {
	assert.False(t, ansibleinventory.IsInventory([]byte{}))

	iniFile := `
[win]
172.16.2.5 
172.16.2.6 
	`
	assert.False(t, ansibleinventory.IsInventory([]byte(iniFile)))

	jsonFile := `
{
	"_meta": {
					"hostvars": {}
	},
	"ungrouped": {}
}
`
	assert.False(t, ansibleinventory.IsInventory([]byte(jsonFile)))

	jsonFile = `
{
	"all": {
		"children": [
				"local", 
				"ungrouped"
		]
	}
}
`
	assert.False(t, ansibleinventory.IsInventory([]byte(jsonFile)))

	jsonFile = `
all:
  hosts:
    ub2204:
      ansible_host: 34.69.247.108
      ansible_user: chris
      ansible_ssh_private_key_file: ~/.ssh/id_ed25519
`
	assert.False(t, ansibleinventory.IsInventory([]byte(jsonFile)))

	jsonFile = `
{
    "_meta": {
        "hostvars": {
            "ub2204": {
                "ansible_host": "34.69.247.108",
                "ansible_ssh_private_key_file": "~/.ssh/id_ed25519",
                "ansible_user": "chris"
            }
        }
    },
    "all": {
        "children": [
            "ungrouped"
        ]
    },
    "ungrouped": {
        "hosts": [
            "ub2204"
        ]
    }
}
`
	assert.True(t, ansibleinventory.IsInventory([]byte(jsonFile)))
}

func TestParseInventory(t *testing.T) {
	input, err := os.ReadFile("./testdata/empty.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	inventory := ansibleinventory.Inventory{}
	err = inventory.Decode(input)
	assert.Nil(t, err)
	assert.Equal(t, inventory.All.Children, []string{"ungrouped"})
}

func TestParseInventoryUngrouped(t *testing.T) {
	input, err := os.ReadFile("./testdata/ungrouped.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	inventory := ansibleinventory.Inventory{}
	err = inventory.Decode(input)
	assert.Nil(t, err)

	assert.Equal(t, []string{"ungrouped", "workers"}, inventory.All.Children)
	assert.Equal(t, ansibleinventory.Group{Hosts: []string{"34.244.38.44"}}, inventory.Groups["ungrouped"])
}

func TestFullInventory(t *testing.T) {
	input, err := os.ReadFile("./testdata/inventory.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	inventory := ansibleinventory.Inventory{}
	err = inventory.Decode(input)
	assert.Nil(t, err)

	assert.Equal(t, []string{
		"api",
		"aws_ec2",
		"payment",
		"ungrouped",
		"web",
		"webservers",
	}, inventory.All.Children)

	assert.Equal(t, []string{"192.168.2.1", "192.168.2.2"}, inventory.Groups["api"].Hosts)
	assert.Equal(t, []string{"ec2-34-242-192-191.eu-west-1.compute.amazonaws.com"}, inventory.Groups["aws_ec2"].Hosts)
}

func sortHosts(hosts []*ansibleinventory.Host) {
	sort.SliceStable(hosts, func(i, j int) bool {
		return hosts[i].Alias < hosts[j].Alias
	})
}

func TestHostExtraction(t *testing.T) {
	input, err := os.ReadFile("./testdata/ungrouped.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	inventory := ansibleinventory.Inventory{}
	err = inventory.Decode(input)
	assert.Nil(t, err)

	hosts := inventory.List()
	assert.Equal(t, 3, len(hosts))

	hosts = inventory.List("ungrouped")
	assert.Equal(t, 1, len(hosts))

	assert.Equal(t, []*ansibleinventory.Host{{
		Alias:      "34.244.38.44",
		Host:       "34.244.38.44",
		Port:       "2222",
		Connection: "ssh",
	}}, hosts)

	hosts = inventory.List("workers")
	assert.Equal(t, 2, len(hosts))

	// ensure order for equality check
	sortHosts(hosts)

	assert.Equal(t, []*ansibleinventory.Host{{
		Alias:      "34.244.38.46",
		Host:       "34.244.38.46",
		User:       "ec2-user",
		Port:       "22",
		Connection: "ssh",
	}, {
		Alias:      "34.255.178.16",
		Host:       "34.255.178.16",
		User:       "ec2-user",
		Identity:   "/Users/chartmann/.ssh/id_rsa",
		Connection: "ssh",
	}}, hosts)
}

func hostAliases(hosts []*ansibleinventory.Host) []string {
	res := make([]string, 0, len(hosts))
	for i := range hosts {
		res = append(res, hosts[i].Alias)
	}
	sort.Strings(res)
	return res
}

// Measured: ansible-inventory [core 2.19.14], 2026-12-28.
// ansible-inventory -i testdata/nested_groups.ini --list > testdata/nested_groups.json
// Hosts sit up to three levels below all: all > prod > app > web.
func TestNestedGroups(t *testing.T) {
	input, err := os.ReadFile("./testdata/nested_groups.json")
	require.NoError(t, err)

	inventory, err := ansibleinventory.Parse(input)
	require.NoError(t, err)

	// w1 is in web and in db, and is listed once
	assert.Equal(t, []string{"d1", "w1", "w2"}, hostAliases(inventory.List()))
	assert.Len(t, inventory.ToV1Inventory().Spec.Assets, 3)

	// a group selects the hosts of its child groups, at any level
	assert.Equal(t, []string{"d1", "w1", "w2"}, hostAliases(inventory.List("prod")))
	assert.Equal(t, []string{"w1", "w2"}, hostAliases(inventory.List("app")))
	assert.Equal(t, []string{"w1", "w2"}, hostAliases(inventory.List("web")))
	assert.Equal(t, []string{"d1", "w1"}, hostAliases(inventory.List("db")))
	assert.Empty(t, inventory.List("missing"))
}

// Synthetic: groups that contain each other. ansible-inventory rejects such an
// inventory, but the JSON can come from another tool.
func TestCyclicGroups(t *testing.T) {
	inventory, err := ansibleinventory.Parse([]byte(`{
		"_meta": {"hostvars": {}},
		"all": {"children": ["a"]},
		"a": {"children": ["b"], "hosts": ["h1"]},
		"b": {"children": ["a", "b", "all"], "hosts": ["h2"]}
	}`))
	require.NoError(t, err)

	assert.Equal(t, []string{"h1", "h2"}, hostAliases(inventory.List()))
	assert.Equal(t, []string{"h1", "h2"}, hostAliases(inventory.List("b")))
}

// convert the ini via
// ansible-inventory -i integrations/ansibleinventory/testdata/local.ini --list > integrations/ansibleinventory/testdata/local.json
func TestHostConnectionLocal(t *testing.T) {
	input, err := os.ReadFile("./testdata/local.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	inventory := ansibleinventory.Inventory{}
	err = inventory.Decode(input)
	assert.Nil(t, err)

	hosts := inventory.List()
	assert.Equal(t, 1, len(hosts))

	hosts = inventory.List("local")
	assert.Equal(t, 1, len(hosts))

	assert.Equal(t, []*ansibleinventory.Host{{
		Alias:      "127.0.0.1",
		Host:       "127.0.0.1",
		Connection: "local",
	}}, hosts)
}

// yq -y . integrations/ansibleinventory/testdata/local.json
func TestHostConnectionLocalYaml(t *testing.T) {
	input, err := os.ReadFile("./testdata/local.yaml")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	inventory := ansibleinventory.Inventory{}
	err = inventory.Decode(input)
	assert.Nil(t, err)

	hosts := inventory.List()
	assert.Equal(t, 1, len(hosts))

	hosts = inventory.List("local")
	assert.Equal(t, 1, len(hosts))

	assert.Equal(t, []*ansibleinventory.Host{{
		Alias:      "127.0.0.1",
		Host:       "127.0.0.1",
		Connection: "local",
	}}, hosts)
}

// convert winrm.ini via
// ansible-inventory -i integrations/ansibleinventory/testdata/windows.ini --list > integrations/ansibleinventory/testdata/windows.json
func TestHostConnectionWinrm(t *testing.T) {
	input, err := os.ReadFile("./testdata/winrm.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	inventory := ansibleinventory.Inventory{}
	err = inventory.Decode(input)
	assert.Nil(t, err)

	hosts := inventory.List()
	assert.Equal(t, 2, len(hosts))

	hosts = inventory.List("win")
	assert.Equal(t, 2, len(hosts))

	// ensure order for equality check
	sortHosts(hosts)

	assert.Equal(t, []*ansibleinventory.Host{{
		Alias:      "172.16.2.5",
		Host:       "172.16.2.5",
		User:       "vagrant",
		Password:   "password",
		Connection: "winrm",
	}, {
		Alias:      "172.16.2.6",
		Host:       "172.16.2.6",
		User:       "vagrant",
		Password:   "password",
		Connection: "winrm",
	}}, hosts)
}

func TestHostSSHPrivateKey(t *testing.T) {
	input, err := os.ReadFile("./testdata/ssh_private_key.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	inventory := ansibleinventory.Inventory{}
	err = inventory.Decode(input)
	assert.Nil(t, err)

	hosts := inventory.List()
	assert.Equal(t, 1, len(hosts))

	assert.Equal(t, []*ansibleinventory.Host{{
		Alias:      "instance1",
		Host:       "192.168.178.11",
		User:       "custom-user",
		Identity:   "/home/custom-user/.ssh/id_rsa",
		Connection: "ssh",
	}}, hosts)
}

func TestInventoryConversion(t *testing.T) {
	input, err := os.ReadFile("./testdata/inventory.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	ansibleInventory := ansibleinventory.Inventory{}
	err = ansibleInventory.Decode(input)
	assert.Nil(t, err)

	v1Inventory := ansibleInventory.ToV1Inventory()

	assert.Equal(t, 8, len(v1Inventory.Spec.Assets))
}

func TestInventoryWithUsernameConversion(t *testing.T) {
	input, err := os.ReadFile("./testdata/hosts.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	ansibleInventory := ansibleinventory.Inventory{}
	err = ansibleInventory.Decode(input)
	assert.Nil(t, err)

	v1Inventory := ansibleInventory.ToV1Inventory()
	assert.Equal(t, 2, len(v1Inventory.Spec.Assets))

	a := findAsset(v1Inventory.Spec.Assets, "instance1")
	assert.NotNil(t, a)
	assert.Equal(t, "104.154.55.51", a.Connections[0].Host)
	secretId := a.Connections[0].Credentials[0].SecretId
	cred := v1Inventory.Spec.Credentials[secretId]
	assert.Equal(t, "chris", cred.User)
	assert.Equal(t, vault.CredentialType_ssh_agent, cred.Type)

	a = findAsset(v1Inventory.Spec.Assets, "34.133.130.53")
	assert.NotNil(t, a)
	assert.Equal(t, "34.133.130.53", a.Connections[0].Host)
	secretId = a.Connections[0].Credentials[0].SecretId
	cred = v1Inventory.Spec.Credentials[secretId]
	assert.Equal(t, "chris", cred.User)
	assert.Equal(t, vault.CredentialType_ssh_agent, cred.Type)
}

func TestTagsAndGroups(t *testing.T) {
	input, err := os.ReadFile("./testdata/tags_groups.json")
	assert.Nil(t, err)
	assert.True(t, ansibleinventory.IsInventory(input))

	ansibleInventory := ansibleinventory.Inventory{}
	err = ansibleInventory.Decode(input)
	assert.Nil(t, err)

	hosts := ansibleInventory.List()
	assert.Equal(t, 1, len(hosts))

	assert.Equal(t, []*ansibleinventory.Host{{
		Alias:      "instance1",
		Host:       "192.168.178.11",
		User:       "custom-user",
		Identity:   "/home/custom-user/.ssh/id_rsa",
		Connection: "ssh",
		Labels:     []string{"ansible_host", "mondoo_agent"},
	}}, hosts)

	// convert to mondoo inventory
	v1Inventory := ansibleInventory.ToV1Inventory()
	assert.Equal(t, 1, len(v1Inventory.Spec.Assets))

	a := findAsset(v1Inventory.Spec.Assets, "instance1")
	assert.NotNil(t, a)
	assert.Equal(t, "192.168.178.11", a.Connections[0].Host)
	secretId := a.Connections[0].Credentials[0].SecretId
	cred := v1Inventory.Spec.Credentials[secretId]
	assert.Equal(t, "custom-user", cred.User)
	assert.Equal(t, vault.CredentialType_private_key, cred.Type)
	assert.Equal(t, "/home/custom-user/.ssh/id_rsa", cred.PrivateKeyPath)
}

// Measured: ansible-inventory [core 2.19.14], 2026-12-28.
// ansible-inventory -i testdata/host_vars.ini -i testdata/host_vars.yml --list > testdata/host_vars.json
func TestHostVars(t *testing.T) {
	input, err := os.ReadFile("./testdata/host_vars.json")
	require.NoError(t, err)

	ansibleInventory, err := ansibleinventory.Parse(input)
	require.NoError(t, err)
	v1Inventory := ansibleInventory.ToV1Inventory()

	off := &inventory.Sudo{}
	sudo := map[string]*inventory.Sudo{
		"on1":   {Active: true, User: "postgres"}, // "yes"
		"on2":   {Active: true},                   // "true"
		"on3":   {Active: true, Executable: "doas"},
		"bool1": {Active: true, Executable: "/opt/bin/sudo"},
		"off1":  off, // "no"
		"off2":  off, // 0
		"numpw": off,
		"port1": off,
		"bigpw": off,
		// not known before a playbook runs
		"tmpl1": off,
		// runas has no counterpart in the sudo configuration
		"win1": off,
	}
	assert.Len(t, v1Inventory.Spec.Assets, len(sudo))
	for name, expected := range sudo {
		a := findAsset(v1Inventory.Spec.Assets, name)
		require.NotNil(t, a, name)
		assert.Equal(t, expected, a.Connections[0].Sudo, name)
	}

	credential := func(name string) *vault.Credential {
		a := findAsset(v1Inventory.Spec.Assets, name)
		return v1Inventory.Spec.Credentials[a.Connections[0].Credentials[0].SecretId]
	}
	assert.Equal(t, vault.CredentialType_password, credential("numpw").Type)
	assert.Equal(t, "12345", string(credential("numpw").Secret))
	assert.Equal(t, "1234567890123456789", string(credential("bigpw").Secret))

	assert.Equal(t, int32(2222), findAsset(v1Inventory.Spec.Assets, "numpw").Connections[0].Port)
	assert.Equal(t, int32(2222), findAsset(v1Inventory.Spec.Assets, "port1").Connections[0].Port)
	assert.Equal(t, "", credential("port1").User)
}

// Measured: ansible-inventory [core 2.19.14] prints `ansible_password=` followed
// by these digits in an INI inventory as a bare JSON number, 2027-01-01. It is
// larger than a uint64.
func TestHostPasswordOfManyDigits(t *testing.T) {
	inv, err := ansibleinventory.Parse(hostVarsInventory(`{"ansible_password": 12345678901234567890123}`))
	require.NoError(t, err)
	v1 := inv.ToV1Inventory()
	a := findAsset(v1.Spec.Assets, "h1")
	require.NotNil(t, a)
	secret := v1.Spec.Credentials[a.Connections[0].Credentials[0].SecretId].Secret
	assert.Equal(t, "12345678901234567890123", string(secret))
}

func hostVarsInventory(vars string) []byte {
	return []byte(`{
		"_meta": {"hostvars": {"h1": ` + vars + `}},
		"all": {"children": ["ungrouped"]},
		"ungrouped": {"hosts": ["h1"]}
	}`)
}

// Synthetic: spellings of ansible_become that the measured inventory does not
// have. The accepted values are those of BOOLEANS_TRUE and BOOLEANS_FALSE in
// ansible/module_utils/parsing/convert_bool.py.
func TestBecomeValues(t *testing.T) {
	for value, expected := range map[string]bool{
		`"y"`: true, `"on"`: true, `"1"`: true, `"t"`: true, `" Yes "`: true, `"TRUE"`: true, `1.0`: true,
		`"n"`: false, `"off"`: false, `"0"`: false, `"f"`: false, `"No"`: false, `false`: false, `null`: false,
	} {
		inventory, err := ansibleinventory.Parse(hostVarsInventory(`{"ansible_become": ` + value + `}`))
		require.NoError(t, err, value)
		assert.Equal(t, expected, inventory.List()[0].Become, value)
	}
}

func TestBecomeMethods(t *testing.T) {
	for vars, expected := range map[string]*inventory.Sudo{
		// Synthetic: no target showed these.
		`"ansible_become_method": "sudo"`:                                   {Active: true, Executable: "sudo"},
		`"ansible_become_method": "ansible.builtin.sudo"`:                   {Active: true, Executable: "sudo"},
		`"ansible_become_method": "doas", "ansible_become_exe": "/bin/d"`:   {Active: true, Executable: "/bin/d"},
		`"ansible_become_method": "pfexec", "ansible_become_user": "root"`:  {Active: true, Executable: "pfexec"},
		`"ansible_become_method": "su"`:                                     {},
		`"ansible_become_user": "{{ admin }}"`:                              {},
		`"ansible_become_method": "su", "ansible_become_user": {"a": "b"}`:  {},
		`"ansible_become_pass": {"__ansible_vault": "$ANSIBLE_VAULT;1.1;"}`: {Active: true},
	} {
		ansibleInventory, err := ansibleinventory.Parse(hostVarsInventory(`{"ansible_become": true, ` + vars + `}`))
		require.NoError(t, err, vars)
		assert.Equal(t, expected, ansibleInventory.ToV1Inventory().Spec.Assets[0].Connections[0].Sudo, vars)
	}
}

func TestInvalidHostVars(t *testing.T) {
	for _, tc := range []struct {
		vars     string
		variable string
	}{
		// Measured: ansible-inventory [core 2.19.14] prints an encrypted value like this.
		{`{"ansible_password": {"__ansible_vault": "s3cret"}}`, "ansible_password"},
		// Synthetic: no target showed the rest.
		{`{"ansible_password": ["s3cret"]}`, "ansible_password"},
		{`{"ansible_password": true}`, "ansible_password"},
		{`{"ansible_host": ["192.0.2.1"]}`, "ansible_host"},
		{`{"ansible_user": {}}`, "ansible_user"},
		{`{"ansible_ssh_private_key_file": false}`, "ansible_ssh_private_key_file"},
		{`{"ansible_connection": []}`, "ansible_connection"},
		{`{"ansible_port": "ssh"}`, "ansible_port"},
		{`{"ansible_port": 22.5}`, "ansible_port"},
		{`{"ansible_port": 65536}`, "ansible_port"},
		{`{"ansible_port": -1}`, "ansible_port"},
		{`{"ansible_port": true}`, "ansible_port"},
		{`{"ansible_become": "maybe"}`, "ansible_become"},
		{`{"ansible_become": 2}`, "ansible_become"},
		{`{"ansible_become": []}`, "ansible_become"},
		{`{"ansible_become": true, "ansible_become_user": []}`, "ansible_become_user"},
	} {
		_, err := ansibleinventory.Parse(hostVarsInventory(tc.vars))
		require.Error(t, err, tc.vars)
		assert.Contains(t, err.Error(), `"h1"`, tc.vars)
		assert.Contains(t, err.Error(), tc.variable+" ", tc.vars)
		assert.NotContains(t, err.Error(), "s3cret", tc.vars)
	}
}

func findAsset(assetList []*inventory.Asset, name string) *inventory.Asset {
	for i := range assetList {
		if assetList[i].Name == name {
			return assetList[i]
		}
	}
	return nil
}
