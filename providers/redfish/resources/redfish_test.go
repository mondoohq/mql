// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/redfish/connection"
	"go.mondoo.com/mql/types"
)

// Measured: DMTF Redfish-Mockup-Server public-rackmount1, fetched 2026-11-23.
// The ComputerSystem document links a Bios resource and reports neither a
// production date nor virtualization capabilities.
const mockupSystem = `{
  "@odata.id": "/redfish/v1/Systems/437XR1138R2",
  "Id": "437XR1138R2",
  "Bios": {"@odata.id": "/redfish/v1/Systems/437XR1138R2/Bios"}
}`

func TestParseSystemExtrasUnreported(t *testing.T) {
	extras := parseSystemExtras([]byte(mockupSystem))
	if extras.Bios == nil || extras.Bios.ODataID != "/redfish/v1/Systems/437XR1138R2/Bios" {
		t.Errorf("Bios link = %+v, want /redfish/v1/Systems/437XR1138R2/Bios", extras.Bios)
	}
	// A controller that does not report virtualization may not read as a
	// system without hardware isolation.
	if got := extras.virtualizationCPUOffload(); got != nil {
		t.Errorf("virtualizationCPUOffload = %v, want null", *got)
	}
	if got := extras.virtualizationDeviceIsolation(); got != nil {
		t.Errorf("virtualizationDeviceIsolation = %v, want null", *got)
	}
	if got := parseRedfishTime(extras.ProductionDate); got != nil {
		t.Errorf("productionDate = %v, want null", got)
	}
}

func TestParseSystemExtrasReported(t *testing.T) {
	// Synthetic: a ComputerSystem v1.29 document with every new property set;
	// no target showed this.
	extras := parseSystemExtras([]byte(`{
  "ProductionDate": "2025-03-14T00:00:00Z",
  "Virtualization": {"CPUOffload": true, "DeviceIsolation": false}
}`))
	if got := extras.virtualizationCPUOffload(); got == nil || !*got {
		t.Errorf("virtualizationCPUOffload = %v, want true", got)
	}
	// Reported as false, which must stay false rather than null.
	if got := extras.virtualizationDeviceIsolation(); got == nil || *got {
		t.Errorf("virtualizationDeviceIsolation = %v, want false", got)
	}
	want := time.Date(2025, 3, 14, 0, 0, 0, 0, time.UTC)
	if got := parseRedfishTime(extras.ProductionDate); got == nil || !got.Equal(want) {
		t.Errorf("productionDate = %v, want %v", got, want)
	}
	if extras.Bios != nil {
		t.Errorf("Bios link = %+v, want none", extras.Bios)
	}
}

func TestParseSystemExtrasPartialVirtualization(t *testing.T) {
	// Synthetic: a Virtualization block that reports one capability only; no
	// target showed this.
	extras := parseSystemExtras([]byte(`{"Virtualization": {"CPUOffload": false}}`))
	if got := extras.virtualizationCPUOffload(); got == nil || *got {
		t.Errorf("virtualizationCPUOffload = %v, want false", got)
	}
	if got := extras.virtualizationDeviceIsolation(); got != nil {
		t.Errorf("virtualizationDeviceIsolation = %v, want null", *got)
	}
}

func TestParseSystemExtrasMalformed(t *testing.T) {
	// Synthetic: a document that does not decode leaves every field null.
	extras := parseSystemExtras([]byte(`{"Virtualization": "yes"}`))
	if extras.Virtualization != nil || extras.Bios != nil || extras.ProductionDate != "" {
		t.Errorf("parseSystemExtras(malformed) = %+v, want empty", extras)
	}
	if extras := parseSystemExtras(nil); extras.Virtualization != nil {
		t.Error("parseSystemExtras(nil) reported virtualization")
	}
}

func TestBiosPasswordsUnreported(t *testing.T) {
	// Measured: DMTF Redfish-Mockup-Server public-rackmount1 Bios document,
	// fetched 2026-11-23. It carries attributes but no Passwords block.
	var doc biosPasswordsJSON
	if err := json.Unmarshal([]byte(`{
  "@odata.id": "/redfish/v1/Systems/437XR1138R2/Bios",
  "AttributeRegistry": "BiosAttributeRegistryP89.v1_0_0",
  "Attributes": {"AdminPhone": "", "BootMode": "Uefi"}
}`), &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.setupSet(); got != nil {
		t.Errorf("setupSet = %v, want null", *got)
	}
	if got := doc.bootSet(); got != nil {
		t.Errorf("bootSet = %v, want null", *got)
	}

	// No BIOS resource at all.
	var none *biosPasswordsJSON
	if none.setupSet() != nil || none.bootSet() != nil {
		t.Error("a missing BIOS resource reported a password state")
	}
}

func TestBiosPasswordsReported(t *testing.T) {
	// Synthetic: a Bios v1.3 document with a boot password but no setup
	// password, and one with a Setup entry that leaves out Set; no target
	// showed this.
	var doc biosPasswordsJSON
	if err := json.Unmarshal([]byte(`{"Passwords": {"Setup": {"Set": false}, "Boot": {"Set": true}}}`), &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.setupSet(); got == nil || *got {
		t.Errorf("setupSet = %v, want false", got)
	}
	if got := doc.bootSet(); got == nil || !*got {
		t.Errorf("bootSet = %v, want true", got)
	}

	var partial biosPasswordsJSON
	if err := json.Unmarshal([]byte(`{"Passwords": {"Setup": {"Name": "Setup"}}}`), &partial); err != nil {
		t.Fatal(err)
	}
	if got := partial.setupSet(); got != nil {
		t.Errorf("setupSet without Set = %v, want null", *got)
	}
	if got := partial.bootSet(); got != nil {
		t.Errorf("bootSet without Boot = %v, want null", *got)
	}
}

func TestReported(t *testing.T) {
	// Measured: DMTF Redfish-Mockup-Server public-rackmount1
	// FirmwareInventory/BMC, fetched 2026-11-23. No Armed property.
	bmc := []byte(`{"@odata.id": "/redfish/v1/UpdateService/FirmwareInventory/BMC", "Version": "1.45.455b66-rev4", "Updateable": true}`)
	assert.Equal(t, new(true), reported[bool](bmc, "Updateable"))
	assert.Nil(t, reported[bool](bmc, "Armed"))

	// Synthetic: a reported false or zero is an answer, null and a value of
	// another type are not; no target showed the last two.
	assert.Equal(t, new(false), reported[bool]([]byte(`{"Armed": false}`), "Armed"))
	assert.Equal(t, new(int64(0)), reported[int64]([]byte(`{"SessionTimeout": 0}`), "SessionTimeout"))
	assert.Nil(t, reported[bool]([]byte(`{"Armed": null}`), "Armed"))
	assert.Nil(t, reported[bool]([]byte(`{"Armed": "yes"}`), "Armed"))
	assert.Nil(t, reported[bool](nil, "Armed"))
}

// mockupHostInterface is the HostInterface document of the DMTF
// Redfish-Mockup-Server public-rackmount1 mockup, fetched 2026-11-23, trimmed
// to the properties the provider reads. It accepts AuthNone and keeps
// credential bootstrapping enabled with the Administrator role, and reports no
// expiration window and no firmware or kernel authentication.
const mockupHostInterface = `{
  "@odata.id": "/redfish/v1/Managers/BMC/HostInterfaces/1",
  "Name": "Host Interface",
  "HostInterfaceType": "NetworkHostInterface",
  "InterfaceEnabled": true,
  "ExternallyAccessible": false,
  "AuthenticationModes": ["AuthNone", "BasicAuth", "RedfishSessionAuth", "OemAuth"],
  "CredentialBootstrapping": {"RoleId": "Administrator", "Enabled": true, "EnableAfterReset": true}
}`

func TestHostInterfaceArgsMockup(t *testing.T) {
	// Measured: DMTF Redfish-Mockup-Server public-rackmount1, fetched
	// 2026-11-23.
	hi := parseHostInterface([]byte(mockupHostInterface), "")
	args := hostInterfaceArgs("/redfish/v1/Managers/BMC/HostInterfaces/1", hi)

	wantValues := map[string]any{
		"__id":                           "/redfish/v1/Managers/BMC/HostInterfaces/1",
		"name":                           "Host Interface",
		"hostInterfaceType":              "NetworkHostInterface",
		"interfaceEnabled":               true,
		"externallyAccessible":           false,
		"credentialBootstrappingEnabled": true,
		"credentialBootstrappingEnableAfterReset": true,
		"credentialBootstrappingRoleId":           "Administrator",
	}
	for field, want := range wantValues {
		if got := args[field]; got == nil || got.Value != want {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}

	// The mockup does not report these, so they may not read as switched off.
	for _, field := range []string{
		"authNoneRoleId", "firmwareAuthEnabled", "firmwareAuthRoleId", "kernelAuthEnabled", "kernelAuthRoleId",
		"credentialBootstrappingExpirationWindowEnabled", "credentialBootstrappingExpirationWindowMinutes",
	} {
		if got := args[field]; got != llx.NilData {
			t.Errorf("%s = %v, want null", field, got)
		}
	}

	modes, ok := args["authenticationModes"].Value.([]any)
	if !ok || args["authenticationModes"].Type != types.Array(types.String) {
		t.Fatalf("authenticationModes = %v, want a string list", args["authenticationModes"])
	}
	if len(modes) != 4 || modes[0] != "AuthNone" {
		t.Errorf("authenticationModes = %v, want AuthNone first of 4", modes)
	}
}

func TestHostInterfaceArgsExpirationWindow(t *testing.T) {
	// Synthetic: HostInterface v1.4 with an expiration window and no
	// AuthenticationModes property; no target showed this.
	hi := parseHostInterface([]byte(`{
  "InterfaceEnabled": false,
  "AuthNoneRoleId": "ReadOnly",
  "KernelAuthEnabled": false,
  "CredentialBootstrapping": {"Enabled": false, "ExpirationWindowEnabled": true, "ExpirationWindowMinutes": 0}
}`), "")
	args := hostInterfaceArgs("hi", hi)

	wantValues := map[string]any{
		"interfaceEnabled":                               false,
		"authNoneRoleId":                                 "ReadOnly",
		"kernelAuthEnabled":                              false,
		"credentialBootstrappingEnabled":                 false,
		"credentialBootstrappingExpirationWindowEnabled": true,
		// Zero is a window that closes at once, not an unreported one.
		"credentialBootstrappingExpirationWindowMinutes": int64(0),
	}
	for field, want := range wantValues {
		if got := args[field]; got == nil || got.Value != want {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}
	// No AuthenticationModes property may not read as accepting no mode.
	if got := args["authenticationModes"]; got != llx.NilData {
		t.Errorf("authenticationModes = %v, want null", got)
	}
}

func TestHostInterfaceArgsNoBootstrapping(t *testing.T) {
	// Synthetic: a HostInterface v1.0 document that predates credential
	// bootstrapping and lists no authentication mode; no target showed this.
	hi := parseHostInterface([]byte(`{"InterfaceEnabled": true, "AuthenticationModes": []}`), "")
	args := hostInterfaceArgs("hi", hi)
	for _, field := range []string{
		"credentialBootstrappingEnabled", "credentialBootstrappingEnableAfterReset", "credentialBootstrappingRoleId",
		"credentialBootstrappingExpirationWindowEnabled", "credentialBootstrappingExpirationWindowMinutes",
		"externallyAccessible", "hostInterfaceType",
	} {
		if got := args[field]; got != llx.NilData {
			t.Errorf("%s = %v, want null", field, got)
		}
	}
	// An empty list is reported, so it stays an empty list rather than null.
	if modes, ok := args["authenticationModes"].Value.([]any); !ok || len(modes) != 0 {
		t.Errorf("authenticationModes = %v, want an empty list", args["authenticationModes"])
	}
}

func TestParseHostInterfaceMalformed(t *testing.T) {
	// Synthetic: a document that does not decode still reports the interface,
	// by name, with every property null, so it is neither dropped from the list
	// nor read as an interface with authentication switched off.
	hi := parseHostInterface([]byte(`{"InterfaceEnabled": "on", "AuthenticationModes": ["AuthNone"]}`), "Host Interface")
	args := hostInterfaceArgs("hi", hi)
	if got := args["name"]; got == nil || got.Value != "Host Interface" {
		t.Errorf("name = %v, want Host Interface", got)
	}
	for _, field := range []string{"interfaceEnabled", "authenticationModes", "credentialBootstrappingEnabled"} {
		if got := args[field]; got != llx.NilData {
			t.Errorf("%s = %v, want null", field, got)
		}
	}
}

func TestNonEmpty(t *testing.T) {
	if got := nonEmpty(""); got != nil {
		t.Errorf("nonEmpty(\"\") = %q, want nil", *got)
	}
	if got := nonEmpty("Active"); got == nil || *got != "Active" {
		t.Errorf("nonEmpty(\"Active\") = %v, want Active", got)
	}
}

// fakeController serves Redfish documents over TLS and accepts any login. A
// path without a document answers 404.
func fakeController(t *testing.T, docs map[string]string) *mqlRedfish {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost {
			w.Header().Set("X-Auth-Token", "token")
			w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/1")
			w.WriteHeader(http.StatusCreated)
			return
		}
		doc, ok := docs[req.URL.Path]
		if !ok {
			doc, ok = docs[strings.TrimSuffix(req.URL.Path, "/")]
		}
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, doc)
	}))
	t.Cleanup(srv.Close)

	addr := srv.Listener.Addr().(*net.TCPAddr)
	conn, err := connection.NewRedfishConnection(1, &inventory.Asset{}, &inventory.Config{
		Type:        "redfish",
		Host:        addr.IP.String(),
		Port:        int32(addr.Port),
		Options:     map[string]string{"insecure": "true"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("admin", "admin")},
	})
	require.NoError(t, err)
	t.Cleanup(conn.Close)

	runtime := plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	root, err := CreateResource(runtime, "redfish", nil)
	require.NoError(t, err)
	return root.(*mqlRedfish)
}

func collection(members ...string) string {
	refs := make([]string, 0, len(members))
	for _, m := range members {
		refs = append(refs, `{"@odata.id": "`+m+`"}`)
	}
	return `{"Members": [` + strings.Join(refs, ",") + `]}`
}

// Measured: DMTF Redfish-Mockup-Server public-rackmount1, 2026-12-21, trimmed
// to the properties the provider reads. The controller is not Supermicro
// hardware.
func mockupRackmount() map[string]string {
	return map[string]string{
		"/redfish/v1": `{"@odata.id": "/redfish/v1/", "Id": "RootService", "RedfishVersion": "1.15.0",
			"Systems": {"@odata.id": "/redfish/v1/Systems"}, "Managers": {"@odata.id": "/redfish/v1/Managers"},
			"AccountService": {"@odata.id": "/redfish/v1/AccountService"},
			"SessionService": {"@odata.id": "/redfish/v1/SessionService"},
			"Links": {"Sessions": {"@odata.id": "/redfish/v1/SessionService/Sessions"}}}`,
		"/redfish/v1/Systems": collection("/redfish/v1/Systems/437XR1138R2"),
		"/redfish/v1/Systems/437XR1138R2": `{"@odata.id": "/redfish/v1/Systems/437XR1138R2", "Id": "437XR1138R2", "Manufacturer": "Contoso",
			"EthernetInterfaces": {"@odata.id": "/redfish/v1/Systems/437XR1138R2/EthernetInterfaces"},
			"SecureBoot": {"@odata.id": "/redfish/v1/Systems/437XR1138R2/SecureBoot"}}`,
		"/redfish/v1/Systems/437XR1138R2/SecureBoot": `{"@odata.id": "/redfish/v1/Systems/437XR1138R2/SecureBoot",
			"SecureBootEnable": false, "SecureBootCurrentBoot": "Disabled", "SecureBootMode": "UserMode"}`,
		"/redfish/v1/Systems/437XR1138R2/EthernetInterfaces": collection("/redfish/v1/Systems/437XR1138R2/EthernetInterfaces/12446A3B0411"),
		"/redfish/v1/Systems/437XR1138R2/EthernetInterfaces/12446A3B0411": `{"@odata.id": "/redfish/v1/Systems/437XR1138R2/EthernetInterfaces/12446A3B0411",
			"MACAddress": "12:44:6A:3B:04:11", "SpeedMbps": 1000, "FullDuplex": true, "LinkStatus": "LinkUp"}`,
		"/redfish/v1/Managers":     collection("/redfish/v1/Managers/BMC"),
		"/redfish/v1/Managers/BMC": `{"@odata.id": "/redfish/v1/Managers/BMC", "Id": "BMC", "ManagerType": "BMC"}`,
		"/redfish/v1/SessionService": `{"@odata.id": "/redfish/v1/SessionService", "Id": "SessionService",
			"ServiceEnabled": true, "SessionTimeout": 30}`,
		"/redfish/v1/AccountService": `{"@odata.id": "/redfish/v1/AccountService", "Id": "AccountService",
			"Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
			"ActiveDirectory": {"ServiceEnabled": true, "ServiceAddresses": ["ad1.example.org", "ad2.example.org", null, null]}}`,
		"/redfish/v1/AccountService/Accounts": collection("/redfish/v1/AccountService/Accounts/1"),
		"/redfish/v1/AccountService/Accounts/1": `{"@odata.id": "/redfish/v1/AccountService/Accounts/1", "UserName": "Administrator",
			"RoleId": "Administrator", "Enabled": true, "Locked": false}`,
	}
}

func TestReportedAndUnreportedSettings(t *testing.T) {
	r := fakeController(t, mockupRackmount())

	systems := r.GetSystems()
	require.NoError(t, systems.Error)
	require.Len(t, systems.Data, 1)
	system := systems.Data[0].(*mqlRedfishSystem)
	assert.Equal(t, plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}, *system.GetSecureBootEnabled())

	// The interface is up, and the controller does not say whether it is
	// administratively enabled.
	nics := system.GetEthernetInterfaces()
	require.NoError(t, nics.Error)
	require.Len(t, nics.Data, 1)
	nic := nics.Data[0].(*mqlRedfishEthernetInterface)
	assert.Equal(t, "LinkUp", nic.LinkStatus.Data)
	assert.True(t, nic.FullDuplex.Data)
	assert.True(t, nic.InterfaceEnabled.IsNull())

	accounts := r.GetAccounts()
	require.NoError(t, accounts.Error)
	require.Len(t, accounts.Data, 1)
	account := accounts.Data[0].(*mqlRedfishAccount)
	assert.True(t, account.Enabled.Data)
	assert.False(t, account.Locked.Data)
	assert.False(t, account.Locked.IsNull())

	o, err := NewResource(r.MqlRuntime, "redfish.sessionService", nil)
	require.NoError(t, err)
	sessions := o.(*mqlRedfishSessionService)
	assert.True(t, sessions.GetServiceEnabled().Data)
	assert.Equal(t, int64(30), sessions.GetSessionTimeout().Data)
	assert.True(t, sessions.GetAbsoluteSessionTimeout().IsNull())
	assert.True(t, sessions.GetAbsoluteSessionTimeoutEnabled().IsNull())

	o, err = NewResource(r.MqlRuntime, "redfish.accountService", nil)
	require.NoError(t, err)
	assert.Equal(t, []any{"ad1.example.org", "ad2.example.org"}, o.(*mqlRedfishAccountService).GetActiveDirectoryServiceAddresses().Data)
}

// The service root links no update service here.
func TestFirmwareWithoutUpdateService(t *testing.T) {
	firmware := fakeController(t, mockupRackmount()).GetFirmware()
	require.NoError(t, firmware.Error)
	assert.Empty(t, firmware.Data)
}

func supermicro(t *testing.T, docs map[string]string) *mqlRedfishSupermicro {
	t.Helper()
	o, err := NewResource(fakeController(t, docs).MqlRuntime, "redfish.supermicro", nil)
	require.NoError(t, err)
	return o.(*mqlRedfishSupermicro)
}

func TestSupermicroSettingsOnOtherHardware(t *testing.T) {
	s := supermicro(t, mockupRackmount())
	assert.True(t, s.GetRakpEnabled().IsNull())
	assert.True(t, s.GetNtpEnabled().IsNull())
	assert.True(t, s.GetRadiusEnabled().IsNull())
	assert.True(t, s.GetRadiusPort().IsNull())
	assert.True(t, s.GetSyslogEnabled().IsNull())
	assert.True(t, s.GetSyslogServers().IsNull())
}

// Synthetic: a Supermicro controller that links its NTP document and no other,
// so the settings it does not describe stay null; no target showed this.
func TestSupermicroSettings(t *testing.T) {
	docs := mockupRackmount()
	docs["/redfish/v1/Managers/BMC"] = `{"@odata.id": "/redfish/v1/Managers/BMC", "Id": "BMC", "ManagerType": "BMC",
		"Oem": {"Supermicro": {"NTP": {"@odata.id": "/redfish/v1/Managers/BMC/Oem/Supermicro/NTP"}}}}`
	docs["/redfish/v1/Managers/BMC/Oem/Supermicro/NTP"] = `{"@odata.id": "/redfish/v1/Managers/BMC/Oem/Supermicro/NTP", "Id": "NTP",
		"NTPEnable": true, "PrimaryNTPServer": "time.example.org"}`

	s := supermicro(t, docs)
	assert.True(t, s.GetNtpEnabled().Data)
	assert.Equal(t, "time.example.org", s.GetNtpPrimaryServer().Data)
	assert.True(t, s.GetRakpEnabled().IsNull())
	assert.True(t, s.GetSyslogEnabled().IsNull())
}
