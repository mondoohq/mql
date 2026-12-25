// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/portainer/client-api-go/v2/pkg/models"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/portainer/connection"
)

// initPortainerSettings populates the resource when it is queried directly as
// `portainer.settings`. That dotted form is both a field on `portainer` and a
// registered resource name; MQL resolves the resource name and would otherwise
// instantiate an empty husk (every field erroring with "cannot convert
// primitive with NO type information"). Delegating to the parent's settings()
// accessor fills it in. When the resource is created normally (with an __id),
// this is a no-op.
func initPortainerSettings(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["__id"]; ok {
		return args, nil, nil
	}
	portainer, err := CreateResource(runtime, "portainer", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	settings := portainer.(*mqlPortainer).GetSettings()
	if settings.Error != nil {
		return nil, nil, settings.Error
	}
	return args, settings.Data, nil
}

// reportedSettingsBools holds every boolean setting of portainer.settings, and
// the settings derived from the agent secret and LDAP, as pointers, so that a
// key the server left out of GET /settings stays nil. The
// generated model decodes the same body into plain booleans, which turns an
// omitted key into false. Field names match the server's keys; encoding/json
// matches them without regard to case, as it does for the generated model.
type reportedSettingsBools struct {
	EnableTelemetry                           *bool
	TrustOnFirstConnect                       *bool
	EnableEdgeComputeFeatures                 *bool
	AllowPrivilegedModeForRegularUsers        *bool
	AllowBindMountsForRegularUsers            *bool
	AllowDeviceMappingForRegularUsers         *bool
	AllowHostNamespaceForRegularUsers         *bool
	AllowContainerCapabilitiesForRegularUsers *bool
	AllowStackManagementForRegularUsers       *bool
	AllowVolumeBrowserForRegularUsers         *bool
	DisableKubeShell                          *bool
	DisableKubeconfigDownload                 *bool
	DisableKubeRolesSync                      *bool
	EnforceEdgeID                             *bool
	DisplayExternalContributors               *bool
	IsDockerDesktopExtension                  *bool
	ForceSecureCookies                        *bool

	// AgentSecret is the shared secret itself. It is read only to tell
	// whether one is set and never leaves decodeSettings.
	AgentSecret  *string
	LDAPSettings *reportedLDAPSettings
}

// reportedLDAPSettings is the transport-security part of the LDAP settings,
// with pointers for the same reason as reportedSettingsBools.
type reportedLDAPSettings struct {
	URL           *string
	StartTLS      *bool
	AnonymousMode *bool
	TLSConfig     *struct {
		TLS           *bool
		TLSSkipVerify *bool
	}
}

// ldapFields reads the LDAP connection settings. Every field is null when the
// server reports no LDAP settings.
func ldapFields(l *reportedLDAPSettings) map[string]*llx.RawData {
	res := map[string]*llx.RawData{
		"ldapServer":               llx.NilData,
		"ldapStartTlsEnabled":      llx.NilData,
		"ldapTlsEnabled":           llx.NilData,
		"ldapTlsSkipVerify":        llx.NilData,
		"ldapAnonymousBindEnabled": llx.NilData,
	}
	if l == nil {
		return res
	}
	res["ldapServer"] = llx.StringDataPtr(l.URL)
	res["ldapStartTlsEnabled"] = llx.BoolDataPtr(l.StartTLS)
	res["ldapAnonymousBindEnabled"] = llx.BoolDataPtr(l.AnonymousMode)
	if l.TLSConfig != nil {
		res["ldapTlsEnabled"] = llx.BoolDataPtr(l.TLSConfig.TLS)
		res["ldapTlsSkipVerify"] = llx.BoolDataPtr(l.TLSConfig.TLSSkipVerify)
	}
	return res
}

// agentSecretSet reports whether a shared agent secret is configured, null
// when the server does not report the setting.
func agentSecretSet(secret *string) *llx.RawData {
	if secret == nil {
		return llx.NilData
	}
	return llx.BoolData(*secret != "")
}

// decodeSettings reads one GET /settings body into the resource's fields. The
// boolean fields are null when the server did not report the setting, and
// hold the reported value otherwise.
func decodeSettings(body []byte) (map[string]*llx.RawData, error) {
	var settings models.PortainereeSettings
	if err := json.Unmarshal(body, &settings); err != nil {
		return nil, fmt.Errorf("failed to decode Portainer settings: %w", err)
	}
	var reported reportedSettingsBools
	if err := json.Unmarshal(body, &reported); err != nil {
		return nil, fmt.Errorf("failed to decode Portainer settings: %w", err)
	}

	var requiredPasswordLength int64
	if settings.InternalAuthSettings != nil {
		requiredPasswordLength = settings.InternalAuthSettings.RequiredPasswordLength
	}

	res := map[string]*llx.RawData{
		"authenticationMethod":                      llx.StringData(connection.AuthenticationMethod(settings.AuthenticationMethod)),
		"requiredPasswordLength":                    llx.IntData(requiredPasswordLength),
		"userSessionTimeout":                        llx.StringData(settings.UserSessionTimeout),
		"enableTelemetry":                           llx.BoolDataPtr(reported.EnableTelemetry),
		"trustOnFirstConnect":                       llx.BoolDataPtr(reported.TrustOnFirstConnect),
		"enableEdgeComputeFeatures":                 llx.BoolDataPtr(reported.EnableEdgeComputeFeatures),
		"allowPrivilegedModeForRegularUsers":        llx.BoolDataPtr(reported.AllowPrivilegedModeForRegularUsers),
		"allowBindMountsForRegularUsers":            llx.BoolDataPtr(reported.AllowBindMountsForRegularUsers),
		"allowDeviceMappingForRegularUsers":         llx.BoolDataPtr(reported.AllowDeviceMappingForRegularUsers),
		"allowHostNamespaceForRegularUsers":         llx.BoolDataPtr(reported.AllowHostNamespaceForRegularUsers),
		"allowContainerCapabilitiesForRegularUsers": llx.BoolDataPtr(reported.AllowContainerCapabilitiesForRegularUsers),
		"allowStackManagementForRegularUsers":       llx.BoolDataPtr(reported.AllowStackManagementForRegularUsers),
		"allowVolumeBrowserForRegularUsers":         llx.BoolDataPtr(reported.AllowVolumeBrowserForRegularUsers),
		"disableKubeShell":                          llx.BoolDataPtr(reported.DisableKubeShell),
		"disableKubeconfigDownload":                 llx.BoolDataPtr(reported.DisableKubeconfigDownload),
		"disableKubeRolesSync":                      llx.BoolDataPtr(reported.DisableKubeRolesSync),
		"kubectlShellImage":                         llx.StringData(settings.KubectlShellImage),
		"kubeconfigExpiry":                          llx.StringData(settings.KubeconfigExpiry),
		"helmRepositoryUrl":                         llx.StringData(settings.HelmRepositoryURL),
		"snapshotInterval":                          llx.StringData(settings.SnapshotInterval),
		"edgePortainerUrl":                          llx.StringData(settings.EdgePortainerURL),
		"edgeAgentCheckinInterval":                  llx.IntData(settings.EdgeAgentCheckinInterval),
		"enforceEdgeId":                             llx.BoolDataPtr(reported.EnforceEdgeID),
		"customLoginBanner":                         llx.StringData(settings.CustomLoginBanner),
		"logoUrl":                                   llx.StringData(settings.LogoURL),
		"displayExternalContributors":               llx.BoolDataPtr(reported.DisplayExternalContributors),
		"isDockerDesktopExtension":                  llx.BoolDataPtr(reported.IsDockerDesktopExtension),
		"forceSecureCookies":                        llx.BoolDataPtr(reported.ForceSecureCookies),
		"agentSecretSet":                            agentSecretSet(reported.AgentSecret),
	}
	for k, v := range ldapFields(reported.LDAPSettings) {
		res[k] = v
	}
	return res, nil
}

func (r *mqlPortainer) settings() (*mqlPortainerSettings, error) {
	conn := r.MqlRuntime.Connection.(*connection.PortainerConnection)

	body, err := conn.SettingsJSON()
	if err != nil {
		return nil, fmt.Errorf("failed to get settings: %w", err)
	}
	if len(bytes.TrimSpace(body)) == 0 || bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
		return nil, errors.New("the Portainer server returned no settings")
	}

	args, err := decodeSettings(body)
	if err != nil {
		return nil, err
	}
	args["__id"] = llx.StringData("portainer.settings")

	res, err := CreateResource(r.MqlRuntime, "portainer.settings", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlPortainerSettings), nil
}
