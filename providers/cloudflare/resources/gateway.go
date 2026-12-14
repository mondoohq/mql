// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package resources

import (
	"context"
	"fmt"
	"sort"
	"time"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

// gatewayConfiguration reads the account-wide Gateway settings every Gateway
// rule runs on top of.
//
// The whole resource reports null when the settings cannot be read, rather than
// a resource whose every toggle reads false: a fabricated false on TLS
// decryption or the activity log would report an unreadable account as one with
// its inspection and its audit trail switched off, and pass a policy that says
// "these must not be disabled" for the wrong reason.
func (c *mqlCloudflareOne) gatewayConfiguration() (*mqlCloudflareOneGatewayConfiguration, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	if c.AccountID == "" {
		return nil, errNoAccountBound
	}

	resp, err := conn.Cf.ZeroTrust.Gateway.Configurations.Get(context.TODO(), zero_trust.GatewayConfigurationGetParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	if err != nil {
		if isUnavailable(err) {
			c.GatewayConfiguration.State = plugin.StateIsNull | plugin.StateIsSet
			return nil, nil
		}
		return nil, err
	}

	s := resp.Settings

	// A nil UUID means the Cloudflare Root CA handles interception, so there is
	// no customer certificate to name.
	interceptionCertID := s.Certificate.ID
	if interceptionCertID == nilUUID {
		interceptionCertID = ""
	}

	// The API omits max_ttl_secs when no cap is configured, which decodes to 0.
	// Zero is not a meaningful TTL cap, so report it as "no cap set".
	maxTTL := llx.NilData
	if s.MaxTTLSecs > 0 {
		maxTTL = llx.IntData(s.MaxTTLSecs)
	}

	res, err := CreateResource(c.MqlRuntime, "cloudflare.one.gatewayConfiguration", map[string]*llx.RawData{
		"__id": llx.StringData("cloudflare.one.gatewayConfiguration@" + c.AccountID),

		"tlsDecryptEnabled":  llx.BoolData(s.TLSDecrypt.Enabled),
		"activityLogEnabled": llx.BoolData(s.ActivityLog.Enabled),

		"antivirusDownloadEnabled": llx.BoolData(s.Antivirus.EnabledDownloadPhase),
		"antivirusUploadEnabled":   llx.BoolData(s.Antivirus.EnabledUploadPhase),
		"antivirusFailClosed":      llx.BoolData(s.Antivirus.FailClosed),

		"bodyScanningInspectionMode": llx.StringData(string(s.BodyScanning.InspectionMode)),

		"urlBrowserIsolationEnabled":         llx.BoolData(s.BrowserIsolation.URLBrowserIsolationEnabled),
		"nonIdentityBrowserIsolationEnabled": llx.BoolData(s.BrowserIsolation.NonIdentityEnabled),

		"protocolDetectionEnabled": llx.BoolData(s.ProtocolDetection.Enabled),

		"sandboxEnabled":        llx.BoolData(s.Sandbox.Enabled),
		"sandboxFallbackAction": llx.StringData(string(s.Sandbox.FallbackAction)),

		"fipsTls":        llx.BoolData(s.Fips.TLS),
		"inspectionMode": llx.StringData(string(s.Inspection.Mode)),

		"hostSelectorEnabled":          llx.BoolData(s.HostSelector.Enabled),
		"extendedEmailMatchingEnabled": llx.BoolData(s.ExtendedEmailMatching.Enabled),

		"maxTtlSeconds":             maxTTL,
		"interceptionCertificateId": llx.StringData(interceptionCertID),

		"createdAt": timeOrNil(resp.CreatedAt),
		"updatedAt": timeOrNil(resp.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}

	cfg := res.(*mqlCloudflareOneGatewayConfiguration)
	cfg.cacheInterceptionCertID = interceptionCertID
	cfg.cacheRegions = s.Regions
	cfg.parent = c
	return cfg, nil
}

// gatewayRegionSetting is one region's TLS decryption override, flattened out
// of the Gateway configuration's regions map.
type gatewayRegionSetting struct {
	Region     string
	TLSDecrypt *bool
	// CertificateID is empty when the region names no certificate, or names
	// the Cloudflare Root CA.
	CertificateID string
}

// gatewayRegionSettings flattens the regions map into a list sorted by region
// key, so the list order is stable across scans.
func gatewayRegionSettings(in map[string]zero_trust.GatewayConfigurationSettingsRegion) []gatewayRegionSetting {
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]gatewayRegionSetting, 0, len(keys))
	for _, k := range keys {
		r := in[k]
		item := gatewayRegionSetting{Region: k}
		if !r.TLSDecrypt.JSON.Enabled.IsNull() && !r.JSON.TLSDecrypt.IsNull() {
			enabled := r.TLSDecrypt.Enabled
			item.TLSDecrypt = &enabled
		}
		if id := r.Certificate.ID; id != nilUUID {
			item.CertificateID = id
		}
		out = append(out, item)
	}
	return out
}

func (c *mqlCloudflareOneGatewayConfiguration) regionalSettings() ([]any, error) {
	settings := gatewayRegionSettings(c.cacheRegions)
	result := make([]any, 0, len(settings))
	accountID := ""
	if c.parent != nil {
		accountID = c.parent.AccountID
	}
	for _, rs := range settings {
		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareOneGatewayConfigurationRegionSetting, map[string]*llx.RawData{
			"__id":              llx.StringData("cloudflare.one.gatewayConfiguration.regionSetting@" + accountID + "/" + rs.Region),
			"region":            llx.StringData(rs.Region),
			"tlsDecryptEnabled": llx.BoolDataPtr(rs.TLSDecrypt),
		})
		if err != nil {
			return nil, err
		}
		r := res.(*mqlCloudflareOneGatewayConfigurationRegionSetting)
		r.cacheCertID = rs.CertificateID
		r.parent = c.parent
		result = append(result, r)
	}
	return result, nil
}

type mqlCloudflareOneGatewayConfigurationRegionSettingInternal struct {
	cacheCertID string
	parent      *mqlCloudflareOne
}

// interceptionCertificate resolves the region's interception certificate out
// of the account's Gateway certificates. It is null when the region names no
// certificate, or the account does not list it.
func (c *mqlCloudflareOneGatewayConfigurationRegionSetting) interceptionCertificate() (*mqlCloudflareOneGatewayCertificate, error) {
	cert, err := findGatewayCertificate(c.parent, c.cacheCertID)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		c.InterceptionCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}

// findGatewayCertificate returns the account's Gateway certificate with the
// given id, or nil when the id is empty or the account does not list it.
func findGatewayCertificate(parent *mqlCloudflareOne, id string) (*mqlCloudflareOneGatewayCertificate, error) {
	if id == "" || parent == nil {
		return nil, nil
	}
	certs := parent.GetGatewayCertificates()
	if certs.Error != nil {
		return nil, certs.Error
	}
	for _, item := range certs.Data {
		cert, ok := item.(*mqlCloudflareOneGatewayCertificate)
		if ok && cert.Id.Data == id {
			return cert, nil
		}
	}
	return nil, nil
}

// nilUUID is the all-zero UUID Cloudflare returns for a Gateway interception
// certificate when the Cloudflare Root CA is in use rather than a customer
// certificate.
const nilUUID = "00000000-0000-0000-0000-000000000000"

func (c *mqlCloudflareOneGatewayRule) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareOne) gatewayRules() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.ZeroTrust.Gateway.Rules.ListAutoPaging(context.TODO(), zero_trust.GatewayRuleListParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	for iter.Next() {
		rec := iter.Current()

		filters := make([]any, len(rec.Filters))
		for j, f := range rec.Filters {
			filters[j] = string(f)
		}

		res, err := NewResource(c.MqlRuntime, "cloudflare.one.gatewayRule", map[string]*llx.RawData{
			"id":            llx.StringData(rec.ID),
			"name":          llx.StringData(rec.Name),
			"description":   llx.StringData(rec.Description),
			"action":        llx.StringData(string(rec.Action)),
			"enabled":       llx.BoolData(rec.Enabled),
			"precedence":    llx.IntData(rec.Precedence),
			"traffic":       llx.StringData(rec.Traffic),
			"identity":      llx.StringData(rec.Identity),
			"devicePosture": llx.StringData(rec.DevicePosture),
			"filters":       llx.ArrayData(filters, types.String),
			"version":       llx.IntData(rec.Version),
			"createdAt":     timeOrNil(rec.CreatedAt),
			"updatedAt":     timeOrNil(rec.UpdatedAt),
			"ruleSettings":  rawJSONDict(rec.JSON.RuleSettings.Raw()),
			"warningStatus": tokenStringOrNil(rec.WarningStatus, rec.JSON.WarningStatus.IsNull()),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlCloudflareOneGatewayRule).cacheSourceAccount = rec.SourceAccount

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}

	return result, nil
}

type mqlCloudflareOneGatewayRuleInternal struct {
	// cacheSourceAccount is the tag of the account that created the rule,
	// empty when the rule does not name one.
	cacheSourceAccount string
}

// sourceAccount resolves the account that created the rule against the
// accounts the connection can list.
func (c *mqlCloudflareOneGatewayRule) sourceAccount() (*mqlCloudflareAccount, error) {
	if c.cacheSourceAccount == "" {
		c.SourceAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	byID, err := listedAccountsByID(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	acc, err := accountOrStub(c.MqlRuntime, byID, c.cacheSourceAccount)
	if err != nil {
		return nil, err
	}
	return acc.(*mqlCloudflareAccount), nil
}

func (c *mqlCloudflareOneList) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareOne) lists() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.ZeroTrust.Gateway.Lists.ListAutoPaging(context.TODO(), zero_trust.GatewayListListParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	for iter.Next() {
		rec := iter.Current()

		res, err := NewResource(c.MqlRuntime, "cloudflare.one.list", map[string]*llx.RawData{
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"type":        llx.StringData(string(rec.Type)),
			"description": llx.StringData(rec.Description),
			"count":       llx.IntData(int64(rec.Count)),
			"createdAt":   timeOrNil(rec.CreatedAt),
			"updatedAt":   timeOrNil(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}

	return result, nil
}

func (c *mqlCloudflareOneLocation) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

// gatewayLocation is the response shape of the gateway-locations endpoint. The
// cloudflare-go typed Location no longer exposes anonymized_logs_enabled, so
// we read the endpoint via the client's generic Get to preserve that field.
type gatewayLocation struct {
	ID                    string    `json:"id"`
	Name                  string    `json:"name"`
	DOHSubdomain          string    `json:"doh_subdomain"`
	IP                    string    `json:"ip"`
	AnonymizedLogsEnabled bool      `json:"anonymized_logs_enabled"`
	ClientDefault         bool      `json:"client_default"`
	ECSSupport            bool      `json:"ecs_support"`
	DNS64Enabled          *bool     `json:"dns64_enabled"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
	// Endpoints is nil when the location does not report its resolver
	// endpoints.
	Endpoints *gatewayLocationEndpoints `json:"endpoints"`
}

// gatewayLocationEndpoints are the DNS resolver endpoints of a Gateway
// location. Each block is nil when the location omits it.
type gatewayLocationEndpoints struct {
	DOH *struct {
		Enabled      *bool                    `json:"enabled"`
		RequireToken *bool                    `json:"require_token"`
		Networks     []gatewayLocationNetwork `json:"networks"`
	} `json:"doh"`
	DOT *struct {
		Enabled  *bool                    `json:"enabled"`
		Networks []gatewayLocationNetwork `json:"networks"`
	} `json:"dot"`
	IPv4 *struct {
		Enabled *bool `json:"enabled"`
	} `json:"ipv4"`
	IPv6 *struct {
		Enabled  *bool                    `json:"enabled"`
		Networks []gatewayLocationNetwork `json:"networks"`
	} `json:"ipv6"`
}

type gatewayLocationNetwork struct {
	Network string `json:"network"`
}

// gatewayLocationNetworks lists an endpoint's allowed source networks, or null
// when the endpoint does not report them.
func gatewayLocationNetworks(in []gatewayLocationNetwork) *llx.RawData {
	if in == nil {
		return llx.NilData
	}
	out := make([]any, 0, len(in))
	for _, n := range in {
		out = append(out, n.Network)
	}
	return llx.ArrayData(out, types.String)
}

// endpointArgs maps a location's resolver endpoints onto resource fields.
// Every field of an endpoint the location does not report reads as null.
func (e *gatewayLocationEndpoints) endpointArgs() map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"dohEnabled":      llx.NilData,
		"dohRequireToken": llx.NilData,
		"dohNetworks":     llx.NilData,
		"dotEnabled":      llx.NilData,
		"dotNetworks":     llx.NilData,
		"ipv4Enabled":     llx.NilData,
		"ipv6Enabled":     llx.NilData,
		"ipv6Networks":    llx.NilData,
	}
	if e == nil {
		return args
	}
	if e.DOH != nil {
		args["dohEnabled"] = llx.BoolDataPtr(e.DOH.Enabled)
		args["dohRequireToken"] = llx.BoolDataPtr(e.DOH.RequireToken)
		args["dohNetworks"] = gatewayLocationNetworks(e.DOH.Networks)
	}
	if e.DOT != nil {
		args["dotEnabled"] = llx.BoolDataPtr(e.DOT.Enabled)
		args["dotNetworks"] = gatewayLocationNetworks(e.DOT.Networks)
	}
	if e.IPv4 != nil {
		args["ipv4Enabled"] = llx.BoolDataPtr(e.IPv4.Enabled)
	}
	if e.IPv6 != nil {
		args["ipv6Enabled"] = llx.BoolDataPtr(e.IPv6.Enabled)
		args["ipv6Networks"] = gatewayLocationNetworks(e.IPv6.Networks)
	}
	return args
}

func (c *mqlCloudflareOne) locations() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	records, err := cfGetPaged[gatewayLocation](conn, fmt.Sprintf("accounts/%s/gateway/locations", c.AccountID))
	if err != nil {
		return degradedList(err)
	}

	var result []any
	for i := range records {
		rec := records[i]

		args := rec.Endpoints.endpointArgs()
		args["id"] = llx.StringData(rec.ID)
		args["name"] = llx.StringData(rec.Name)
		args["dohSubdomain"] = llx.StringData(rec.DOHSubdomain)
		args["ip"] = llx.StringData(rec.IP)
		args["anonymizedLogsEnabled"] = llx.BoolData(rec.AnonymizedLogsEnabled)
		args["clientDefault"] = llx.BoolData(rec.ClientDefault)
		args["ecsSupport"] = llx.BoolData(rec.ECSSupport)
		args["dns64Enabled"] = llx.BoolDataPtr(rec.DNS64Enabled)
		args["createdAt"] = timeOrNil(rec.CreatedAt)
		args["updatedAt"] = timeOrNil(rec.UpdatedAt)

		res, err := NewResource(c.MqlRuntime, "cloudflare.one.location", args)
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}

	return result, nil
}

func (c *mqlCloudflareOneDlpProfile) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareOne) dlpProfiles() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.ZeroTrust.DLP.Profiles.ListAutoPaging(context.TODO(), zero_trust.DLPProfileListParams{
		AccountID: cloudflare.F(c.AccountID),
	})
	for iter.Next() {
		rec := iter.Current()

		res, err := NewResource(c.MqlRuntime, "cloudflare.one.dlpProfile", map[string]*llx.RawData{
			"id":                llx.StringData(rec.ID),
			"name":              llx.StringData(rec.Name),
			"type":              llx.StringData(string(rec.Type)),
			"description":       llx.StringData(rec.Description),
			"allowedMatchCount": llx.IntData(rec.AllowedMatchCount),
			"ocrEnabled":        llx.BoolData(rec.OCREnabled),
			"createdAt":         timeOrNil(rec.CreatedAt),
			"updatedAt":         timeOrNil(rec.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}

	return result, nil
}

type mqlCloudflareOneGatewayConfigurationInternal struct {
	// cacheInterceptionCertID is the identifier of the configured interception
	// certificate, empty when the Cloudflare Root CA is in use.
	cacheInterceptionCertID string
	// cacheRegions holds the per-region overrides from the same response.
	cacheRegions map[string]zero_trust.GatewayConfigurationSettingsRegion
	// parent resolves the interception certificate through the parent's
	// gatewayCertificates list, which the runtime caches after the first call.
	parent *mqlCloudflareOne
}

// interceptionCertificate resolves the configured interception certificate
// out of the account's Gateway certificates. It is null when the Cloudflare
// Root CA handles interception, or when the account does not list the
// configured certificate.
func (c *mqlCloudflareOneGatewayConfiguration) interceptionCertificate() (*mqlCloudflareOneGatewayCertificate, error) {
	cert, err := findGatewayCertificate(c.parent, c.cacheInterceptionCertID)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		c.InterceptionCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}

type mqlCloudflareOneGatewayCertificateInternal struct {
	cachePem string
}

// gatewayCertificate mirrors a Gateway certificate, decoded via the client's
// generic Get.
type gatewayCertificate struct {
	ID            string     `json:"id"`
	BindingStatus string     `json:"binding_status"`
	Certificate   string     `json:"certificate"`
	Fingerprint   string     `json:"fingerprint"`
	InUse         bool       `json:"in_use"`
	IssuerOrg     string     `json:"issuer_org"`
	IssuerRaw     string     `json:"issuer_raw"`
	Region        string     `json:"region"`
	Type          string     `json:"type"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
	UploadedOn    *time.Time `json:"uploaded_on"`
	ExpiresOn     *time.Time `json:"expires_on"`
}

func (c *mqlCloudflareOne) gatewayCertificates() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	if c.AccountID == "" {
		return nil, errNoAccountBound
	}

	records, err := cfGetPaged[gatewayCertificate](conn, fmt.Sprintf("accounts/%s/gateway/certificates", c.AccountID))
	if err != nil {
		return degradedList(err)
	}

	result := make([]any, 0, len(records))
	for i := range records {
		rec := records[i]
		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareOneGatewayCertificate, map[string]*llx.RawData{
			"__id":          llx.StringData("cloudflare.one.gatewayCertificate@" + c.AccountID + "/" + rec.ID),
			"id":            llx.StringData(rec.ID),
			"type":          llx.StringData(rec.Type),
			"bindingStatus": llx.StringData(rec.BindingStatus),
			"inUse":         llx.BoolData(rec.InUse),
			"issuerOrg":     llx.StringData(rec.IssuerOrg),
			"issuer":        llx.StringData(rec.IssuerRaw),
			"fingerprint":   llx.StringData(rec.Fingerprint),
			"region":        llx.StringData(rec.Region),
			"createdAt":     llx.TimeDataPtr(rec.CreatedAt),
			"updatedAt":     llx.TimeDataPtr(rec.UpdatedAt),
			"uploadedOn":    llx.TimeDataPtr(rec.UploadedOn),
			"expiresOn":     llx.TimeDataPtr(rec.ExpiresOn),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlCloudflareOneGatewayCertificate).cachePem = rec.Certificate
		result = append(result, res)
	}
	return result, nil
}

func (c *mqlCloudflareOneGatewayCertificate) certificate() (plugin.Resource, error) {
	cert, err := firstCertificate(c.MqlRuntime, c.cachePem)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		c.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}
