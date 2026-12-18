// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// The certificate inventory is an organization-wide feature that lives in one
// home region. It is readable only from the management account or its
// delegated administrator, and every inventory call answers
// ResourceNotFoundException until the inventory has been configured once.

// isAcmResourceNotFound reports the ACM ResourceNotFoundException. For the
// inventory configuration it means the inventory was never configured.
func isAcmResourceNotFound(err error) bool {
	var nf *acmtypes.ResourceNotFoundException
	return errors.As(err, &nf)
}

// acmInventoryState is the result of reading the inventory configuration:
// configured is false when the inventory was never set up, and denied is true
// when the account may not read it and structured errors are off.
type acmInventoryState struct {
	config     *acmtypes.InventoryConfiguration
	configured bool
	denied     bool
}

type mqlAwsAcmInternal struct {
	inventoryLock sync.Mutex
	inventory     *acmInventoryState
}

// inventoryState reads the configuration once and keeps the answer for both
// inventory fields.
func (a *mqlAwsAcm) inventoryState() (*acmInventoryState, error) {
	a.inventoryLock.Lock()
	defer a.inventoryLock.Unlock()
	if a.inventory != nil {
		return a.inventory, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	out, err := conn.Acm(conn.Region()).GetInventoryConfiguration(context.Background(), &acm.GetInventoryConfigurationInput{})
	switch {
	case err == nil:
		a.inventory = &acmInventoryState{config: out.Configuration, configured: out.Configuration != nil}
	case isAcmResourceNotFound(err):
		a.inventory = &acmInventoryState{}
	case Is400AccessDeniedError(err):
		if plugin.StructuredErrors() {
			return nil, llx.Forbidden(err, llx.WithPermissions("acm:GetInventoryConfiguration"))
		}
		a.inventory = &acmInventoryState{denied: true}
	default:
		return nil, err
	}
	return a.inventory, nil
}

// inventoryRegion is the region the inventory is managed in, falling back to
// the connection's region when the configuration does not name one.
func (s *acmInventoryState) inventoryRegion(conn *connection.AwsConnection) string {
	if s.config != nil && s.config.HomeRegion != nil && *s.config.HomeRegion != "" {
		return *s.config.HomeRegion
	}
	return conn.Region()
}

func (a *mqlAwsAcm) inventoryConfiguration() (*mqlAwsAcmInventoryConfiguration, error) {
	state, err := a.inventoryState()
	if err != nil {
		return nil, err
	}
	if !state.configured {
		a.InventoryConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, ResourceAwsAcmInventoryConfiguration, acmInventoryConfigurationArgs(state.config))
	if err != nil {
		return nil, err
	}
	mqlCfg := res.(*mqlAwsAcmInventoryConfiguration)
	if n := state.config.ExpiryNotification; n != nil {
		mqlCfg.cacheTopicArn = convert.ToValue(n.TopicArn)
	}
	return mqlCfg, nil
}

// acmInventoryConfigurationArgs maps the inventory configuration. Optional
// members the API leaves out stay null rather than reading as zero values.
func acmInventoryConfigurationArgs(cfg *acmtypes.InventoryConfiguration) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                           llx.StringData("aws.acm.inventoryConfiguration"),
		"status":                         llx.StringDataPtr(nonEmptyEnum(cfg.Status)),
		"provisioningStatus":             llx.StringDataPtr(nonEmptyEnum(cfg.ProvisioningStatus)),
		"homeRegion":                     llx.StringDataPtr(cfg.HomeRegion),
		"dataRetentionDays":              llx.IntDataPtr(cfg.DataRetentionDays),
		"accountScopeMode":               llx.NilData,
		"accountIds":                     llx.NilData,
		"organizationalUnitIds":          llx.NilData,
		"regionalScopeMode":              llx.NilData,
		"regions":                        llx.NilData,
		"expiryNotificationEnabled":      llx.NilData,
		"expiryNotificationLeadTimeDays": llx.NilData,
		"expiryNotificationFrequency":    llx.NilData,
		"lifecycleManagementStatus":      llx.NilData,
		"tier":                           llx.NilData,
	}
	if s := cfg.AccountScope; s != nil {
		args["accountScopeMode"] = llx.StringDataPtr(nonEmptyEnum(s.Mode))
		args["accountIds"] = llx.ArrayData(convert.SliceAnyToInterface(s.AccountIds), types.String)
		args["organizationalUnitIds"] = llx.ArrayData(convert.SliceAnyToInterface(s.OrganizationalUnitIds), types.String)
	}
	if s := cfg.RegionalScope; s != nil {
		args["regionalScopeMode"] = llx.StringDataPtr(nonEmptyEnum(s.Mode))
		args["regions"] = llx.ArrayData(convert.SliceAnyToInterface(s.Regions), types.String)
	}
	if n := cfg.ExpiryNotification; n != nil {
		args["expiryNotificationEnabled"] = llx.BoolDataPtr(n.Enabled)
		args["expiryNotificationLeadTimeDays"] = llx.IntDataPtr(n.LeadTimeDays)
		args["expiryNotificationFrequency"] = llx.StringDataPtr(nonEmptyEnum(n.Frequency))
	}
	if lm := cfg.LifecycleManagement; lm != nil {
		args["lifecycleManagementStatus"] = llx.StringDataPtr(nonEmptyEnum(lm.Status))
	}
	if t := cfg.InventoryTierConfiguration; t != nil {
		args["tier"] = llx.StringDataPtr(nonEmptyEnum(t.Tier))
	}
	return args
}

type mqlAwsAcmInventoryConfigurationInternal struct {
	cacheTopicArn string
}

func (a *mqlAwsAcmInventoryConfiguration) expiryNotificationTopic() (*mqlAwsSnsTopic, error) {
	if a.cacheTopicArn == "" {
		a.ExpiryNotificationTopic.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsSnsTopic, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheTopicArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSnsTopic), nil
}

func (a *mqlAwsAcm) inventoryCertificates() ([]any, error) {
	state, err := a.inventoryState()
	if err != nil {
		return nil, err
	}
	if state.denied {
		a.InventoryCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if !state.configured {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	region := state.inventoryRegion(conn)
	svc := conn.Acm(region)
	ctx := context.Background()
	res := []any{}
	paginator := acm.NewSearchInventoryPaginator(svc, &acm.SearchInventoryInput{MaxResults: aws.Int32(100)})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("acm:SearchInventory"))
			}
			return nil, err
		}
		for _, c := range page.Certificates {
			mqlCert, err := CreateResource(a.MqlRuntime, ResourceAwsAcmInventoryCertificate, acmInventoryCertificateArgs(c))
			if err != nil {
				return nil, err
			}
			mqlCert.(*mqlAwsAcmInventoryCertificate).cacheRegion = region
			res = append(res, mqlCert)
		}
	}
	return res, nil
}

// acmInventoryCertificateArgs maps one inventory certificate. X.509 details
// are present only for X509_CERTIFICATE material; without them those fields
// stay null.
func acmInventoryCertificateArgs(c acmtypes.InventoryCertificate) map[string]*llx.RawData {
	id := convert.ToValue(c.Identifier)
	args := map[string]*llx.RawData{
		"__id":                   llx.StringData("aws.acm.inventoryCertificate/" + id),
		"id":                     llx.StringData(id),
		"materialType":           llx.StringDataPtr(nonEmptyEnum(c.MaterialType)),
		"subject":                llx.NilData,
		"identifiers":            llx.ArrayData([]any{}, types.String),
		"notBefore":              llx.NilData,
		"notAfter":               llx.NilData,
		"issuanceType":           llx.NilData,
		"issuer":                 llx.NilData,
		"serialNumber":           llx.NilData,
		"keyAlgorithm":           llx.NilData,
		"keySizeBits":            llx.NilData,
		"signatureAlgorithm":     llx.NilData,
		"usageCount":             llx.IntDataPtr(c.UsageCount),
		"highestFindingSeverity": llx.StringDataPtr(nonEmptyEnum(c.HighestFindingSeverity)),
	}
	if ident := c.Identity; ident != nil {
		args["subject"] = llx.StringDataPtr(ident.Subject)
		args["identifiers"] = llx.ArrayData(convert.SliceAnyToInterface(ident.Identifiers), types.String)
	}
	if v := c.Validity; v != nil {
		args["notBefore"] = llx.TimeDataPtr(v.NotBefore)
		args["notAfter"] = llx.TimeDataPtr(v.NotAfter)
	}
	if x := c.X509Details; x != nil {
		args["issuanceType"] = llx.StringDataPtr(nonEmptyEnum(x.IssuanceType))
		args["issuer"] = llx.StringDataPtr(x.Issuer)
		args["serialNumber"] = llx.StringDataPtr(x.SerialNumber)
		args["keyAlgorithm"] = llx.StringDataPtr(nonEmptyEnum(x.KeyAlgorithm))
		args["keySizeBits"] = llx.IntDataPtr(x.KeySizeBits)
		args["signatureAlgorithm"] = llx.StringDataPtr(x.SignatureAlgorithm)
	}
	return args
}

type mqlAwsAcmInventoryCertificateInternal struct {
	cacheRegion string
}

func (a *mqlAwsAcmInventoryCertificate) findings() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Acm(a.cacheRegion)
	ctx := context.Background()
	certId := a.Id.Data
	res := []any{}
	paginator := acm.NewListInventoryFindingsPaginator(svc, &acm.ListInventoryFindingsInput{
		CertificateIdentifier: &certId,
		MaxResults:            aws.Int32(100),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("acm:ListInventoryFindings"))
			}
			return nil, err
		}
		for _, f := range page.Findings {
			mqlFinding, err := CreateResource(a.MqlRuntime, ResourceAwsAcmInventoryFinding, acmInventoryFindingArgs(f))
			if err != nil {
				return nil, err
			}
			res = append(res, mqlFinding)
		}
	}
	return res, nil
}

// acmInventoryFindingArgs maps one finding. The scope is a union whose only
// member today is a certificate series; an unknown member leaves the series
// fields null.
func acmInventoryFindingArgs(f acmtypes.InventoryFinding) map[string]*llx.RawData {
	id := convert.ToValue(f.FindingId)
	args := map[string]*llx.RawData{
		"__id":           llx.StringData("aws.acm.inventoryFinding/" + id),
		"id":             llx.StringData(id),
		"ruleId":         llx.StringDataPtr(nonEmptyEnum(f.RuleId)),
		"severity":       llx.StringDataPtr(nonEmptyEnum(f.Severity)),
		"reason":         llx.StringDataPtr(nonEmptyEnum(f.Reason)),
		"actual":         llx.StringDataPtr(f.Actual),
		"expected":       llx.StringDataPtr(f.Expected),
		"remediation":    llx.StringDataPtr(f.Remediation),
		"evaluatedAt":    llx.TimeDataPtr(f.EvaluatedAt),
		"certificateArn": llx.NilData,
		"accountId":      llx.NilData,
		"region":         llx.NilData,
	}
	if series, ok := f.Scope.(*acmtypes.FindingScopeMemberSeries); ok {
		args["certificateArn"] = llx.StringDataPtr(series.Value.CertificateArn)
		args["accountId"] = llx.StringDataPtr(series.Value.AccountId)
		args["region"] = llx.StringDataPtr(series.Value.Region)
	}
	return args
}

func (a *mqlAwsAcmInventoryFinding) certificate() (*mqlAwsAcmCertificate, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	if a.CertificateArn.Data == "" || a.AccountId.Data != conn.AccountId() {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsAcmCertificate, map[string]*llx.RawData{
		"arn": llx.StringData(a.CertificateArn.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsAcmCertificate), nil
}
