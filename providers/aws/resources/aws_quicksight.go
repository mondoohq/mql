// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/quicksight"
	qstypes "github.com/aws/aws-sdk-go-v2/service/quicksight/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// quicksightMemo caches one result. A failed call is not cached, so the next
// field that needs the value retries it.
type quicksightMemo[T any] struct {
	mu   sync.Mutex
	done bool
	val  T
}

func (m *quicksightMemo[T]) get(f func() (T, error)) (T, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.done {
		return m.val, nil
	}
	v, err := f()
	if err != nil {
		var zero T
		return zero, err
	}
	m.val = v
	m.done = true
	return v, nil
}

// quicksightAccount is what the identity probe learns about the account.
type quicksightAccount struct {
	subscribed     bool
	identityRegion string
}

type mqlAwsQuicksightInternal struct {
	account      quicksightMemo[quicksightAccount]
	settings     quicksightMemo[*qstypes.AccountSettings]
	subscription quicksightMemo[*qstypes.AccountInfo]
	ipRestricted quicksightMemo[*quicksight.DescribeIpRestrictionOutput]
	refusals     regionRefusals
}

func (a *mqlAwsQuicksight) id() (string, error) {
	return "aws.quicksight", nil
}

func quicksightRoot(runtime *plugin.Runtime) (*mqlAwsQuicksight, error) {
	res, err := NewResource(runtime, ResourceAwsQuicksight, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsQuicksight), nil
}

var (
	quicksightIdentityRegionRe = regexp.MustCompile(`identity region is ([a-z]{2}(?:-[a-z]+)+-\d+)`)
	quicksightRegionRe         = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d+$`)
)

// quicksightValidRegion reports whether a region name read from an API
// answer has the shape of an AWS region. Clients are only built for regions
// that pass, so an unexpected value never becomes an endpoint host.
func quicksightValidRegion(region string) bool {
	return quicksightRegionRe.MatchString(region)
}

// quicksightIdentityRegionFromError returns the identity region named by the
// error Quick Sight returns when an identity API is called from another
// region ("... but your identity region is us-east-1 ..."), or "".
func quicksightIdentityRegionFromError(err error) string {
	if err == nil {
		return ""
	}
	m := quicksightIdentityRegionRe.FindStringSubmatch(err.Error())
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// quicksightProbeRegion picks the region to ask about the account first:
// us-east-1 when it is enabled, since most accounts sign up there, otherwise
// the first enabled region.
func quicksightProbeRegion(regions []string) string {
	if len(regions) == 0 || slices.Contains(regions, "us-east-1") {
		return "us-east-1"
	}
	return regions[0]
}

// isQuicksightAccessDenied reports a Quick Sight refusal. Quick Sight answers
// a missing permission with AccessDeniedException over HTTP 401, which the
// provider-wide 400/403 classifier does not match.
func isQuicksightAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*qstypes.AccessDeniedException](err); ok {
		return true
	}
	return Is400AccessDeniedError(err)
}

// isQuicksightAbsent reports an answer that means "nothing configured": the
// account or setting does not exist, or the account's edition or pricing plan
// does not offer the feature.
func isQuicksightAbsent(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*qstypes.ResourceNotFoundException](err); ok {
		return true
	}
	if _, ok := errors.AsType[*qstypes.UnsupportedUserEditionException](err); ok {
		return true
	}
	if _, ok := errors.AsType[*qstypes.UnsupportedPricingPlanException](err); ok {
		return true
	}
	return false
}

func quicksightError(err error, permission string) error {
	if isQuicksightAccessDenied(err) {
		return llx.Forbidden(err, llx.WithPermissions(permission))
	}
	return err
}

// quicksightAccountInfo probes the account once: whether it has a Quick Sight
// subscription, and which region holds its users, groups, and namespaces.
func (a *mqlAwsQuicksight) quicksightAccountInfo() (quicksightAccount, error) {
	return a.account.get(func() (quicksightAccount, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		regions, err := conn.Regions()
		if err != nil {
			return quicksightAccount{}, err
		}
		probe := quicksightProbeRegion(regions)
		namespaces, err := quicksightListNamespaces(conn, probe)
		if err != nil {
			if region := quicksightIdentityRegionFromError(err); region != "" && region != probe {
				probe = region
				namespaces, err = quicksightListNamespaces(conn, probe)
			}
		}
		if err != nil {
			if isQuicksightAbsent(err) {
				return quicksightAccount{subscribed: false}, nil
			}
			return quicksightAccount{}, quicksightError(err, "quicksight:ListNamespaces")
		}
		return quicksightAccount{subscribed: true, identityRegion: quicksightNamespacesIdentityRegion(namespaces, probe)}, nil
	})
}

// quicksightNamespacesIdentityRegion returns the capacity region of the
// default namespace, which is the account's identity region, or fallback when
// the default namespace is not listed.
func quicksightNamespacesIdentityRegion(namespaces []qstypes.NamespaceInfoV2, fallback string) string {
	for _, ns := range namespaces {
		if convert.ToValue(ns.Name) == "default" && quicksightValidRegion(convert.ToValue(ns.CapacityRegion)) {
			return *ns.CapacityRegion
		}
	}
	return fallback
}

func quicksightListNamespaces(conn *connection.AwsConnection, region string) ([]qstypes.NamespaceInfoV2, error) {
	svc := conn.QuickSight(region)
	accountID := conn.AccountId()
	res := []qstypes.NamespaceInfoV2{}
	paginator := quicksight.NewListNamespacesPaginator(svc, &quicksight.ListNamespacesInput{AwsAccountId: &accountID})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, err
		}
		res = append(res, page.Namespaces...)
	}
	return res, nil
}

// QuickSight returns a client in the identity region, or nil when the account
// has no subscription. The name matches the connection's client method so
// the permission extractor attributes calls on the returned client.
func (a *mqlAwsQuicksight) QuickSight() (*quicksight.Client, error) {
	acct, err := a.quicksightAccountInfo()
	if err != nil {
		return nil, err
	}
	if !acct.subscribed {
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return conn.QuickSight(acct.identityRegion), nil
}

func (a *mqlAwsQuicksight) subscribed() (bool, error) {
	acct, err := a.quicksightAccountInfo()
	if err != nil {
		return false, err
	}
	return acct.subscribed, nil
}

func (a *mqlAwsQuicksight) identityRegion() (string, error) {
	acct, err := a.quicksightAccountInfo()
	if err != nil {
		return "", err
	}
	if !acct.subscribed {
		a.IdentityRegion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return acct.identityRegion, nil
}

func (a *mqlAwsQuicksight) accountSettings() (*qstypes.AccountSettings, error) {
	return a.settings.get(func() (*qstypes.AccountSettings, error) {
		svc, err := a.QuickSight()
		if err != nil || svc == nil {
			return nil, err
		}
		accountID := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
		out, err := svc.DescribeAccountSettings(context.Background(), &quicksight.DescribeAccountSettingsInput{AwsAccountId: &accountID})
		if err != nil {
			if isQuicksightAbsent(err) {
				return nil, nil
			}
			return nil, quicksightError(err, "quicksight:DescribeAccountSettings")
		}
		return out.AccountSettings, nil
	})
}

func (a *mqlAwsQuicksight) accountSubscription() (*qstypes.AccountInfo, error) {
	return a.subscription.get(func() (*qstypes.AccountInfo, error) {
		svc, err := a.QuickSight()
		if err != nil || svc == nil {
			return nil, err
		}
		accountID := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
		out, err := svc.DescribeAccountSubscription(context.Background(), &quicksight.DescribeAccountSubscriptionInput{AwsAccountId: &accountID})
		if err != nil {
			if isQuicksightAbsent(err) {
				return nil, nil
			}
			return nil, quicksightError(err, "quicksight:DescribeAccountSubscription")
		}
		return out.AccountInfo, nil
	})
}

// quicksightStr returns *v, or marks the field null when v is nil or empty.
func quicksightStr(field *plugin.TValue[string], v *string) (string, error) {
	if v == nil || *v == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *v, nil
}

func quicksightEnum[T ~string](field *plugin.TValue[string], v T) (string, error) {
	s := string(v)
	return quicksightStr(field, &s)
}

func (a *mqlAwsQuicksight) accountName() (string, error) {
	info, err := a.accountSubscription()
	if err != nil {
		return "", err
	}
	if info == nil {
		return quicksightStr(&a.AccountName, nil)
	}
	return quicksightStr(&a.AccountName, info.AccountName)
}

func (a *mqlAwsQuicksight) edition() (string, error) {
	info, err := a.accountSubscription()
	if err != nil {
		return "", err
	}
	if info == nil {
		return quicksightStr(&a.Edition, nil)
	}
	return quicksightEnum(&a.Edition, info.Edition)
}

func (a *mqlAwsQuicksight) authenticationType() (string, error) {
	info, err := a.accountSubscription()
	if err != nil {
		return "", err
	}
	if info == nil {
		return quicksightStr(&a.AuthenticationType, nil)
	}
	return quicksightStr(&a.AuthenticationType, info.AuthenticationType)
}

func (a *mqlAwsQuicksight) subscriptionStatus() (string, error) {
	info, err := a.accountSubscription()
	if err != nil {
		return "", err
	}
	if info == nil {
		return quicksightStr(&a.SubscriptionStatus, nil)
	}
	return quicksightStr(&a.SubscriptionStatus, info.AccountSubscriptionStatus)
}

func (a *mqlAwsQuicksight) identityCenterInstanceArn() (string, error) {
	info, err := a.accountSubscription()
	if err != nil {
		return "", err
	}
	if info == nil {
		return quicksightStr(&a.IdentityCenterInstanceArn, nil)
	}
	return quicksightStr(&a.IdentityCenterInstanceArn, info.IAMIdentityCenterInstanceArn)
}

func (a *mqlAwsQuicksight) defaultNamespace() (string, error) {
	s, err := a.accountSettings()
	if err != nil {
		return "", err
	}
	if s == nil {
		return quicksightStr(&a.DefaultNamespace, nil)
	}
	return quicksightStr(&a.DefaultNamespace, s.DefaultNamespace)
}

func (a *mqlAwsQuicksight) publicSharingEnabled() (bool, error) {
	s, err := a.accountSettings()
	if err != nil {
		return false, err
	}
	if s == nil {
		a.PublicSharingEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return s.PublicSharingEnabled, nil
}

func (a *mqlAwsQuicksight) terminationProtectionEnabled() (bool, error) {
	s, err := a.accountSettings()
	if err != nil {
		return false, err
	}
	if s == nil {
		a.TerminationProtectionEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return s.TerminationProtectionEnabled, nil
}

func (a *mqlAwsQuicksight) ipRestriction() (*quicksight.DescribeIpRestrictionOutput, error) {
	return a.ipRestricted.get(func() (*quicksight.DescribeIpRestrictionOutput, error) {
		svc, err := a.QuickSight()
		if err != nil || svc == nil {
			return nil, err
		}
		accountID := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
		out, err := svc.DescribeIpRestriction(context.Background(), &quicksight.DescribeIpRestrictionInput{AwsAccountId: &accountID})
		if err != nil {
			if isQuicksightAbsent(err) {
				return nil, nil
			}
			return nil, quicksightError(err, "quicksight:DescribeIpRestriction")
		}
		return out, nil
	})
}

func (a *mqlAwsQuicksight) ipRestrictionEnabled() (bool, error) {
	ip, err := a.ipRestriction()
	if err != nil {
		return false, err
	}
	if ip == nil {
		a.IpRestrictionEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return convert.ToValue(ip.Enabled), nil
}

func (a *mqlAwsQuicksight) ipRestrictionCidrs() (map[string]any, error) {
	ip, err := a.ipRestriction()
	if err != nil {
		return nil, err
	}
	if ip == nil {
		a.IpRestrictionCidrs.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return toInterfaceMap(ip.IpRestrictionRuleMap), nil
}

func (a *mqlAwsQuicksight) ipRestrictionVpcs() ([]any, error) {
	ip, err := a.ipRestriction()
	if err != nil {
		return nil, err
	}
	if ip == nil {
		a.IpRestrictionVpcs.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	acct, err := a.quicksightAccountInfo()
	if err != nil {
		return nil, err
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, id := range sortedKeys(ip.VpcIdRestrictionRuleMap) {
		vpc, err := NewResource(a.MqlRuntime, ResourceAwsVpc, map[string]*llx.RawData{
			"arn": llx.StringData(fmt.Sprintf(vpcArnPattern, acct.identityRegion, conn.AccountId(), id)),
		})
		if err != nil {
			// The rule may name a VPC in another region or account.
			log.Debug().Err(err).Str("vpc", id).Msg("quicksight: could not resolve VPC of an IP restriction rule")
			continue
		}
		res = append(res, vpc)
	}
	return res, nil
}

func (a *mqlAwsQuicksight) ipRestrictionVpcEndpoints() ([]any, error) {
	ip, err := a.ipRestriction()
	if err != nil {
		return nil, err
	}
	if ip == nil {
		a.IpRestrictionVpcEndpoints.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	acct, err := a.quicksightAccountInfo()
	if err != nil {
		return nil, err
	}
	return vpcEndpointsByIds(a.MqlRuntime, acct.identityRegion, sortedKeys(ip.VpcEndpointIdRestrictionRuleMap))
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// quicksightRegional runs fn in every enabled region. A region that refuses
// the call or does not offer Quick Sight is logged and skipped.
func (a *mqlAwsQuicksight) quicksightRegional(what string, fn func(region string) ([]any, error)) ([]any, error) {
	acct, err := a.quicksightAccountInfo()
	if err != nil {
		return nil, err
	}
	if !acct.subscribed {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	jobs := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		jobs = append(jobs, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := fn(region)
			if err != nil {
				if isQuicksightAccessDenied(err) {
					log.Warn().Str("region", region).Msgf("error accessing region for Quick Sight %s", what)
					a.refusals.record(what, region, err)
					return []any{}, nil
				}
				if IsServiceNotAvailableInRegionError(err) || isQuicksightAbsent(err) {
					log.Debug().Str("region", region).Msgf("quick sight %s not available in region", what)
					return []any{}, nil
				}
				return nil, err
			}
			return jobpool.JobResult(res), nil
		}))
	}
	pool := jobpool.CreatePool(jobs, 5)
	pool.Run()
	if pool.HasErrors() {
		return nil, pool.GetErrors()
	}
	res := []any{}
	for i := range pool.Jobs {
		if pool.Jobs[i].Result != nil {
			res = append(res, pool.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsQuicksightKeyRegistration) id() (string, error) {
	return a.Region.Data + "/" + a.kmsKeyArn, nil
}

type mqlAwsQuicksightKeyRegistrationInternal struct {
	kmsKeyArn string
}

func (a *mqlAwsQuicksight) keyRegistrations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("key registrations", func(region string) ([]any, error) {
		out, err := conn.QuickSight(region).DescribeKeyRegistration(context.Background(), &quicksight.DescribeKeyRegistrationInput{AwsAccountId: &accountID})
		if err != nil {
			return nil, err
		}
		res := []any{}
		for _, k := range out.KeyRegistration {
			keyArn := convert.ToValue(k.KeyArn)
			if keyArn == "" {
				continue
			}
			r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightKeyRegistration, map[string]*llx.RawData{
				"__id":       llx.StringData(region + "/" + keyArn),
				"region":     llx.StringData(region),
				"defaultKey": llx.BoolData(k.DefaultKey),
			})
			if err != nil {
				return nil, err
			}
			r.(*mqlAwsQuicksightKeyRegistration).kmsKeyArn = keyArn
			res = append(res, r)
		}
		return res, nil
	})
}

func (a *mqlAwsQuicksightKeyRegistration) kmsKey() (*mqlAwsKmsKey, error) {
	if !quicksightOwnRegionalArn(a.kmsKeyArn, a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()) {
		a.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey, map[string]*llx.RawData{
		"arn": llx.StringData(a.kmsKeyArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsQuicksight) identityPropagationTargets() (map[string]any, error) {
	svc, err := a.QuickSight()
	if err != nil {
		return nil, err
	}
	if svc == nil {
		a.IdentityPropagationTargets.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	accountID := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
	services := []qstypes.AuthorizedTargetsByService{}
	var token *string
	for {
		out, err := svc.ListIdentityPropagationConfigs(context.Background(), &quicksight.ListIdentityPropagationConfigsInput{
			AwsAccountId: &accountID,
			NextToken:    token,
		})
		if err != nil {
			if isQuicksightAbsent(err) {
				a.IdentityPropagationTargets.State = plugin.StateIsSet | plugin.StateIsNull
				return nil, nil
			}
			return nil, quicksightError(err, "quicksight:ListIdentityPropagationConfigs")
		}
		services = append(services, out.Services...)
		if out.NextToken == nil || *out.NextToken == "" || (token != nil && *out.NextToken == *token) {
			break
		}
		token = out.NextToken
	}
	return quicksightIdentityPropagationTargets(services), nil
}

// quicksightIdentityPropagationTargets maps each service to its authorized
// targets. A service listed twice keeps the targets of both entries.
func quicksightIdentityPropagationTargets(services []qstypes.AuthorizedTargetsByService) map[string]any {
	res := map[string]any{}
	for _, s := range services {
		key := string(s.Service)
		list, _ := res[key].([]any)
		if list == nil {
			list = []any{}
		}
		for _, t := range s.AuthorizedTargets {
			list = append(list, t)
		}
		res[key] = list
	}
	return res
}

// quicksightOptional turns the error of an optional account-level read into
// the field's value: absent settings are null, refusals are classified.
func quicksightOptional(field *plugin.TValue[string], err error, permission string) (string, error) {
	if isQuicksightAbsent(err) {
		return quicksightStr(field, nil)
	}
	return "", quicksightError(err, permission)
}

func (a *mqlAwsQuicksight) accountID() *string {
	id := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
	return &id
}

func (a *mqlAwsQuicksight) qPersonalizationMode() (string, error) {
	svc, err := a.QuickSight()
	if err != nil {
		return "", err
	}
	if svc == nil {
		return quicksightStr(&a.QPersonalizationMode, nil)
	}
	out, err := svc.DescribeQPersonalizationConfiguration(context.Background(), &quicksight.DescribeQPersonalizationConfigurationInput{AwsAccountId: a.accountID()})
	if err != nil {
		return quicksightOptional(&a.QPersonalizationMode, err, "quicksight:DescribeQPersonalizationConfiguration")
	}
	return quicksightEnum(&a.QPersonalizationMode, out.PersonalizationMode)
}

func (a *mqlAwsQuicksight) qSearchStatus() (string, error) {
	svc, err := a.QuickSight()
	if err != nil {
		return "", err
	}
	if svc == nil {
		return quicksightStr(&a.QSearchStatus, nil)
	}
	out, err := svc.DescribeQuickSightQSearchConfiguration(context.Background(), &quicksight.DescribeQuickSightQSearchConfigurationInput{AwsAccountId: a.accountID()})
	if err != nil {
		return quicksightOptional(&a.QSearchStatus, err, "quicksight:DescribeQuickSightQSearchConfiguration")
	}
	return quicksightEnum(&a.QSearchStatus, out.QSearchStatus)
}

func (a *mqlAwsQuicksight) dashboardsQAStatus() (string, error) {
	svc, err := a.QuickSight()
	if err != nil {
		return "", err
	}
	if svc == nil {
		return quicksightStr(&a.DashboardsQAStatus, nil)
	}
	out, err := svc.DescribeDashboardsQAConfiguration(context.Background(), &quicksight.DescribeDashboardsQAConfigurationInput{AwsAccountId: a.accountID()})
	if err != nil {
		return quicksightOptional(&a.DashboardsQAStatus, err, "quicksight:DescribeDashboardsQAConfiguration")
	}
	return quicksightEnum(&a.DashboardsQAStatus, out.DashboardsQAStatus)
}

func (a *mqlAwsQuicksight) selfUpgradeStatus() (string, error) {
	settings, err := a.accountSettings()
	if err != nil {
		return "", err
	}
	svc, err := a.QuickSight()
	if err != nil {
		return "", err
	}
	if svc == nil || settings == nil {
		return quicksightStr(&a.SelfUpgradeStatus, nil)
	}
	namespace := convert.ToValue(settings.DefaultNamespace)
	if namespace == "" {
		namespace = "default"
	}
	out, err := svc.DescribeSelfUpgradeConfiguration(context.Background(), &quicksight.DescribeSelfUpgradeConfigurationInput{AwsAccountId: a.accountID(), Namespace: &namespace})
	if err != nil {
		return quicksightOptional(&a.SelfUpgradeStatus, err, "quicksight:DescribeSelfUpgradeConfiguration")
	}
	if out.SelfUpgradeConfiguration == nil {
		return quicksightStr(&a.SelfUpgradeStatus, nil)
	}
	return quicksightEnum(&a.SelfUpgradeStatus, out.SelfUpgradeConfiguration.SelfUpgradeStatus)
}

func (a *mqlAwsQuicksight) accountCustomPermissions() (*mqlAwsQuicksightCustomPermissionsProfile, error) {
	svc, err := a.QuickSight()
	if err != nil {
		return nil, err
	}
	if svc == nil {
		a.AccountCustomPermissions.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	accountID := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
	out, err := svc.DescribeAccountCustomPermission(context.Background(), &quicksight.DescribeAccountCustomPermissionInput{AwsAccountId: &accountID})
	if err != nil {
		if !isQuicksightAbsent(err) {
			return nil, quicksightError(err, "quicksight:DescribeAccountCustomPermission")
		}
		out = &quicksight.DescribeAccountCustomPermissionOutput{}
	}
	p, err := a.profileByName(convert.ToValue(out.CustomPermissionsName))
	if err != nil {
		return nil, err
	}
	if p == nil {
		a.AccountCustomPermissions.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

// profileByName resolves a custom permissions profile by name from the
// account's profile list, or returns nil.
func (a *mqlAwsQuicksight) profileByName(name string) (*mqlAwsQuicksightCustomPermissionsProfile, error) {
	if name == "" {
		return nil, nil
	}
	profiles := a.GetCustomPermissionsProfiles()
	if profiles.Error != nil {
		return nil, profiles.Error
	}
	for _, p := range profiles.Data {
		if pp := p.(*mqlAwsQuicksightCustomPermissionsProfile); pp.Name.Data == name {
			return pp, nil
		}
	}
	return nil, nil
}

func (a *mqlAwsQuicksight) customPermissionsProfiles() ([]any, error) {
	svc, err := a.QuickSight()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if svc == nil {
		return res, nil
	}
	accountID := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
	paginator := quicksight.NewListCustomPermissionsPaginator(svc, &quicksight.ListCustomPermissionsInput{AwsAccountId: &accountID})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if isQuicksightAbsent(err) {
				return res, nil
			}
			return nil, quicksightError(err, "quicksight:ListCustomPermissions")
		}
		for _, p := range page.CustomPermissionsList {
			var effects map[string]any
			if p.Governance != nil {
				effects = map[string]any{}
				for k, v := range p.Governance.DefaultCategoryEffects {
					effects[k] = string(v)
				}
			}
			r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightCustomPermissionsProfile, map[string]*llx.RawData{
				"__id":                   llx.StringDataPtr(p.Arn),
				"arn":                    llx.StringDataPtr(p.Arn),
				"name":                   llx.StringDataPtr(p.CustomPermissionsName),
				"deniedCapabilities":     llx.ArrayData(stringsToArrayData(quicksightDeniedCapabilities(p.Capabilities)), types.String),
				"defaultCategoryEffects": llx.MapData(effects, types.String),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

// quicksightDeniedCapabilities names every capability a profile sets to DENY.
// Capabilities is a struct with one CapabilityState field per capability, and
// new capabilities arrive with every SDK release, so the fields are read by
// reflection instead of by name.
func quicksightDeniedCapabilities(c *qstypes.Capabilities) []string {
	res := []string{}
	if c == nil {
		return res
	}
	v := reflect.ValueOf(*c)
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := v.Field(i)
		if !t.Field(i).IsExported() || f.Type() != reflect.TypeOf(qstypes.CapabilityState("")) {
			continue
		}
		if qstypes.CapabilityState(f.String()) == qstypes.CapabilityStateDeny {
			res = append(res, t.Field(i).Name)
		}
	}
	slices.Sort(res)
	return res
}

// --- Namespaces, users, groups ---

type mqlAwsQuicksightNamespaceInternal struct {
	usersCache  quicksightMemo[[]any]
	groupsCache quicksightMemo[[]any]
}

func (a *mqlAwsQuicksightNamespace) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsQuicksight) namespaces() ([]any, error) {
	acct, err := a.quicksightAccountInfo()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if !acct.subscribed {
		return res, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	list, err := quicksightListNamespaces(conn, acct.identityRegion)
	if err != nil {
		return nil, quicksightError(err, "quicksight:ListNamespaces")
	}
	for _, ns := range list {
		region := convert.ToValue(ns.CapacityRegion)
		if !quicksightValidRegion(region) {
			region = acct.identityRegion
		}
		var errType, errMsg *string
		if ns.NamespaceError != nil {
			t := string(ns.NamespaceError.Type)
			errType = &t
			errMsg = ns.NamespaceError.Message
		}
		r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightNamespace, map[string]*llx.RawData{
			"__id":                         llx.StringDataPtr(ns.Arn),
			"arn":                          llx.StringDataPtr(ns.Arn),
			"name":                         llx.StringDataPtr(ns.Name),
			"region":                       llx.StringData(region),
			"creationStatus":               llx.StringData(string(ns.CreationStatus)),
			"identityStore":                llx.StringData(string(ns.IdentityStore)),
			"identityCenterApplicationArn": llx.StringDataPtr(ns.IamIdentityCenterApplicationArn),
			"identityCenterInstanceArn":    llx.StringDataPtr(ns.IamIdentityCenterInstanceArn),
			"errorType":                    llx.StringDataPtr(errType),
			"errorMessage":                 llx.StringDataPtr(errMsg),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// QuickSight returns a client in the namespace's region and the account ID.
func (a *mqlAwsQuicksightNamespace) QuickSight() (*quicksight.Client, *string) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return conn.QuickSight(a.Region.Data), &accountID
}

func (a *mqlAwsQuicksightNamespace) users() ([]any, error) {
	return a.listUsers()
}

func (a *mqlAwsQuicksightNamespace) listUsers() ([]any, error) {
	return a.usersCache.get(func() ([]any, error) {
		svc, accountID := a.QuickSight()
		name := a.Name.Data
		res := []any{}
		paginator := quicksight.NewListUsersPaginator(svc, &quicksight.ListUsersInput{AwsAccountId: accountID, Namespace: &name})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, quicksightError(err, "quicksight:ListUsers")
			}
			for _, u := range page.UserList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightUser, map[string]*llx.RawData{
					"__id":                                llx.StringDataPtr(u.Arn),
					"arn":                                 llx.StringDataPtr(u.Arn),
					"userName":                            llx.StringDataPtr(u.UserName),
					"email":                               llx.StringDataPtr(nonEmptyPtr(u.Email)),
					"principalId":                         llx.StringDataPtr(u.PrincipalId),
					"role":                                llx.StringData(string(u.Role)),
					"identityType":                        llx.StringData(string(u.IdentityType)),
					"active":                              llx.BoolData(u.Active),
					"externalLoginFederationProviderType": llx.StringDataPtr(u.ExternalLoginFederationProviderType),
					"externalLoginFederationProviderUrl":  llx.StringDataPtr(u.ExternalLoginFederationProviderUrl),
				})
				if err != nil {
					return nil, err
				}
				user := r.(*mqlAwsQuicksightUser)
				user.namespace = a
				user.customPermissionsName = convert.ToValue(u.CustomPermissionsName)
				res = append(res, user)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsQuicksightNamespace) groups() ([]any, error) {
	return a.listGroups()
}

func (a *mqlAwsQuicksightNamespace) listGroups() ([]any, error) {
	return a.groupsCache.get(func() ([]any, error) {
		svc, accountID := a.QuickSight()
		name := a.Name.Data
		res := []any{}
		paginator := quicksight.NewListGroupsPaginator(svc, &quicksight.ListGroupsInput{AwsAccountId: accountID, Namespace: &name})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, quicksightError(err, "quicksight:ListGroups")
			}
			for _, g := range page.GroupList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightGroup, map[string]*llx.RawData{
					"__id":        llx.StringDataPtr(g.Arn),
					"arn":         llx.StringDataPtr(g.Arn),
					"name":        llx.StringDataPtr(g.GroupName),
					"description": llx.StringDataPtr(g.Description),
					"principalId": llx.StringDataPtr(g.PrincipalId),
				})
				if err != nil {
					return nil, err
				}
				group := r.(*mqlAwsQuicksightGroup)
				group.namespace = a
				res = append(res, group)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsQuicksightNamespace) userBy(match func(*mqlAwsQuicksightUser) bool) (*mqlAwsQuicksightUser, error) {
	users, err := a.listUsers()
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if uu := u.(*mqlAwsQuicksightUser); match(uu) {
			return uu, nil
		}
	}
	return nil, nil
}

func (a *mqlAwsQuicksightNamespace) groupBy(match func(*mqlAwsQuicksightGroup) bool) (*mqlAwsQuicksightGroup, error) {
	groups, err := a.listGroups()
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if gg := g.(*mqlAwsQuicksightGroup); match(gg) {
			return gg, nil
		}
	}
	return nil, nil
}

func (a *mqlAwsQuicksightNamespace) groupsByName(names []string) ([]any, error) {
	res := []any{}
	for _, n := range names {
		g, err := a.groupBy(func(g *mqlAwsQuicksightGroup) bool { return g.Name.Data == n })
		if err != nil {
			return nil, err
		}
		if g != nil {
			res = append(res, g)
		}
	}
	return res, nil
}

func (a *mqlAwsQuicksightNamespace) usersByName(names []string) ([]any, error) {
	res := []any{}
	for _, n := range names {
		u, err := a.userBy(func(u *mqlAwsQuicksightUser) bool { return u.UserName.Data == n })
		if err != nil {
			return nil, err
		}
		if u != nil {
			res = append(res, u)
		}
	}
	return res, nil
}

func (a *mqlAwsQuicksightNamespace) defaultQBusinessApplicationId() (string, error) {
	svc, accountID := a.QuickSight()
	name := a.Name.Data
	out, err := svc.DescribeDefaultQBusinessApplication(context.Background(), &quicksight.DescribeDefaultQBusinessApplicationInput{AwsAccountId: accountID, Namespace: &name})
	if err != nil {
		if isQuicksightAbsent(err) {
			return quicksightStr(&a.DefaultQBusinessApplicationId, nil)
		}
		return "", quicksightError(err, "quicksight:DescribeDefaultQBusinessApplication")
	}
	return quicksightStr(&a.DefaultQBusinessApplicationId, out.ApplicationId)
}

// quicksightRoles are the roles a namespace can grant to groups.
var quicksightRoles = []qstypes.Role{
	qstypes.RoleAdmin, qstypes.RoleAuthor, qstypes.RoleReader,
	qstypes.RoleAdminPro, qstypes.RoleAuthorPro, qstypes.RoleReaderPro,
}

type mqlAwsQuicksightNamespaceRoleInternal struct {
	namespace *mqlAwsQuicksightNamespace
}

func (a *mqlAwsQuicksightNamespace) roles() ([]any, error) {
	res := []any{}
	for _, role := range quicksightRoles {
		r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightNamespaceRole, map[string]*llx.RawData{
			"__id": llx.StringData(a.Arn.Data + "/role/" + string(role)),
			"name": llx.StringData(string(role)),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAwsQuicksightNamespaceRole).namespace = a
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsQuicksightNamespaceRole) groups() ([]any, error) {
	ns := a.namespace
	svc, accountID := ns.QuickSight()
	name := ns.Name.Data
	names := []string{}
	paginator := quicksight.NewListRoleMembershipsPaginator(svc, &quicksight.ListRoleMembershipsInput{
		AwsAccountId: accountID, Namespace: &name, Role: qstypes.Role(a.Name.Data),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if isQuicksightAbsent(err) {
				break
			}
			return nil, quicksightError(err, "quicksight:ListRoleMemberships")
		}
		names = append(names, page.MembersList...)
	}
	return ns.groupsByName(names)
}

func (a *mqlAwsQuicksightNamespaceRole) customPermissions() (*mqlAwsQuicksightCustomPermissionsProfile, error) {
	ns := a.namespace
	svc, accountID := ns.QuickSight()
	name := ns.Name.Data
	out, err := svc.DescribeRoleCustomPermission(context.Background(), &quicksight.DescribeRoleCustomPermissionInput{
		AwsAccountId: accountID, Namespace: &name, Role: qstypes.Role(a.Name.Data),
	})
	if err != nil {
		if !isQuicksightAbsent(err) {
			return nil, quicksightError(err, "quicksight:DescribeRoleCustomPermission")
		}
		out = &quicksight.DescribeRoleCustomPermissionOutput{}
	}
	root, err := quicksightRoot(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	p, err := root.profileByName(convert.ToValue(out.CustomPermissionsName))
	if err != nil {
		return nil, err
	}
	if p == nil {
		a.CustomPermissions.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

type mqlAwsQuicksightUserInternal struct {
	namespace             *mqlAwsQuicksightNamespace
	customPermissionsName string
}

func (a *mqlAwsQuicksightUser) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsQuicksightUser) customPermissions() (*mqlAwsQuicksightCustomPermissionsProfile, error) {
	root, err := quicksightRoot(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	p, err := root.profileByName(a.customPermissionsName)
	if err != nil {
		return nil, err
	}
	if p == nil {
		a.CustomPermissions.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (a *mqlAwsQuicksightUser) groups() ([]any, error) {
	ns := a.namespace
	if ns == nil {
		return []any{}, nil
	}
	svc, accountID := ns.QuickSight()
	name := ns.Name.Data
	userName := a.UserName.Data
	arns := []string{}
	paginator := quicksight.NewListUserGroupsPaginator(svc, &quicksight.ListUserGroupsInput{
		AwsAccountId: accountID, Namespace: &name, UserName: &userName,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, quicksightError(err, "quicksight:ListUserGroups")
		}
		for _, g := range page.GroupList {
			arns = append(arns, convert.ToValue(g.Arn))
		}
	}
	res := []any{}
	for _, arn := range arns {
		g, err := ns.groupBy(func(g *mqlAwsQuicksightGroup) bool { return g.Arn.Data == arn })
		if err != nil {
			return nil, err
		}
		if g != nil {
			res = append(res, g)
		}
	}
	return res, nil
}

type mqlAwsQuicksightGroupInternal struct {
	namespace *mqlAwsQuicksightNamespace
}

func (a *mqlAwsQuicksightGroup) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsQuicksightGroup) members() ([]any, error) {
	ns := a.namespace
	if ns == nil {
		return []any{}, nil
	}
	svc, accountID := ns.QuickSight()
	name := ns.Name.Data
	groupName := a.Name.Data
	arns := []string{}
	paginator := quicksight.NewListGroupMembershipsPaginator(svc, &quicksight.ListGroupMembershipsInput{
		AwsAccountId: accountID, Namespace: &name, GroupName: &groupName,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, quicksightError(err, "quicksight:ListGroupMemberships")
		}
		for _, m := range page.GroupMemberList {
			arns = append(arns, convert.ToValue(m.Arn))
		}
	}
	res := []any{}
	for _, arn := range arns {
		u, err := ns.userBy(func(u *mqlAwsQuicksightUser) bool { return u.Arn.Data == arn })
		if err != nil {
			return nil, err
		}
		if u != nil {
			res = append(res, u)
		}
	}
	return res, nil
}

// --- IAM policy assignments ---

type mqlAwsQuicksightIamPolicyAssignmentInternal struct {
	namespace  *mqlAwsQuicksightNamespace
	policyArn  string
	identities map[string][]string
}

func (a *mqlAwsQuicksightIamPolicyAssignment) id() (string, error) {
	return a.namespace.Arn.Data + "/iamPolicyAssignment/" + a.Name.Data, nil
}

func (a *mqlAwsQuicksightNamespace) iamPolicyAssignments() ([]any, error) {
	svc, accountID := a.QuickSight()
	name := a.Name.Data
	names := []string{}
	paginator := quicksight.NewListIAMPolicyAssignmentsPaginator(svc, &quicksight.ListIAMPolicyAssignmentsInput{AwsAccountId: accountID, Namespace: &name})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if isQuicksightAbsent(err) {
				break
			}
			return nil, quicksightError(err, "quicksight:ListIAMPolicyAssignments")
		}
		for _, s := range page.IAMPolicyAssignments {
			if n := convert.ToValue(s.AssignmentName); n != "" {
				names = append(names, n)
			}
		}
	}
	res := []any{}
	for _, assignment := range names {
		out, err := svc.DescribeIAMPolicyAssignment(context.Background(), &quicksight.DescribeIAMPolicyAssignmentInput{
			AwsAccountId: accountID, Namespace: &name, AssignmentName: &assignment,
		})
		if err != nil {
			if isQuicksightAbsent(err) {
				continue
			}
			return nil, quicksightError(err, "quicksight:DescribeIAMPolicyAssignment")
		}
		p := out.IAMPolicyAssignment
		if p == nil {
			continue
		}
		r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightIamPolicyAssignment, map[string]*llx.RawData{
			"__id":   llx.StringData(a.Arn.Data + "/iamPolicyAssignment/" + assignment),
			"id":     llx.StringDataPtr(p.AssignmentId),
			"name":   llx.StringData(assignment),
			"status": llx.StringData(string(p.AssignmentStatus)),
		})
		if err != nil {
			return nil, err
		}
		pa := r.(*mqlAwsQuicksightIamPolicyAssignment)
		pa.namespace = a
		pa.policyArn = convert.ToValue(p.PolicyArn)
		pa.identities = p.Identities
		res = append(res, pa)
	}
	return res, nil
}

func (a *mqlAwsQuicksightIamPolicyAssignment) policy() (*mqlAwsIamPolicy, error) {
	if !quicksightPolicyArnResolvable(a.policyArn, a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()) {
		a.Policy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, ResourceAwsIamPolicy, map[string]*llx.RawData{
		"arn": llx.StringData(a.policyArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamPolicy), nil
}

// quicksightAssignmentIdentities returns the user and group names of an IAM
// policy assignment's identities map. The API documents the keys as user and
// group; plural and capitalized spellings are accepted too.
func quicksightAssignmentIdentities(identities map[string][]string) (users []string, groups []string) {
	users, groups = []string{}, []string{}
	for k, v := range identities {
		switch strings.ToLower(k) {
		case "user", "users":
			users = append(users, v...)
		case "group", "groups":
			groups = append(groups, v...)
		}
	}
	slices.Sort(users)
	slices.Sort(groups)
	return users, groups
}

func (a *mqlAwsQuicksightIamPolicyAssignment) users() ([]any, error) {
	users, _ := quicksightAssignmentIdentities(a.identities)
	return a.namespace.usersByName(users)
}

func (a *mqlAwsQuicksightIamPolicyAssignment) groups() ([]any, error) {
	_, groups := quicksightAssignmentIdentities(a.identities)
	return a.namespace.groupsByName(groups)
}

func (a *mqlAwsQuicksightCustomPermissionsProfile) id() (string, error) {
	return a.Arn.Data, nil
}

// --- Tags and permissions ---

func quicksightTags(runtime *plugin.Runtime, region, arn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.QuickSight(region).ListTagsForResource(context.Background(), &quicksight.ListTagsForResourceInput{ResourceArn: &arn})
	if err != nil {
		return nil, quicksightError(err, "quicksight:ListTagsForResource")
	}
	res := map[string]any{}
	for _, t := range out.Tags {
		if t.Key != nil {
			res[*t.Key] = convert.ToValue(t.Value)
		}
	}
	return res, nil
}

// quicksightPrincipalType returns the kind of principal an ARN names (user,
// group, namespace, ...) and, for users and groups, its namespace.
// arn:aws:quicksight:us-east-1:111122223333:user/default/alice is a user in
// the default namespace.
func quicksightPrincipalType(principal string) (kind string, namespace string) {
	parts := strings.SplitN(principal, ":", 6)
	if len(parts) < 6 {
		return "", ""
	}
	if parts[0] != "arn" {
		return "", ""
	}
	if parts[2] != "quicksight" {
		if parts[2] == "iam" && strings.HasSuffix(parts[5], "root") {
			return "account", ""
		}
		return parts[2], ""
	}
	segments := strings.Split(parts[5], "/")
	kind = segments[0]
	if (kind == "user" || kind == "group") && len(segments) >= 3 {
		namespace = segments[1]
	}
	return kind, namespace
}

type mqlAwsQuicksightPermissionInternal struct {
	namespace string
}

func newQuicksightPermissions(runtime *plugin.Runtime, resourceArn string, perms []qstypes.ResourcePermission) ([]any, error) {
	res := []any{}
	for _, p := range perms {
		principal := convert.ToValue(p.Principal)
		kind, namespace := quicksightPrincipalType(principal)
		r, err := CreateResource(runtime, ResourceAwsQuicksightPermission, map[string]*llx.RawData{
			"__id":          llx.StringData(resourceArn + "/permission/" + principal),
			"principal":     llx.StringData(principal),
			"principalType": llx.StringData(kind),
			"actions":       llx.ArrayData(stringsToArrayData(p.Actions), types.String),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAwsQuicksightPermission).namespace = namespace
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsQuicksightPermission) principalNamespace() (*mqlAwsQuicksightNamespace, error) {
	return quicksightNamespaceByName(a.MqlRuntime, a.namespace)
}

func quicksightNamespaceByName(runtime *plugin.Runtime, name string) (*mqlAwsQuicksightNamespace, error) {
	if name == "" {
		return nil, nil
	}
	root, err := quicksightRoot(runtime)
	if err != nil {
		return nil, err
	}
	namespaces := root.GetNamespaces()
	if namespaces.Error != nil {
		return nil, namespaces.Error
	}
	for _, n := range namespaces.Data {
		if ns := n.(*mqlAwsQuicksightNamespace); ns.Name.Data == name {
			return ns, nil
		}
	}
	return nil, nil
}

func (a *mqlAwsQuicksightPermission) user() (*mqlAwsQuicksightUser, error) {
	var u *mqlAwsQuicksightUser
	if a.PrincipalType.Data == "user" {
		ns, err := a.principalNamespace()
		if err != nil {
			return nil, err
		}
		if ns != nil {
			u, err = ns.userBy(func(u *mqlAwsQuicksightUser) bool { return u.Arn.Data == a.Principal.Data })
			if err != nil {
				return nil, err
			}
		}
	}
	if u == nil {
		a.User.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

func (a *mqlAwsQuicksightPermission) group() (*mqlAwsQuicksightGroup, error) {
	var g *mqlAwsQuicksightGroup
	if a.PrincipalType.Data == "group" {
		ns, err := a.principalNamespace()
		if err != nil {
			return nil, err
		}
		if ns != nil {
			g, err = ns.groupBy(func(g *mqlAwsQuicksightGroup) bool { return g.Arn.Data == a.Principal.Data })
			if err != nil {
				return nil, err
			}
		}
	}
	if g == nil {
		a.Group.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return g, nil
}

// --- VPC connections ---

type mqlAwsQuicksightVpcConnectionInternal struct {
	vpcId            string
	securityGroupIds []string
	subnetIds        []string
	eniIds           []string
	roleArn          string
}

func (a *mqlAwsQuicksightVpcConnection) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsQuicksight) vpcConnections() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("VPC connections", func(region string) ([]any, error) {
		res := []any{}
		paginator := quicksight.NewListVPCConnectionsPaginator(conn.QuickSight(region), &quicksight.ListVPCConnectionsInput{AwsAccountId: &accountID})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, v := range page.VPCConnectionSummaries {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightVpcConnection, map[string]*llx.RawData{
					"__id":               llx.StringDataPtr(v.Arn),
					"arn":                llx.StringDataPtr(v.Arn),
					"id":                 llx.StringDataPtr(v.VPCConnectionId),
					"name":               llx.StringDataPtr(v.Name),
					"region":             llx.StringData(region),
					"status":             llx.StringData(string(v.Status)),
					"availabilityStatus": llx.StringData(string(v.AvailabilityStatus)),
					"dnsResolvers":       llx.ArrayData(stringsToArrayData(v.DnsResolvers), types.String),
					"createdAt":          llx.TimeDataPtr(v.CreatedTime),
					"updatedAt":          llx.TimeDataPtr(v.LastUpdatedTime),
				})
				if err != nil {
					return nil, err
				}
				vc := r.(*mqlAwsQuicksightVpcConnection)
				vc.vpcId = convert.ToValue(v.VPCId)
				vc.securityGroupIds = v.SecurityGroupIds
				vc.roleArn = convert.ToValue(v.RoleArn)
				vc.subnetIds, vc.eniIds = quicksightNetworkInterfaceIds(v.NetworkInterfaces)
				res = append(res, vc)
			}
		}
		return res, nil
	})
}

// quicksightNetworkInterfaceIds returns the distinct subnet IDs and the
// network interface IDs of a VPC connection's interfaces, in order.
func quicksightNetworkInterfaceIds(nis []qstypes.NetworkInterface) (subnets []string, enis []string) {
	subnets, enis = []string{}, []string{}
	for _, ni := range nis {
		if s := convert.ToValue(ni.SubnetId); s != "" && !slices.Contains(subnets, s) {
			subnets = append(subnets, s)
		}
		if e := convert.ToValue(ni.NetworkInterfaceId); e != "" {
			enis = append(enis, e)
		}
	}
	return subnets, enis
}

func (a *mqlAwsQuicksightVpcConnection) vpc() (*mqlAwsVpc, error) {
	if a.vpcId == "" {
		a.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res, err := NewResource(a.MqlRuntime, ResourceAwsVpc, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(vpcArnPattern, a.Region.Data, conn.AccountId(), a.vpcId)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsVpc), nil
}

func (a *mqlAwsQuicksightVpcConnection) securityGroups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, id := range a.securityGroupIds {
		sg, err := NewResource(a.MqlRuntime, ResourceAwsEc2Securitygroup, map[string]*llx.RawData{
			"arn": llx.StringData(fmt.Sprintf(securityGroupArnPattern, a.Region.Data, conn.AccountId(), id)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, sg)
	}
	return res, nil
}

func (a *mqlAwsQuicksightVpcConnection) subnets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, id := range a.subnetIds {
		s, err := NewResource(a.MqlRuntime, ResourceAwsVpcSubnet, map[string]*llx.RawData{
			"arn": llx.StringData(fmt.Sprintf(subnetArnPattern, a.Region.Data, conn.AccountId(), id)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, s)
	}
	return res, nil
}

func (a *mqlAwsQuicksightVpcConnection) networkInterfaces() ([]any, error) {
	res := []any{}
	for _, id := range a.eniIds {
		ni, err := NewResource(a.MqlRuntime, ResourceAwsEc2Networkinterface, map[string]*llx.RawData{
			"id":     llx.StringData(id),
			"region": llx.StringData(a.Region.Data),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, ni)
	}
	return res, nil
}

func (a *mqlAwsQuicksightVpcConnection) iamRole() (*mqlAwsIamRole, error) {
	return quicksightIamRole(a.MqlRuntime, a.roleArn, &a.IamRole)
}

// quicksightOwnArn reports whether an ARN names a resource in the scanned
// account. Roles and secrets in other accounts are not looked up, since the
// lookups would read a same-named resource of the scanned account instead.
func quicksightOwnArn(arnStr, accountID string) bool {
	parsed, err := arn.Parse(arnStr)
	return err == nil && parsed.AccountID == accountID
}

// quicksightOwnRegionalArn reports whether an ARN names a regional resource
// in the scanned account and a well-formed region.
func quicksightOwnRegionalArn(arnStr, accountID string) bool {
	parsed, err := arn.Parse(arnStr)
	return err == nil && parsed.AccountID == accountID && quicksightValidRegion(parsed.Region)
}

// quicksightPolicyArnResolvable reports whether an IAM policy ARN is a
// customer-managed policy of the scanned account or an AWS managed policy.
func quicksightPolicyArnResolvable(arnStr, accountID string) bool {
	parsed, err := arn.Parse(arnStr)
	return err == nil && parsed.Service == "iam" && (parsed.AccountID == accountID || parsed.AccountID == "aws")
}

func quicksightIamRole(runtime *plugin.Runtime, roleArn string, field *plugin.TValue[*mqlAwsIamRole]) (*mqlAwsIamRole, error) {
	if !quicksightOwnArn(roleArn, runtime.Connection.(*connection.AwsConnection).AccountId()) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsIamRole, map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsQuicksightVpcConnection) tags() (map[string]any, error) {
	return quicksightTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Data sources ---

type mqlAwsQuicksightDataSourceInternal struct {
	refs             quicksightDataSourceRefs
	secretArn        string
	vpcConnectionArn string
}

func (a *mqlAwsQuicksightDataSource) id() (string, error) {
	return a.Arn.Data, nil
}

// quicksightDataSourceRefs are the AWS resources a data source's parameters
// name, plus where it connects.
type quicksightDataSourceRefs struct {
	host                       *string
	port                       *int64
	database                   *string
	identityPropagationEnabled *bool
	rdsInstanceId              string
	redshiftClusterId          string
	athenaWorkgroup            string
	s3Bucket                   string
	roleArn                    string
}

// quicksightDataSourceParams returns the member value of the parameters union,
// or nil when the union is empty or of an unknown member.
func quicksightDataSourceParams(p qstypes.DataSourceParameters) any {
	if p == nil {
		return nil
	}
	v := reflect.ValueOf(p)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	f := v.FieldByName("Value")
	if !f.IsValid() {
		return nil
	}
	return f.Interface()
}

// quicksightParseDataSourceRefs reads host, port, database, and the
// identity-propagation flag from whichever engine's parameters a data source
// carries, and the references to AWS resources from the AWS engines'.
// Engines spell the endpoint fields the same way (Host, Port, Database), so
// they are read by name; Port is int32 for some engines and *int32 for others.
func quicksightParseDataSourceRefs(p qstypes.DataSourceParameters) quicksightDataSourceRefs {
	refs := quicksightDataSourceRefs{}
	val := quicksightDataSourceParams(p)
	if val == nil {
		return refs
	}
	v := reflect.ValueOf(val)
	if v.Kind() == reflect.Struct {
		if f := v.FieldByName("Host"); f.IsValid() && f.Kind() == reflect.Pointer && !f.IsNil() {
			s := f.Elem().String()
			refs.host = &s
		}
		if f := v.FieldByName("Database"); f.IsValid() && f.Kind() == reflect.Pointer && !f.IsNil() {
			s := f.Elem().String()
			refs.database = &s
		}
		if f := v.FieldByName("Port"); f.IsValid() {
			switch {
			case f.Kind() == reflect.Pointer && !f.IsNil():
				n := f.Elem().Int()
				refs.port = &n
			case f.Kind() == reflect.Int32 && f.Int() != 0:
				n := f.Int()
				refs.port = &n
			}
		}
		if f := v.FieldByName("IdentityCenterConfiguration"); f.IsValid() && f.Kind() == reflect.Pointer && !f.IsNil() {
			if cfg, ok := f.Interface().(*qstypes.IdentityCenterConfiguration); ok && cfg.EnableIdentityPropagation != nil {
				b := *cfg.EnableIdentityPropagation
				refs.identityPropagationEnabled = &b
			}
		}
	}
	switch m := val.(type) {
	case qstypes.RdsParameters:
		refs.rdsInstanceId = convert.ToValue(m.InstanceId)
	case qstypes.RedshiftParameters:
		refs.redshiftClusterId = convert.ToValue(m.ClusterId)
		if m.IAMParameters != nil {
			refs.roleArn = convert.ToValue(m.IAMParameters.RoleArn)
		}
	case qstypes.AthenaParameters:
		refs.athenaWorkgroup = convert.ToValue(m.WorkGroup)
		refs.roleArn = convert.ToValue(m.RoleArn)
	case qstypes.S3Parameters:
		if m.ManifestFileLocation != nil {
			refs.s3Bucket = convert.ToValue(m.ManifestFileLocation.Bucket)
		}
		refs.roleArn = convert.ToValue(m.RoleArn)
	case qstypes.S3TablesParameters:
		refs.roleArn = quicksightStringField(m, "RoleArn")
	}
	return refs
}

func quicksightStringField(v any, name string) string {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Struct {
		return ""
	}
	f := rv.FieldByName(name)
	if f.IsValid() && f.Kind() == reflect.Pointer && !f.IsNil() && f.Elem().Kind() == reflect.String {
		return f.Elem().String()
	}
	return ""
}

func (a *mqlAwsQuicksight) dataSources() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("data sources", func(region string) ([]any, error) {
		res := []any{}
		paginator := quicksight.NewListDataSourcesPaginator(conn.QuickSight(region), &quicksight.ListDataSourcesInput{AwsAccountId: &accountID})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, ds := range page.DataSources {
				r, err := newMqlAwsQuicksightDataSource(a.MqlRuntime, region, ds)
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func newMqlAwsQuicksightDataSource(runtime *plugin.Runtime, region string, ds qstypes.DataSource) (*mqlAwsQuicksightDataSource, error) {
	refs := quicksightParseDataSourceRefs(ds.DataSourceParameters)
	params, err := convert.JsonToDict(quicksightDataSourceParams(ds.DataSourceParameters))
	if err != nil {
		return nil, err
	}
	var errType, errMsg *string
	if ds.ErrorInfo != nil {
		t := string(ds.ErrorInfo.Type)
		errType = &t
		errMsg = ds.ErrorInfo.Message
	}
	sslDisabled := llx.NilData
	if ds.SslProperties != nil {
		sslDisabled = llx.BoolData(ds.SslProperties.DisableSsl)
	}
	identityPropagation := llx.NilData
	if refs.identityPropagationEnabled != nil {
		identityPropagation = llx.BoolData(*refs.identityPropagationEnabled)
	}
	port := llx.NilData
	if refs.port != nil {
		port = llx.IntData(*refs.port)
	}
	r, err := CreateResource(runtime, ResourceAwsQuicksightDataSource, map[string]*llx.RawData{
		"__id":                       llx.StringDataPtr(ds.Arn),
		"arn":                        llx.StringDataPtr(ds.Arn),
		"id":                         llx.StringDataPtr(ds.DataSourceId),
		"name":                       llx.StringDataPtr(ds.Name),
		"region":                     llx.StringData(region),
		"type":                       llx.StringData(string(ds.Type)),
		"status":                     llx.StringData(string(ds.Status)),
		"credentialStatus":           llx.StringData(string(ds.CredentialStatus)),
		"parameters":                 llx.DictData(params),
		"host":                       llx.StringDataPtr(refs.host),
		"port":                       port,
		"database":                   llx.StringDataPtr(refs.database),
		"sslDisabled":                sslDisabled,
		"identityPropagationEnabled": identityPropagation,
		"errorType":                  llx.StringDataPtr(errType),
		"errorMessage":               llx.StringDataPtr(errMsg),
		"createdAt":                  llx.TimeDataPtr(ds.CreatedTime),
		"updatedAt":                  llx.TimeDataPtr(ds.LastUpdatedTime),
		"lastCredentialVerifiedAt":   llx.TimeDataPtr(ds.LastCredentialVerifiedAt),
	})
	if err != nil {
		return nil, err
	}
	mqlDs := r.(*mqlAwsQuicksightDataSource)
	mqlDs.refs = refs
	mqlDs.secretArn = convert.ToValue(ds.SecretArn)
	if ds.VpcConnectionProperties != nil {
		mqlDs.vpcConnectionArn = convert.ToValue(ds.VpcConnectionProperties.VpcConnectionArn)
	}
	return mqlDs, nil
}

func (a *mqlAwsQuicksightDataSource) vpcConnection() (*mqlAwsQuicksightVpcConnection, error) {
	if a.vpcConnectionArn != "" {
		root, err := quicksightRoot(a.MqlRuntime)
		if err != nil {
			return nil, err
		}
		conns := root.GetVpcConnections()
		if conns.Error != nil {
			return nil, conns.Error
		}
		for _, c := range conns.Data {
			if vc := c.(*mqlAwsQuicksightVpcConnection); vc.Arn.Data == a.vpcConnectionArn {
				return vc, nil
			}
		}
	}
	a.VpcConnection.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsQuicksightDataSource) secret() (*mqlAwsSecretsmanagerSecret, error) {
	if !quicksightOwnArn(a.secretArn, a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()) {
		a.Secret.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsSecretsmanagerSecret, map[string]*llx.RawData{"arn": llx.StringData(a.secretArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSecretsmanagerSecret), nil
}

func (a *mqlAwsQuicksightDataSource) iamRole() (*mqlAwsIamRole, error) {
	return quicksightIamRole(a.MqlRuntime, a.refs.roleArn, &a.IamRole)
}

func (a *mqlAwsQuicksightDataSource) rdsInstance() (*mqlAwsRdsDbinstance, error) {
	if a.refs.rdsInstanceId == "" {
		a.RdsInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res, err := NewResource(a.MqlRuntime, ResourceAwsRdsDbinstance, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(rdsInstanceArnPattern, a.Region.Data, conn.AccountId(), a.refs.rdsInstanceId)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsRdsDbinstance), nil
}

func (a *mqlAwsQuicksightDataSource) redshiftCluster() (*mqlAwsRedshiftCluster, error) {
	if a.refs.redshiftClusterId == "" {
		a.RedshiftCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res, err := NewResource(a.MqlRuntime, ResourceAwsRedshiftCluster, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(redshiftClusterArnPattern, a.Region.Data, conn.AccountId(), a.refs.redshiftClusterId)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsRedshiftCluster), nil
}

func (a *mqlAwsQuicksightDataSource) athenaWorkgroup() (*mqlAwsAthenaWorkgroup, error) {
	if a.refs.athenaWorkgroup == "" {
		a.AthenaWorkgroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res, err := NewResource(a.MqlRuntime, ResourceAwsAthenaWorkgroup, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf("arn:aws:athena:%s:%s:workgroup/%s", a.Region.Data, conn.AccountId(), a.refs.athenaWorkgroup)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsAthenaWorkgroup), nil
}

func (a *mqlAwsQuicksightDataSource) s3Bucket() (*mqlAwsS3Bucket, error) {
	if a.refs.s3Bucket == "" {
		a.S3Bucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, map[string]*llx.RawData{"name": llx.StringData(a.refs.s3Bucket)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

func (a *mqlAwsQuicksightDataSource) permissions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	id := a.Id.Data
	out, err := conn.QuickSight(a.Region.Data).DescribeDataSourcePermissions(context.Background(), &quicksight.DescribeDataSourcePermissionsInput{
		AwsAccountId: &accountID, DataSourceId: &id,
	})
	if err != nil {
		return nil, quicksightError(err, "quicksight:DescribeDataSourcePermissions")
	}
	return newQuicksightPermissions(a.MqlRuntime, a.Arn.Data, out.Permissions)
}

func (a *mqlAwsQuicksightDataSource) tags() (map[string]any, error) {
	return quicksightTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Datasets, analyses, dashboards, topics ---

// quicksightByArn returns the resources of list whose ARNs are in arns, in the
// order of arns. ARNs not in list are skipped: they name resources in other
// regions the scan does not cover, or resources deleted since.
func quicksightByArn(list []any, arns []string, arnOf func(any) string) []any {
	byArn := make(map[string]any, len(list))
	for _, r := range list {
		byArn[arnOf(r)] = r
	}
	res := []any{}
	seen := map[string]bool{}
	for _, a := range arns {
		if r, ok := byArn[a]; ok && !seen[a] {
			seen[a] = true
			res = append(res, r)
		}
	}
	return res
}

func quicksightDataSetsByArn(runtime *plugin.Runtime, arns []string) ([]any, error) {
	if len(arns) == 0 {
		return []any{}, nil
	}
	root, err := quicksightRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetDataSets()
	if list.Error != nil {
		return nil, list.Error
	}
	return quicksightByArn(list.Data, arns, func(r any) string { return r.(*mqlAwsQuicksightDataSet).Arn.Data }), nil
}

func quicksightTopicsByArn(runtime *plugin.Runtime, arns []string) ([]any, error) {
	if len(arns) == 0 {
		return []any{}, nil
	}
	root, err := quicksightRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetTopics()
	if list.Error != nil {
		return nil, list.Error
	}
	return quicksightByArn(list.Data, arns, func(r any) string { return r.(*mqlAwsQuicksightTopic).Arn.Data }), nil
}

func quicksightDataSourcesByArn(runtime *plugin.Runtime, arns []string) ([]any, error) {
	if len(arns) == 0 {
		return []any{}, nil
	}
	root, err := quicksightRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetDataSources()
	if list.Error != nil {
		return nil, list.Error
	}
	return quicksightByArn(list.Data, arns, func(r any) string { return r.(*mqlAwsQuicksightDataSource).Arn.Data }), nil
}

// isQuicksightUnsupported reports the InvalidParameterValueException Quick
// Sight returns when it cannot describe a resource through the API, as for
// datasets built from uploaded files.
func isQuicksightUnsupported(err error) bool {
	_, ok := errors.AsType[*qstypes.InvalidParameterValueException](err)
	return ok
}

// Datasets

type mqlAwsQuicksightDataSetInternal struct {
	rlsDataSetArn string
	rlsPolicy     string
	rlsStatus     string
	detail        quicksightMemo[*qstypes.DataSet]
}

func (a *mqlAwsQuicksightDataSet) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsQuicksight) dataSets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("datasets", func(region string) ([]any, error) {
		res := []any{}
		paginator := quicksight.NewListDataSetsPaginator(conn.QuickSight(region), &quicksight.ListDataSetsInput{AwsAccountId: &accountID})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, ds := range page.DataSetSummaries {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightDataSet, map[string]*llx.RawData{
					"__id":                          llx.StringDataPtr(ds.Arn),
					"arn":                           llx.StringDataPtr(ds.Arn),
					"id":                            llx.StringDataPtr(ds.DataSetId),
					"name":                          llx.StringDataPtr(ds.Name),
					"region":                        llx.StringData(region),
					"importMode":                    llx.StringData(string(ds.ImportMode)),
					"useAs":                         llx.StringData(string(ds.UseAs)),
					"rowLevelPermissionTagsApplied": llx.BoolData(ds.RowLevelPermissionTagConfigurationApplied),
					"columnLevelPermissionsApplied": llx.BoolData(ds.ColumnLevelPermissionRulesApplied),
					"createdAt":                     llx.TimeDataPtr(ds.CreatedTime),
					"updatedAt":                     llx.TimeDataPtr(ds.LastUpdatedTime),
				})
				if err != nil {
					return nil, err
				}
				mqlDs := r.(*mqlAwsQuicksightDataSet)
				if rls := ds.RowLevelPermissionDataSet; rls != nil {
					mqlDs.rlsDataSetArn = convert.ToValue(rls.Arn)
					mqlDs.rlsPolicy = string(rls.PermissionPolicy)
					mqlDs.rlsStatus = string(rls.Status)
				}
				res = append(res, mqlDs)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsQuicksightDataSet) rowLevelPermissionDataSet() (*mqlAwsQuicksightDataSet, error) {
	list, err := quicksightDataSetsByArn(a.MqlRuntime, []string{a.rlsDataSetArn})
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		a.RowLevelPermissionDataSet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return list[0].(*mqlAwsQuicksightDataSet), nil
}

func (a *mqlAwsQuicksightDataSet) rowLevelPermissionPolicy() (string, error) {
	if a.rlsDataSetArn == "" {
		return quicksightStr(&a.RowLevelPermissionPolicy, nil)
	}
	return quicksightStr(&a.RowLevelPermissionPolicy, &a.rlsPolicy)
}

func (a *mqlAwsQuicksightDataSet) rowLevelPermissionStatus() (string, error) {
	if a.rlsDataSetArn == "" {
		return quicksightStr(&a.RowLevelPermissionStatus, nil)
	}
	return quicksightStr(&a.RowLevelPermissionStatus, &a.rlsStatus)
}

// describe fetches the dataset's definition once. It returns nil when Quick
// Sight does not describe the dataset through the API.
func (a *mqlAwsQuicksightDataSet) describe() (*qstypes.DataSet, error) {
	return a.detail.get(func() (*qstypes.DataSet, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		accountID := conn.AccountId()
		id := a.Id.Data
		out, err := conn.QuickSight(a.Region.Data).DescribeDataSet(context.Background(), &quicksight.DescribeDataSetInput{AwsAccountId: &accountID, DataSetId: &id})
		if err != nil {
			if isQuicksightUnsupported(err) || isQuicksightAbsent(err) {
				return nil, nil
			}
			return nil, quicksightError(err, "quicksight:DescribeDataSet")
		}
		return out.DataSet, nil
	})
}

// quicksightPhysicalTableSources returns the distinct data source ARNs a
// dataset's physical tables read, sorted.
func quicksightPhysicalTableSources(tables map[string]qstypes.PhysicalTable) []string {
	res := []string{}
	for _, t := range tables {
		var src *string
		switch m := t.(type) {
		case *qstypes.PhysicalTableMemberRelationalTable:
			src = m.Value.DataSourceArn
		case *qstypes.PhysicalTableMemberCustomSql:
			src = m.Value.DataSourceArn
		case *qstypes.PhysicalTableMemberS3Source:
			src = m.Value.DataSourceArn
		case *qstypes.PhysicalTableMemberSaaSTable:
			src = m.Value.DataSourceArn
		case *qstypes.PhysicalTableMemberFileSource:
			src = m.Value.DataSourceArn
		}
		if s := convert.ToValue(src); s != "" && !slices.Contains(res, s) {
			res = append(res, s)
		}
	}
	slices.Sort(res)
	return res
}

func (a *mqlAwsQuicksightDataSet) dataSources() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	if d == nil {
		a.DataSources.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return quicksightDataSourcesByArn(a.MqlRuntime, quicksightPhysicalTableSources(d.PhysicalTableMap))
}

func (a *mqlAwsQuicksightDataSet) consumedSpiceCapacityInBytes() (int64, error) {
	d, err := a.describe()
	if err != nil {
		return 0, err
	}
	if d == nil {
		a.ConsumedSpiceCapacityInBytes.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return d.ConsumedSpiceCapacityInBytes, nil
}

func (a *mqlAwsQuicksightDataSet) disableUseAsDirectQuerySource() (bool, error) {
	d, err := a.describe()
	if err != nil {
		return false, err
	}
	if d == nil || d.DataSetUsageConfiguration == nil {
		a.DisableUseAsDirectQuerySource.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return d.DataSetUsageConfiguration.DisableUseAsDirectQuerySource, nil
}

func (a *mqlAwsQuicksightDataSet) disableUseAsImportedSource() (bool, error) {
	d, err := a.describe()
	if err != nil {
		return false, err
	}
	if d == nil || d.DataSetUsageConfiguration == nil {
		a.DisableUseAsImportedSource.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return d.DataSetUsageConfiguration.DisableUseAsImportedSource, nil
}

func (a *mqlAwsQuicksightDataSet) permissions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	id := a.Id.Data
	out, err := conn.QuickSight(a.Region.Data).DescribeDataSetPermissions(context.Background(), &quicksight.DescribeDataSetPermissionsInput{
		AwsAccountId: &accountID, DataSetId: &id,
	})
	if err != nil {
		return nil, quicksightError(err, "quicksight:DescribeDataSetPermissions")
	}
	return newQuicksightPermissions(a.MqlRuntime, a.Arn.Data, out.Permissions)
}

func (a *mqlAwsQuicksightDataSet) tags() (map[string]any, error) {
	return quicksightTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// Analyses

type mqlAwsQuicksightAnalysisInternal struct {
	detail quicksightMemo[*qstypes.Analysis]
}

func (a *mqlAwsQuicksightAnalysis) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsQuicksight) analyses() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("analyses", func(region string) ([]any, error) {
		res := []any{}
		paginator := quicksight.NewListAnalysesPaginator(conn.QuickSight(region), &quicksight.ListAnalysesInput{AwsAccountId: &accountID})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, an := range page.AnalysisSummaryList {
				// Deleted analyses stay listed until their recovery window ends.
				if an.Status == qstypes.ResourceStatusDeleted {
					continue
				}
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightAnalysis, map[string]*llx.RawData{
					"__id":      llx.StringDataPtr(an.Arn),
					"arn":       llx.StringDataPtr(an.Arn),
					"id":        llx.StringDataPtr(an.AnalysisId),
					"name":      llx.StringDataPtr(an.Name),
					"region":    llx.StringData(region),
					"status":    llx.StringData(string(an.Status)),
					"createdAt": llx.TimeDataPtr(an.CreatedTime),
					"updatedAt": llx.TimeDataPtr(an.LastUpdatedTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsQuicksightAnalysis) describe() (*qstypes.Analysis, error) {
	return a.detail.get(func() (*qstypes.Analysis, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		accountID := conn.AccountId()
		id := a.Id.Data
		out, err := conn.QuickSight(a.Region.Data).DescribeAnalysis(context.Background(), &quicksight.DescribeAnalysisInput{AwsAccountId: &accountID, AnalysisId: &id})
		if err != nil {
			if isQuicksightAbsent(err) {
				return nil, nil
			}
			return nil, quicksightError(err, "quicksight:DescribeAnalysis")
		}
		return out.Analysis, nil
	})
}

func (a *mqlAwsQuicksightAnalysis) dataSets() ([]any, error) {
	d, err := a.describe()
	if err != nil || d == nil {
		return []any{}, err
	}
	return quicksightDataSetsByArn(a.MqlRuntime, d.DataSetArns)
}

func (a *mqlAwsQuicksightAnalysis) topics() ([]any, error) {
	d, err := a.describe()
	if err != nil || d == nil {
		return []any{}, err
	}
	return quicksightTopicsByArn(a.MqlRuntime, d.TopicArns)
}

func (a *mqlAwsQuicksightAnalysis) permissions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	id := a.Id.Data
	out, err := conn.QuickSight(a.Region.Data).DescribeAnalysisPermissions(context.Background(), &quicksight.DescribeAnalysisPermissionsInput{
		AwsAccountId: &accountID, AnalysisId: &id,
	})
	if err != nil {
		return nil, quicksightError(err, "quicksight:DescribeAnalysisPermissions")
	}
	return newQuicksightPermissions(a.MqlRuntime, a.Arn.Data, out.Permissions)
}

func (a *mqlAwsQuicksightAnalysis) tags() (map[string]any, error) {
	return quicksightTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// Dashboards

type mqlAwsQuicksightDashboardInternal struct {
	detail quicksightMemo[*qstypes.DashboardVersion]
	perms  quicksightMemo[*quicksight.DescribeDashboardPermissionsOutput]
}

func (a *mqlAwsQuicksightDashboard) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsQuicksight) dashboards() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("dashboards", func(region string) ([]any, error) {
		res := []any{}
		paginator := quicksight.NewListDashboardsPaginator(conn.QuickSight(region), &quicksight.ListDashboardsInput{AwsAccountId: &accountID})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, d := range page.DashboardSummaryList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightDashboard, map[string]*llx.RawData{
					"__id":                   llx.StringDataPtr(d.Arn),
					"arn":                    llx.StringDataPtr(d.Arn),
					"id":                     llx.StringDataPtr(d.DashboardId),
					"name":                   llx.StringDataPtr(d.Name),
					"region":                 llx.StringData(region),
					"publishedVersionNumber": llx.IntDataPtr(d.PublishedVersionNumber),
					"createdAt":              llx.TimeDataPtr(d.CreatedTime),
					"updatedAt":              llx.TimeDataPtr(d.LastUpdatedTime),
					"lastPublishedAt":        llx.TimeDataPtr(d.LastPublishedTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

// describe fetches the published version of the dashboard once.
func (a *mqlAwsQuicksightDashboard) describe() (*qstypes.DashboardVersion, error) {
	return a.detail.get(func() (*qstypes.DashboardVersion, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		accountID := conn.AccountId()
		id := a.Id.Data
		in := &quicksight.DescribeDashboardInput{AwsAccountId: &accountID, DashboardId: &id}
		if a.PublishedVersionNumber.State&plugin.StateIsNull == 0 && a.PublishedVersionNumber.Data > 0 {
			v := a.PublishedVersionNumber.Data
			in.VersionNumber = &v
		}
		out, err := conn.QuickSight(a.Region.Data).DescribeDashboard(context.Background(), in)
		if err != nil {
			if isQuicksightAbsent(err) {
				return nil, nil
			}
			return nil, quicksightError(err, "quicksight:DescribeDashboard")
		}
		if out.Dashboard == nil {
			return nil, nil
		}
		return out.Dashboard.Version, nil
	})
}

func (a *mqlAwsQuicksightDashboard) status() (string, error) {
	v, err := a.describe()
	if err != nil {
		return "", err
	}
	if v == nil {
		return quicksightStr(&a.Status, nil)
	}
	return quicksightEnum(&a.Status, v.Status)
}

func (a *mqlAwsQuicksightDashboard) sourceAnalysis() (*mqlAwsQuicksightAnalysis, error) {
	v, err := a.describe()
	if err != nil {
		return nil, err
	}
	var res *mqlAwsQuicksightAnalysis
	if v != nil && v.SourceEntityArn != nil {
		root, err := quicksightRoot(a.MqlRuntime)
		if err != nil {
			return nil, err
		}
		list := root.GetAnalyses()
		if list.Error != nil {
			return nil, list.Error
		}
		found := quicksightByArn(list.Data, []string{*v.SourceEntityArn}, func(r any) string { return r.(*mqlAwsQuicksightAnalysis).Arn.Data })
		if len(found) == 1 {
			res = found[0].(*mqlAwsQuicksightAnalysis)
		}
	}
	if res == nil {
		a.SourceAnalysis.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlAwsQuicksightDashboard) dataSets() ([]any, error) {
	v, err := a.describe()
	if err != nil || v == nil {
		return []any{}, err
	}
	return quicksightDataSetsByArn(a.MqlRuntime, v.DataSetArns)
}

func (a *mqlAwsQuicksightDashboard) topics() ([]any, error) {
	v, err := a.describe()
	if err != nil || v == nil {
		return []any{}, err
	}
	return quicksightTopicsByArn(a.MqlRuntime, v.TopicArns)
}

func (a *mqlAwsQuicksightDashboard) describePermissions() (*quicksight.DescribeDashboardPermissionsOutput, error) {
	return a.perms.get(func() (*quicksight.DescribeDashboardPermissionsOutput, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		accountID := conn.AccountId()
		id := a.Id.Data
		out, err := conn.QuickSight(a.Region.Data).DescribeDashboardPermissions(context.Background(), &quicksight.DescribeDashboardPermissionsInput{
			AwsAccountId: &accountID, DashboardId: &id,
		})
		if err != nil {
			return nil, quicksightError(err, "quicksight:DescribeDashboardPermissions")
		}
		return out, nil
	})
}

func (a *mqlAwsQuicksightDashboard) permissions() ([]any, error) {
	out, err := a.describePermissions()
	if err != nil {
		return nil, err
	}
	return newQuicksightPermissions(a.MqlRuntime, a.Arn.Data, out.Permissions)
}

func (a *mqlAwsQuicksightDashboard) linkSharingPermissions() ([]any, error) {
	out, err := a.describePermissions()
	if err != nil {
		return nil, err
	}
	if out.LinkSharingConfiguration == nil {
		return []any{}, nil
	}
	return newQuicksightPermissions(a.MqlRuntime, a.Arn.Data+"/link", out.LinkSharingConfiguration.Permissions)
}

func (a *mqlAwsQuicksightDashboard) tags() (map[string]any, error) {
	return quicksightTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// Topics

type mqlAwsQuicksightTopicInternal struct {
	detail quicksightMemo[*qstypes.TopicDetails]
}

func (a *mqlAwsQuicksightTopic) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsQuicksight) topics() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("topics", func(region string) ([]any, error) {
		res := []any{}
		paginator := quicksight.NewListTopicsPaginator(conn.QuickSight(region), &quicksight.ListTopicsInput{AwsAccountId: &accountID})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, t := range page.TopicsSummaries {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightTopic, map[string]*llx.RawData{
					"__id":                  llx.StringDataPtr(t.Arn),
					"arn":                   llx.StringDataPtr(t.Arn),
					"id":                    llx.StringDataPtr(t.TopicId),
					"name":                  llx.StringDataPtr(t.Name),
					"region":                llx.StringData(region),
					"userExperienceVersion": llx.StringData(string(t.UserExperienceVersion)),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsQuicksightTopic) describe() (*qstypes.TopicDetails, error) {
	return a.detail.get(func() (*qstypes.TopicDetails, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		accountID := conn.AccountId()
		id := a.Id.Data
		out, err := conn.QuickSight(a.Region.Data).DescribeTopic(context.Background(), &quicksight.DescribeTopicInput{AwsAccountId: &accountID, TopicId: &id})
		if err != nil {
			if isQuicksightAbsent(err) {
				return nil, nil
			}
			return nil, quicksightError(err, "quicksight:DescribeTopic")
		}
		return out.Topic, nil
	})
}

func (a *mqlAwsQuicksightTopic) description() (string, error) {
	t, err := a.describe()
	if err != nil {
		return "", err
	}
	if t == nil {
		return quicksightStr(&a.Description, nil)
	}
	return quicksightStr(&a.Description, t.Description)
}

func (a *mqlAwsQuicksightTopic) qBusinessInsightsEnabled() (bool, error) {
	t, err := a.describe()
	if err != nil {
		return false, err
	}
	if t == nil || t.ConfigOptions == nil || t.ConfigOptions.QBusinessInsightsEnabled == nil {
		a.QBusinessInsightsEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *t.ConfigOptions.QBusinessInsightsEnabled, nil
}

// quicksightTopicDataSetArns returns the dataset ARNs a topic exposes.
func quicksightTopicDataSetArns(t *qstypes.TopicDetails) []string {
	res := []string{}
	if t == nil {
		return res
	}
	for _, d := range t.DataSets {
		if s := convert.ToValue(d.DatasetArn); s != "" {
			res = append(res, s)
		}
	}
	return res
}

func (a *mqlAwsQuicksightTopic) dataSets() ([]any, error) {
	t, err := a.describe()
	if err != nil {
		return nil, err
	}
	return quicksightDataSetsByArn(a.MqlRuntime, quicksightTopicDataSetArns(t))
}

func (a *mqlAwsQuicksightTopic) permissions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	id := a.Id.Data
	out, err := conn.QuickSight(a.Region.Data).DescribeTopicPermissions(context.Background(), &quicksight.DescribeTopicPermissionsInput{
		AwsAccountId: &accountID, TopicId: &id,
	})
	if err != nil {
		return nil, quicksightError(err, "quicksight:DescribeTopicPermissions")
	}
	return newQuicksightPermissions(a.MqlRuntime, a.Arn.Data, out.Permissions)
}

func (a *mqlAwsQuicksightTopic) tags() (map[string]any, error) {
	return quicksightTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}
