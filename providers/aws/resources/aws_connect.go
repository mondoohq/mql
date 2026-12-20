// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/connect"
	cntypes "github.com/aws/aws-sdk-go-v2/service/connect/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
)

// connectMemo caches one result. A failed call is not cached.
type connectMemo[T any] struct {
	mu   sync.Mutex
	done bool
	val  T
}

func (m *connectMemo[T]) get(f func() (T, error)) (T, error) {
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

// isConnectAccessDenied reports a refusal from the Amazon Connect API, which
// answers with AccessDeniedException over HTTP 403.
func isConnectAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*cntypes.AccessDeniedException](err); ok {
		return true
	}
	return Is400AccessDeniedError(err)
}

func isConnectNotFound(err error) bool {
	if err == nil {
		return false
	}
	_, ok := errors.AsType[*cntypes.ResourceNotFoundException](err)
	return ok
}

// connectOwnArn reports whether an ARN names a resource in the scanned
// account. Lookups by name would otherwise read a same-named resource of the
// scanned account.
func connectOwnArn(arnStr, accountID string) bool {
	parsed, err := arn.Parse(arnStr)
	return err == nil && parsed.AccountID == accountID
}

// connectOwnRegionalArn reports whether an ARN names a regional resource in
// the scanned account and a well-formed region. Only such ARNs are looked up.
func connectOwnRegionalArn(arnStr, accountID string) bool {
	parsed, err := arn.Parse(arnStr)
	return err == nil && parsed.AccountID == accountID && connectValidRegion(parsed.Region)
}

func connectError(err error, permission string) error {
	if isConnectAccessDenied(err) {
		return llx.Forbidden(err, llx.WithPermissions(permission))
	}
	return err
}

func connectNull[T any](field *plugin.TValue[T]) {
	field.State = plugin.StateIsSet | plugin.StateIsNull
}

func (a *mqlAwsConnect) id() (string, error) {
	return "aws.connect", nil
}

func (a *mqlAwsConnect) instances() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	jobs := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		jobs = append(jobs, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := connectInstancesInRegion(a.MqlRuntime, conn.Connect(region), region)
			if err != nil {
				if isConnectAccessDenied(err) {
					log.Warn().Str("region", region).Msg("error accessing region for Amazon Connect API")
					return []any{}, nil
				}
				if IsServiceNotAvailableInRegionError(err) {
					log.Debug().Str("region", region).Msg("amazon connect is not available in region")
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

func connectInstancesInRegion(runtime *plugin.Runtime, client connect.ListInstancesAPIClient, region string) ([]any, error) {
	res := []any{}
	paginator := connect.NewListInstancesPaginator(client, &connect.ListInstancesInput{})
	for firstPage := true; paginator.HasMorePages(); firstPage = false {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			// A region where Amazon Connect has not been set up rejects
			// ListInstances as an invalid request. The first call carries no
			// parameters, so only there does the rejection describe the region.
			if firstPage && isConnectInvalidRequestException(err) {
				log.Debug().Str("region", region).Msg("amazon connect is not set up in region")
				return res, nil
			}
			return nil, err
		}
		for _, inst := range page.InstanceSummaryList {
			r, err := newMqlAwsConnectInstance(runtime, region, connectInstanceFields{
				arn: inst.Arn, id: inst.Id, alias: inst.InstanceAlias, status: string(inst.InstanceStatus),
				identityManagementType: string(inst.IdentityManagementType), inbound: inst.InboundCallsEnabled,
				outbound: inst.OutboundCallsEnabled, accessUrl: inst.InstanceAccessUrl, serviceRole: inst.ServiceRole,
				createdAt: inst.CreatedTime,
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

type connectInstanceFields struct {
	arn, id, alias, accessUrl, serviceRole *string
	status, identityManagementType         string
	inbound, outbound                      *bool
	createdAt                              *time.Time
}

func newMqlAwsConnectInstance(runtime *plugin.Runtime, region string, f connectInstanceFields) (*mqlAwsConnectInstance, error) {
	r, err := CreateResource(runtime, ResourceAwsConnectInstance, map[string]*llx.RawData{
		"__id":                   llx.StringDataPtr(f.arn),
		"arn":                    llx.StringDataPtr(f.arn),
		"id":                     llx.StringDataPtr(f.id),
		"alias":                  llx.StringDataPtr(f.alias),
		"region":                 llx.StringData(region),
		"status":                 llx.StringData(f.status),
		"identityManagementType": llx.StringData(f.identityManagementType),
		"inboundCallsEnabled":    llx.BoolDataPtr(f.inbound),
		"outboundCallsEnabled":   llx.BoolDataPtr(f.outbound),
		"accessUrl":              llx.StringDataPtr(f.accessUrl),
		"createdAt":              llx.TimeDataPtr(f.createdAt),
	})
	if err != nil {
		return nil, err
	}
	inst := r.(*mqlAwsConnectInstance)
	inst.serviceRoleArn = convert.ToValue(f.serviceRole)
	return inst, nil
}

func initAwsConnectInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.connect.instance")
	}
	arnVal, ok := args["arn"].Value.(string)
	if !ok || arnVal == "" {
		return nil, nil, errors.New("arn required to fetch aws.connect.instance")
	}
	if cached := cachedByArn(runtime, ResourceAwsConnectInstance, arnVal); cached != nil {
		return args, cached, nil
	}
	region, id, err := connectInstanceArnParts(arnVal)
	if err != nil {
		return nil, nil, err
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Connect(region).DescribeInstance(context.Background(), &connect.DescribeInstanceInput{InstanceId: &id})
	if err != nil {
		if isConnectNotFound(err) {
			return nil, nil, fmt.Errorf("aws.connect.instance with arn %q not found", arnVal)
		}
		return nil, nil, connectError(err, "connect:DescribeInstance")
	}
	if out.Instance == nil {
		return nil, nil, fmt.Errorf("aws.connect.instance with arn %q not found", arnVal)
	}
	i := out.Instance
	inst, err := newMqlAwsConnectInstance(runtime, region, connectInstanceFields{
		arn: i.Arn, id: i.Id, alias: i.InstanceAlias, status: string(i.InstanceStatus),
		identityManagementType: string(i.IdentityManagementType), inbound: i.InboundCallsEnabled,
		outbound: i.OutboundCallsEnabled, accessUrl: i.InstanceAccessUrl, serviceRole: i.ServiceRole,
		createdAt: i.CreatedTime,
	})
	if err != nil {
		return nil, nil, err
	}
	return args, inst, nil
}

var connectRegionRe = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d+$`)

// connectValidRegion reports whether a region has the shape of an AWS region.
// Clients are only built for regions that pass, so a value taken from an ARN
// never becomes an endpoint host unchecked.
func connectValidRegion(region string) bool {
	return connectRegionRe.MatchString(region)
}

// connectInstanceArnParts returns the region and instance ID of an instance
// ARN, arn:aws:connect:us-east-1:111122223333:instance/<id>.
func connectInstanceArnParts(instanceArn string) (region string, id string, err error) {
	parsed, err := arn.Parse(instanceArn)
	if err != nil {
		return "", "", fmt.Errorf("invalid aws.connect.instance arn %q: %w", instanceArn, err)
	}
	if parsed.Service != "connect" {
		return "", "", fmt.Errorf("invalid aws.connect.instance arn %q: not an Amazon Connect ARN", instanceArn)
	}
	if !connectValidRegion(parsed.Region) {
		return "", "", fmt.Errorf("invalid aws.connect.instance arn %q: invalid region", instanceArn)
	}
	segments := strings.Split(parsed.Resource, "/")
	if len(segments) < 2 || segments[0] != "instance" || segments[1] == "" {
		return "", "", fmt.Errorf("invalid aws.connect.instance arn %q: not an instance", instanceArn)
	}
	return parsed.Region, segments[1], nil
}

type mqlAwsConnectInstanceInternal struct {
	serviceRoleArn string
	detail         connectMemo[*cntypes.Instance]
	attrs          connectMemo[map[string]string]
	groups         connectMemo[[]any]
	profiles       connectMemo[[]any]
	flows          connectMemo[[]any]
	queueList      connectMemo[[]any]
	routing        connectMemo[[]any]
}

func (a *mqlAwsConnectInstance) id() (string, error) {
	return a.Arn.Data, nil
}

// Connect returns a client in the instance's region. The name matches the
// connection's client method so the permission extractor attributes calls.
func (a *mqlAwsConnectInstance) Connect() *connect.Client {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return conn.Connect(a.Region.Data)
}

func (a *mqlAwsConnectInstance) describe() (*cntypes.Instance, error) {
	return a.detail.get(func() (*cntypes.Instance, error) {
		id := a.Id.Data
		out, err := a.Connect().DescribeInstance(context.Background(), &connect.DescribeInstanceInput{InstanceId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeInstance")
		}
		if out.Instance == nil {
			return &cntypes.Instance{}, nil
		}
		return out.Instance, nil
	})
}

func (a *mqlAwsConnectInstance) statusReason() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if d.StatusReason == nil || convert.ToValue(d.StatusReason.Message) == "" {
		connectNull(&a.StatusReason)
		return "", nil
	}
	return *d.StatusReason.Message, nil
}

func (a *mqlAwsConnectInstance) tags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

func (a *mqlAwsConnectInstance) serviceRole() (*mqlAwsIamRole, error) {
	if !connectOwnArn(a.serviceRoleArn, a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()) {
		connectNull(&a.ServiceRole)
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsIamRole, map[string]*llx.RawData{"arn": llx.StringData(a.serviceRoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsConnectInstance) instanceAttributes() (map[string]string, error) {
	return a.attrs.get(func() (map[string]string, error) {
		id := a.Id.Data
		res := map[string]string{}
		paginator := connect.NewListInstanceAttributesPaginator(a.Connect(), &connect.ListInstanceAttributesInput{InstanceId: &id})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, connectError(err, "connect:ListInstanceAttributes")
			}
			for _, attr := range page.Attributes {
				res[string(attr.AttributeType)] = convert.ToValue(attr.Value)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsConnectInstance) attributes() (map[string]any, error) {
	attrs, err := a.instanceAttributes()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(attrs), nil
}

// connectAttributeEnabled reads a boolean instance attribute. ok is false when
// the instance does not report the attribute.
func connectAttributeEnabled(attrs map[string]string, attr cntypes.InstanceAttributeType) (enabled bool, ok bool) {
	v, ok := attrs[string(attr)]
	if !ok {
		return false, false
	}
	return strings.EqualFold(strings.TrimSpace(v), "true"), true
}

func (a *mqlAwsConnectInstance) attributeBool(field *plugin.TValue[bool], attr cntypes.InstanceAttributeType) (bool, error) {
	attrs, err := a.instanceAttributes()
	if err != nil {
		return false, err
	}
	enabled, ok := connectAttributeEnabled(attrs, attr)
	if !ok {
		connectNull(field)
	}
	return enabled, nil
}

func (a *mqlAwsConnectInstance) contactLensEnabled() (bool, error) {
	return a.attributeBool(&a.ContactLensEnabled, cntypes.InstanceAttributeTypeContactLens)
}

func (a *mqlAwsConnectInstance) contactFlowLogsEnabled() (bool, error) {
	return a.attributeBool(&a.ContactFlowLogsEnabled, cntypes.InstanceAttributeTypeContactflowLogs)
}

// --- Storage configs ---

type mqlAwsConnectInstanceStorageConfigInternal struct {
	region      string
	bucketName  string
	kmsKeyId    string
	streamArn   string
	firehoseArn string
}

func (a *mqlAwsConnectInstance) storageConfigs() ([]any, error) {
	id := a.Id.Data
	svc := a.Connect()
	res := []any{}
	for _, rt := range cntypes.InstanceStorageResourceType("").Values() {
		paginator := connect.NewListInstanceStorageConfigsPaginator(svc, &connect.ListInstanceStorageConfigsInput{InstanceId: &id, ResourceType: rt})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				// A resource type the instance's region does not support yet is
				// rejected as an invalid request; it has no storage configured.
				if connectIsInvalidRequest(err) {
					break
				}
				return nil, connectError(err, "connect:ListInstanceStorageConfigs")
			}
			for _, sc := range page.StorageConfigs {
				r, err := newMqlAwsConnectStorageConfig(a.MqlRuntime, a.Arn.Data, a.Region.Data, string(rt), sc)
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
	}
	return res, nil
}

// isConnectInvalidRequestException matches InvalidRequestException only. Unlike
// connectIsInvalidRequest it leaves out InvalidParameterException, which
// describes the request, not the region.
func isConnectInvalidRequestException(err error) bool {
	_, ok := errors.AsType[*cntypes.InvalidRequestException](err)
	return ok
}

func connectIsInvalidRequest(err error) bool {
	if _, ok := errors.AsType[*cntypes.InvalidRequestException](err); ok {
		return true
	}
	_, ok := errors.AsType[*cntypes.InvalidParameterException](err)
	return ok
}

// connectStorageDestination flattens a storage configuration into its
// destination: bucket and prefix, KMS key, Kinesis Video settings, or stream
// ARNs. Only the member matching the storage type is set by the API.
type connectStorageDestination struct {
	s3Bucket, s3Prefix, encryptionType, kmsKeyId string
	videoPrefix                                  string
	videoRetentionHours                          *int64
	streamArn, firehoseArn                       string
}

func connectParseStorageConfig(sc cntypes.InstanceStorageConfig) connectStorageDestination {
	d := connectStorageDestination{}
	if sc.S3Config != nil {
		d.s3Bucket = convert.ToValue(sc.S3Config.BucketName)
		d.s3Prefix = convert.ToValue(sc.S3Config.BucketPrefix)
		if sc.S3Config.EncryptionConfig != nil {
			d.encryptionType = string(sc.S3Config.EncryptionConfig.EncryptionType)
			d.kmsKeyId = convert.ToValue(sc.S3Config.EncryptionConfig.KeyId)
		}
	}
	if sc.KinesisVideoStreamConfig != nil {
		d.videoPrefix = convert.ToValue(sc.KinesisVideoStreamConfig.Prefix)
		h := int64(sc.KinesisVideoStreamConfig.RetentionPeriodHours)
		d.videoRetentionHours = &h
		if sc.KinesisVideoStreamConfig.EncryptionConfig != nil {
			d.encryptionType = string(sc.KinesisVideoStreamConfig.EncryptionConfig.EncryptionType)
			d.kmsKeyId = convert.ToValue(sc.KinesisVideoStreamConfig.EncryptionConfig.KeyId)
		}
	}
	if sc.KinesisStreamConfig != nil {
		d.streamArn = convert.ToValue(sc.KinesisStreamConfig.StreamArn)
	}
	if sc.KinesisFirehoseConfig != nil {
		d.firehoseArn = convert.ToValue(sc.KinesisFirehoseConfig.FirehoseArn)
	}
	return d
}

func connectOptString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func newMqlAwsConnectStorageConfig(runtime *plugin.Runtime, instanceArn, region, resourceType string, sc cntypes.InstanceStorageConfig) (*mqlAwsConnectInstanceStorageConfig, error) {
	d := connectParseStorageConfig(sc)
	retention := llx.NilData
	if d.videoRetentionHours != nil {
		retention = llx.IntData(*d.videoRetentionHours)
	}
	r, err := CreateResource(runtime, ResourceAwsConnectInstanceStorageConfig, map[string]*llx.RawData{
		"__id":                       llx.StringData(instanceArn + "/storageConfig/" + resourceType + "/" + convert.ToValue(sc.AssociationId)),
		"associationId":              llx.StringDataPtr(sc.AssociationId),
		"resourceType":               llx.StringData(resourceType),
		"storageType":                llx.StringData(string(sc.StorageType)),
		"s3BucketPrefix":             llx.StringDataPtr(connectOptString(d.s3Prefix)),
		"encryptionType":             llx.StringDataPtr(connectOptString(d.encryptionType)),
		"kinesisVideoStreamPrefix":   llx.StringDataPtr(connectOptString(d.videoPrefix)),
		"kinesisVideoRetentionHours": retention,
	})
	if err != nil {
		return nil, err
	}
	s := r.(*mqlAwsConnectInstanceStorageConfig)
	s.region = region
	s.bucketName = d.s3Bucket
	s.kmsKeyId = d.kmsKeyId
	s.streamArn = d.streamArn
	s.firehoseArn = d.firehoseArn
	return s, nil
}

func (a *mqlAwsConnectInstanceStorageConfig) s3Bucket() (*mqlAwsS3Bucket, error) {
	if a.bucketName == "" {
		connectNull(&a.S3Bucket)
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, map[string]*llx.RawData{"name": llx.StringData(a.bucketName)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

// connectKmsKeyArn turns the key ID of an encryption config into a key ARN.
// The API accepts and returns a key ARN, a key ID, or an alias ARN.
func connectKmsKeyArn(keyId, region, accountID string) string {
	if keyId == "" || strings.HasPrefix(keyId, "arn:") {
		return keyId
	}
	if strings.HasPrefix(keyId, "alias/") {
		return fmt.Sprintf("arn:aws:kms:%s:%s:%s", region, accountID, keyId)
	}
	return fmt.Sprintf("arn:aws:kms:%s:%s:key/%s", region, accountID, keyId)
}

func (a *mqlAwsConnectInstanceStorageConfig) kmsKey() (*mqlAwsKmsKey, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	keyArn := connectKmsKeyArn(a.kmsKeyId, a.region, conn.AccountId())
	if !connectOwnRegionalArn(keyArn, conn.AccountId()) {
		connectNull(&a.KmsKey)
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey, map[string]*llx.RawData{
		"arn": llx.StringData(keyArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsConnectInstanceStorageConfig) kinesisStream() (*mqlAwsKinesisStream, error) {
	if !connectOwnRegionalArn(a.streamArn, a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()) {
		connectNull(&a.KinesisStream)
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKinesisStream, map[string]*llx.RawData{"arn": llx.StringData(a.streamArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKinesisStream), nil
}

func (a *mqlAwsConnectInstanceStorageConfig) kinesisFirehose() (*mqlAwsKinesisFirehoseDeliveryStream, error) {
	if !connectOwnRegionalArn(a.firehoseArn, a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()) {
		connectNull(&a.KinesisFirehose)
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKinesisFirehoseDeliveryStream, map[string]*llx.RawData{"arn": llx.StringData(a.firehoseArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKinesisFirehoseDeliveryStream), nil
}

// --- Origins, keys, integrations, bots, lambdas ---

func (a *mqlAwsConnectInstance) approvedOrigins() ([]any, error) {
	id := a.Id.Data
	res := []string{}
	paginator := connect.NewListApprovedOriginsPaginator(a.Connect(), &connect.ListApprovedOriginsInput{InstanceId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListApprovedOrigins")
		}
		res = append(res, page.Origins...)
	}
	return stringsToArrayData(res), nil
}

func (a *mqlAwsConnectInstance) securityKeys() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := connect.NewListSecurityKeysPaginator(a.Connect(), &connect.ListSecurityKeysInput{InstanceId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListSecurityKeys")
		}
		for _, k := range page.SecurityKeys {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectInstanceSecurityKey, map[string]*llx.RawData{
				"__id":          llx.StringData(a.Arn.Data + "/securityKey/" + convert.ToValue(k.AssociationId)),
				"associationId": llx.StringDataPtr(k.AssociationId),
				"key":           llx.StringDataPtr(k.Key),
				"createdAt":     llx.TimeDataPtr(k.CreationTime),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsConnectIntegrationAssociation) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) integrationAssociations() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := connect.NewListIntegrationAssociationsPaginator(a.Connect(), &connect.ListIntegrationAssociationsInput{InstanceId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListIntegrationAssociations")
		}
		for _, ia := range page.IntegrationAssociationSummaryList {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectIntegrationAssociation, map[string]*llx.RawData{
				"__id":                  llx.StringDataPtr(ia.IntegrationAssociationArn),
				"arn":                   llx.StringDataPtr(ia.IntegrationAssociationArn),
				"id":                    llx.StringDataPtr(ia.IntegrationAssociationId),
				"integrationType":       llx.StringData(string(ia.IntegrationType)),
				"integrationArn":        llx.StringDataPtr(ia.IntegrationArn),
				"sourceApplicationName": llx.StringDataPtr(ia.SourceApplicationName),
				"sourceApplicationUrl":  llx.StringDataPtr(ia.SourceApplicationUrl),
				"sourceType":            llx.StringData(string(ia.SourceType)),
				"lastModifiedRegion":    llx.StringDataPtr(ia.LastModifiedRegion),
				"lastModifiedAt":        llx.TimeDataPtr(ia.LastModifiedTime),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsConnectInstance) lambdaFunctions() ([]any, error) {
	id := a.Id.Data
	arns := []string{}
	paginator := connect.NewListLambdaFunctionsPaginator(a.Connect(), &connect.ListLambdaFunctionsInput{InstanceId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListLambdaFunctions")
		}
		arns = append(arns, page.LambdaFunctions...)
	}
	accountID := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
	res := []any{}
	for _, fnArn := range arns {
		if !connectOwnRegionalArn(fnArn, accountID) {
			log.Debug().Str("function", fnArn).Msg("connect: lambda function is outside the scanned account")
			continue
		}
		fn, err := NewResource(a.MqlRuntime, ResourceAwsLambdaFunction, map[string]*llx.RawData{"arn": llx.StringData(fnArn)})
		if err != nil {
			// The function may have been deleted, or live in another account.
			log.Debug().Err(err).Str("function", fnArn).Msg("connect: could not resolve lambda function")
			continue
		}
		res = append(res, fn)
	}
	return res, nil
}

func (a *mqlAwsConnectInstance) listBots(version cntypes.LexVersion) ([]cntypes.LexBotConfig, error) {
	id := a.Id.Data
	res := []cntypes.LexBotConfig{}
	paginator := connect.NewListBotsPaginator(a.Connect(), &connect.ListBotsInput{InstanceId: &id, LexVersion: version})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListBots")
		}
		res = append(res, page.LexBots...)
	}
	return res, nil
}

func (a *mqlAwsConnectInstance) lexBotAliases() ([]any, error) {
	bots, err := a.listBots(cntypes.LexVersionV2)
	if err != nil {
		return nil, err
	}
	v2, _ := connectLexBots(bots)
	accountID := a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId()
	res := []any{}
	for _, aliasArn := range connectResolvableLexAliases(v2, accountID) {
		alias, err := NewResource(a.MqlRuntime, ResourceAwsLexBotAlias, map[string]*llx.RawData{"arn": llx.StringData(aliasArn)})
		if err != nil {
			// The alias may have been deleted since it was associated.
			log.Debug().Err(err).Str("alias", aliasArn).Msg("connect: could not resolve lex bot alias")
			continue
		}
		res = append(res, alias)
	}
	return res, nil
}

// connectResolvableLexAliases keeps the Lex V2 alias ARNs that belong to the
// scanned account and name a well-formed region, the only ones looked up.
func connectResolvableLexAliases(aliasArns []string, accountID string) []string {
	res := []string{}
	for _, s := range aliasArns {
		parsed, err := arn.Parse(s)
		if err != nil || parsed.Service != "lex" || !connectOwnRegionalArn(s, accountID) {
			continue
		}
		res = append(res, s)
	}
	return res
}

func (a *mqlAwsConnectInstance) lexV1Bots() ([]any, error) {
	bots, err := a.listBots(cntypes.LexVersionV1)
	if err != nil {
		return nil, err
	}
	_, v1 := connectLexBots(bots)
	return stringsToArrayData(v1), nil
}

// connectLexBots splits bot configs into Lex V2 alias ARNs and Lex V1 bots,
// the latter as name@region since V1 bots have no ARN in the response.
func connectLexBots(bots []cntypes.LexBotConfig) (v2 []string, v1 []string) {
	v2, v1 = []string{}, []string{}
	for _, b := range bots {
		if b.LexV2Bot != nil && convert.ToValue(b.LexV2Bot.AliasArn) != "" {
			v2 = append(v2, *b.LexV2Bot.AliasArn)
		}
		if b.LexBot != nil && convert.ToValue(b.LexBot.Name) != "" {
			name := *b.LexBot.Name
			if r := convert.ToValue(b.LexBot.LexRegion); r != "" {
				name += "@" + r
			}
			v1 = append(v1, name)
		}
	}
	return v2, v1
}

// --- Security profiles ---

type mqlAwsConnectSecurityProfileInternal struct {
	instance *mqlAwsConnectInstance
	detail   connectMemo[*cntypes.SecurityProfile]
}

func (a *mqlAwsConnectSecurityProfile) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) securityProfiles() ([]any, error) {
	return a.listSecurityProfiles()
}

func (a *mqlAwsConnectInstance) listSecurityProfiles() ([]any, error) {
	return a.profiles.get(func() ([]any, error) {
		id := a.Id.Data
		res := []any{}
		paginator := connect.NewListSecurityProfilesPaginator(a.Connect(), &connect.ListSecurityProfilesInput{InstanceId: &id})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, connectError(err, "connect:ListSecurityProfiles")
			}
			for _, sp := range page.SecurityProfileSummaryList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectSecurityProfile, map[string]*llx.RawData{
					"__id":               llx.StringDataPtr(sp.Arn),
					"arn":                llx.StringDataPtr(sp.Arn),
					"id":                 llx.StringDataPtr(sp.Id),
					"name":               llx.StringDataPtr(sp.Name),
					"type":               llx.StringData(string(sp.Type)),
					"lastModifiedRegion": llx.StringDataPtr(sp.LastModifiedRegion),
					"lastModifiedAt":     llx.TimeDataPtr(sp.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				r.(*mqlAwsConnectSecurityProfile).instance = a
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsConnectSecurityProfile) describe() (*cntypes.SecurityProfile, error) {
	return a.detail.get(func() (*cntypes.SecurityProfile, error) {
		instanceID := a.instance.Id.Data
		id := a.Id.Data
		out, err := a.instance.Connect().DescribeSecurityProfile(context.Background(), &connect.DescribeSecurityProfileInput{InstanceId: &instanceID, SecurityProfileId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeSecurityProfile")
		}
		if out.SecurityProfile == nil {
			return &cntypes.SecurityProfile{}, nil
		}
		return out.SecurityProfile, nil
	})
}

func (a *mqlAwsConnectSecurityProfile) description() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if convert.ToValue(d.Description) == "" {
		connectNull(&a.Description)
		return "", nil
	}
	return *d.Description, nil
}

func (a *mqlAwsConnectSecurityProfile) allowedAccessControlTags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.AllowedAccessControlTags), nil
}

func (a *mqlAwsConnectSecurityProfile) tagRestrictedResources() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return stringsToArrayData(d.TagRestrictedResources), nil
}

func (a *mqlAwsConnectSecurityProfile) hierarchyRestrictedResources() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return stringsToArrayData(d.HierarchyRestrictedResources), nil
}

func (a *mqlAwsConnectSecurityProfile) allowedAccessControlHierarchyGroup() (*mqlAwsConnectUserHierarchyGroup, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	g, err := a.instance.hierarchyGroupByID(convert.ToValue(d.AllowedAccessControlHierarchyGroupId))
	if err != nil {
		return nil, err
	}
	if g == nil {
		connectNull(&a.AllowedAccessControlHierarchyGroup)
	}
	return g, nil
}

func (a *mqlAwsConnectSecurityProfile) tags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

func (a *mqlAwsConnectSecurityProfile) permissions() ([]any, error) {
	instanceID := a.instance.Id.Data
	id := a.Id.Data
	res := []string{}
	paginator := connect.NewListSecurityProfilePermissionsPaginator(a.instance.Connect(), &connect.ListSecurityProfilePermissionsInput{InstanceId: &instanceID, SecurityProfileId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListSecurityProfilePermissions")
		}
		res = append(res, page.Permissions...)
	}
	slices.Sort(res)
	return stringsToArrayData(res), nil
}

func (a *mqlAwsConnectSecurityProfile) applicationPermissions() (map[string]any, error) {
	instanceID := a.instance.Id.Data
	id := a.Id.Data
	apps := []cntypes.Application{}
	paginator := connect.NewListSecurityProfileApplicationsPaginator(a.instance.Connect(), &connect.ListSecurityProfileApplicationsInput{InstanceId: &instanceID, SecurityProfileId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListSecurityProfileApplications")
		}
		apps = append(apps, page.Applications...)
	}
	return connectApplicationPermissions(apps), nil
}

// connectApplicationPermissions maps each application namespace to the
// permissions granted in it. Repeated namespaces are merged.
func connectApplicationPermissions(apps []cntypes.Application) map[string]any {
	res := map[string]any{}
	for _, app := range apps {
		ns := convert.ToValue(app.Namespace)
		if ns == "" {
			continue
		}
		list, _ := res[ns].([]any)
		if list == nil {
			list = []any{}
		}
		for _, p := range app.ApplicationPermissions {
			list = append(list, p)
		}
		res[ns] = list
	}
	return res
}

// --- Users ---

type mqlAwsConnectUserInternal struct {
	instance *mqlAwsConnectInstance
	detail   connectMemo[*cntypes.User]
}

func (a *mqlAwsConnectUser) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) users() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := connect.NewListUsersPaginator(a.Connect(), &connect.ListUsersInput{InstanceId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListUsers")
		}
		for _, u := range page.UserSummaryList {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectUser, map[string]*llx.RawData{
				"__id":               llx.StringDataPtr(u.Arn),
				"arn":                llx.StringDataPtr(u.Arn),
				"id":                 llx.StringDataPtr(u.Id),
				"username":           llx.StringDataPtr(u.Username),
				"lastModifiedRegion": llx.StringDataPtr(u.LastModifiedRegion),
				"lastModifiedAt":     llx.TimeDataPtr(u.LastModifiedTime),
			})
			if err != nil {
				return nil, err
			}
			r.(*mqlAwsConnectUser).instance = a
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsConnectUser) describe() (*cntypes.User, error) {
	return a.detail.get(func() (*cntypes.User, error) {
		instanceID := a.instance.Id.Data
		id := a.Id.Data
		out, err := a.instance.Connect().DescribeUser(context.Background(), &connect.DescribeUserInput{InstanceId: &instanceID, UserId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeUser")
		}
		if out.User == nil {
			return &cntypes.User{}, nil
		}
		return out.User, nil
	})
}

func (a *mqlAwsConnectUser) directoryUserId() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if convert.ToValue(d.DirectoryUserId) == "" {
		connectNull(&a.DirectoryUserId)
		return "", nil
	}
	return *d.DirectoryUserId, nil
}

func (a *mqlAwsConnectUser) securityProfiles() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	profiles, err := a.instance.listSecurityProfiles()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, p := range profiles {
		if sp := p.(*mqlAwsConnectSecurityProfile); slices.Contains(d.SecurityProfileIds, sp.Id.Data) {
			res = append(res, sp)
		}
	}
	return res, nil
}

func (a *mqlAwsConnectUser) hierarchyGroup() (*mqlAwsConnectUserHierarchyGroup, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	g, err := a.instance.hierarchyGroupByID(convert.ToValue(d.HierarchyGroupId))
	if err != nil {
		return nil, err
	}
	if g == nil {
		connectNull(&a.HierarchyGroup)
	}
	return g, nil
}

func (a *mqlAwsConnectUser) phoneType() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if d.PhoneConfig == nil || d.PhoneConfig.PhoneType == "" {
		connectNull(&a.PhoneType)
		return "", nil
	}
	return string(d.PhoneConfig.PhoneType), nil
}

func (a *mqlAwsConnectUser) autoAccept() (bool, error) {
	d, err := a.describe()
	if err != nil {
		return false, err
	}
	if d.PhoneConfig == nil {
		connectNull(&a.AutoAccept)
		return false, nil
	}
	return d.PhoneConfig.AutoAccept, nil
}

func (a *mqlAwsConnectUser) afterContactWorkTimeLimit() (int64, error) {
	d, err := a.describe()
	if err != nil {
		return 0, err
	}
	if d.PhoneConfig == nil {
		connectNull(&a.AfterContactWorkTimeLimit)
		return 0, nil
	}
	return int64(d.PhoneConfig.AfterContactWorkTimeLimit), nil
}

func (a *mqlAwsConnectUser) tags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

// --- User hierarchy groups ---

type mqlAwsConnectUserHierarchyGroupInternal struct {
	instance *mqlAwsConnectInstance
	detail   connectMemo[*cntypes.HierarchyGroup]
}

func (a *mqlAwsConnectUserHierarchyGroup) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) userHierarchyGroups() ([]any, error) {
	return a.listHierarchyGroups()
}

func (a *mqlAwsConnectInstance) listHierarchyGroups() ([]any, error) {
	return a.groups.get(func() ([]any, error) {
		id := a.Id.Data
		res := []any{}
		paginator := connect.NewListUserHierarchyGroupsPaginator(a.Connect(), &connect.ListUserHierarchyGroupsInput{InstanceId: &id})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, connectError(err, "connect:ListUserHierarchyGroups")
			}
			for _, g := range page.UserHierarchyGroupSummaryList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectUserHierarchyGroup, map[string]*llx.RawData{
					"__id":               llx.StringDataPtr(g.Arn),
					"arn":                llx.StringDataPtr(g.Arn),
					"id":                 llx.StringDataPtr(g.Id),
					"name":               llx.StringDataPtr(g.Name),
					"lastModifiedRegion": llx.StringDataPtr(g.LastModifiedRegion),
					"lastModifiedAt":     llx.TimeDataPtr(g.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				r.(*mqlAwsConnectUserHierarchyGroup).instance = a
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsConnectInstance) hierarchyGroupByID(id string) (*mqlAwsConnectUserHierarchyGroup, error) {
	if id == "" {
		return nil, nil
	}
	groups, err := a.listHierarchyGroups()
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if hg := g.(*mqlAwsConnectUserHierarchyGroup); hg.Id.Data == id {
			return hg, nil
		}
	}
	return nil, nil
}

func (a *mqlAwsConnectUserHierarchyGroup) describe() (*cntypes.HierarchyGroup, error) {
	return a.detail.get(func() (*cntypes.HierarchyGroup, error) {
		instanceID := a.instance.Id.Data
		id := a.Id.Data
		out, err := a.instance.Connect().DescribeUserHierarchyGroup(context.Background(), &connect.DescribeUserHierarchyGroupInput{InstanceId: &instanceID, HierarchyGroupId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeUserHierarchyGroup")
		}
		if out.HierarchyGroup == nil {
			return &cntypes.HierarchyGroup{}, nil
		}
		return out.HierarchyGroup, nil
	})
}

func (a *mqlAwsConnectUserHierarchyGroup) levelId() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if convert.ToValue(d.LevelId) == "" {
		connectNull(&a.LevelId)
		return "", nil
	}
	return *d.LevelId, nil
}

// connectHierarchyParentIds returns the IDs on a group's hierarchy path from
// the top level down, without the group itself.
func connectHierarchyParentIds(path *cntypes.HierarchyPath, self string) []string {
	res := []string{}
	if path == nil {
		return res
	}
	for _, level := range []*cntypes.HierarchyGroupSummary{path.LevelOne, path.LevelTwo, path.LevelThree, path.LevelFour, path.LevelFive} {
		if level == nil {
			continue
		}
		if id := convert.ToValue(level.Id); id != "" && id != self {
			res = append(res, id)
		}
	}
	return res
}

func (a *mqlAwsConnectUserHierarchyGroup) parentGroups() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, id := range connectHierarchyParentIds(d.HierarchyPath, a.Id.Data) {
		g, err := a.instance.hierarchyGroupByID(id)
		if err != nil {
			return nil, err
		}
		if g != nil {
			res = append(res, g)
		}
	}
	return res, nil
}

func (a *mqlAwsConnectUserHierarchyGroup) tags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

// --- Authentication profiles ---

type mqlAwsConnectAuthenticationProfileInternal struct {
	instance *mqlAwsConnectInstance
	detail   connectMemo[*cntypes.AuthenticationProfile]
}

func (a *mqlAwsConnectAuthenticationProfile) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) authenticationProfiles() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := connect.NewListAuthenticationProfilesPaginator(a.Connect(), &connect.ListAuthenticationProfilesInput{InstanceId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListAuthenticationProfiles")
		}
		for _, p := range page.AuthenticationProfileSummaryList {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectAuthenticationProfile, map[string]*llx.RawData{
				"__id":               llx.StringDataPtr(p.Arn),
				"arn":                llx.StringDataPtr(p.Arn),
				"id":                 llx.StringDataPtr(p.Id),
				"name":               llx.StringDataPtr(p.Name),
				"isDefault":          llx.BoolData(p.IsDefault),
				"lastModifiedRegion": llx.StringDataPtr(p.LastModifiedRegion),
				"lastModifiedAt":     llx.TimeDataPtr(p.LastModifiedTime),
			})
			if err != nil {
				return nil, err
			}
			r.(*mqlAwsConnectAuthenticationProfile).instance = a
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsConnectAuthenticationProfile) describe() (*cntypes.AuthenticationProfile, error) {
	return a.detail.get(func() (*cntypes.AuthenticationProfile, error) {
		instanceID := a.instance.Id.Data
		id := a.Id.Data
		out, err := a.instance.Connect().DescribeAuthenticationProfile(context.Background(), &connect.DescribeAuthenticationProfileInput{InstanceId: &instanceID, AuthenticationProfileId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeAuthenticationProfile")
		}
		if out.AuthenticationProfile == nil {
			return &cntypes.AuthenticationProfile{}, nil
		}
		return out.AuthenticationProfile, nil
	})
}

func (a *mqlAwsConnectAuthenticationProfile) description() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if convert.ToValue(d.Description) == "" {
		connectNull(&a.Description)
		return "", nil
	}
	return *d.Description, nil
}

func (a *mqlAwsConnectAuthenticationProfile) allowedIps() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return stringsToArrayData(d.AllowedIps), nil
}

func (a *mqlAwsConnectAuthenticationProfile) blockedIps() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return stringsToArrayData(d.BlockedIps), nil
}

func connectIntPtr(field *plugin.TValue[int64], v *int32) (int64, error) {
	if v == nil {
		connectNull(field)
		return 0, nil
	}
	return int64(*v), nil
}

func (a *mqlAwsConnectAuthenticationProfile) maxSessionDuration() (int64, error) {
	d, err := a.describe()
	if err != nil {
		return 0, err
	}
	return connectIntPtr(&a.MaxSessionDuration, d.MaxSessionDuration)
}

func (a *mqlAwsConnectAuthenticationProfile) sessionInactivityDuration() (int64, error) {
	d, err := a.describe()
	if err != nil {
		return 0, err
	}
	return connectIntPtr(&a.SessionInactivityDuration, d.SessionInactivityDuration)
}

func (a *mqlAwsConnectAuthenticationProfile) sessionInactivityHandlingEnabled() (bool, error) {
	d, err := a.describe()
	if err != nil {
		return false, err
	}
	if d.SessionInactivityHandlingEnabled == nil {
		connectNull(&a.SessionInactivityHandlingEnabled)
		return false, nil
	}
	return *d.SessionInactivityHandlingEnabled, nil
}

func (a *mqlAwsConnectAuthenticationProfile) createdAt() (*time.Time, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	if d.CreatedTime == nil {
		connectNull(&a.CreatedAt)
	}
	return d.CreatedTime, nil
}

// --- Traffic distribution groups ---

type mqlAwsConnectTrafficDistributionGroupInternal struct {
	instance     *mqlAwsConnectInstance
	detail       connectMemo[*cntypes.TrafficDistributionGroup]
	distribution connectMemo[*connect.GetTrafficDistributionOutput]
}

func (a *mqlAwsConnectTrafficDistributionGroup) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) trafficDistributionGroups() ([]any, error) {
	instanceArn := a.Arn.Data
	res := []any{}
	paginator := connect.NewListTrafficDistributionGroupsPaginator(a.Connect(), &connect.ListTrafficDistributionGroupsInput{InstanceId: &instanceArn})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, connectError(err, "connect:ListTrafficDistributionGroups")
		}
		for _, g := range page.TrafficDistributionGroupSummaryList {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectTrafficDistributionGroup, map[string]*llx.RawData{
				"__id":      llx.StringDataPtr(g.Arn),
				"arn":       llx.StringDataPtr(g.Arn),
				"id":        llx.StringDataPtr(g.Id),
				"name":      llx.StringDataPtr(g.Name),
				"status":    llx.StringData(string(g.Status)),
				"isDefault": llx.BoolData(g.IsDefault),
			})
			if err != nil {
				return nil, err
			}
			r.(*mqlAwsConnectTrafficDistributionGroup).instance = a
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsConnectTrafficDistributionGroup) describe() (*cntypes.TrafficDistributionGroup, error) {
	return a.detail.get(func() (*cntypes.TrafficDistributionGroup, error) {
		id := a.Arn.Data
		out, err := a.instance.Connect().DescribeTrafficDistributionGroup(context.Background(), &connect.DescribeTrafficDistributionGroupInput{TrafficDistributionGroupId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeTrafficDistributionGroup")
		}
		if out.TrafficDistributionGroup == nil {
			return &cntypes.TrafficDistributionGroup{}, nil
		}
		return out.TrafficDistributionGroup, nil
	})
}

func (a *mqlAwsConnectTrafficDistributionGroup) getDistribution() (*connect.GetTrafficDistributionOutput, error) {
	return a.distribution.get(func() (*connect.GetTrafficDistributionOutput, error) {
		id := a.Arn.Data
		out, err := a.instance.Connect().GetTrafficDistribution(context.Background(), &connect.GetTrafficDistributionInput{Id: &id})
		if err != nil {
			return nil, connectError(err, "connect:GetTrafficDistribution")
		}
		return out, nil
	})
}

func (a *mqlAwsConnectTrafficDistributionGroup) description() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if convert.ToValue(d.Description) == "" {
		connectNull(&a.Description)
		return "", nil
	}
	return *d.Description, nil
}

func (a *mqlAwsConnectTrafficDistributionGroup) tags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

// connectTelephonyDistribution maps each region to its share of telephony
// traffic.
func connectTelephonyDistribution(cfg *cntypes.TelephonyConfig) map[string]any {
	res := map[string]any{}
	if cfg == nil {
		return res
	}
	for _, d := range cfg.Distributions {
		if r := convert.ToValue(d.Region); r != "" {
			res[r] = int64(d.Percentage)
		}
	}
	return res
}

// connectSignInDistribution maps each region to whether agents may sign in
// there.
func connectSignInDistribution(cfg *cntypes.SignInConfig) map[string]any {
	res := map[string]any{}
	if cfg == nil {
		return res
	}
	for _, d := range cfg.Distributions {
		if r := convert.ToValue(d.Region); r != "" {
			res[r] = d.Enabled
		}
	}
	return res
}

func (a *mqlAwsConnectTrafficDistributionGroup) telephonyDistribution() (map[string]any, error) {
	out, err := a.getDistribution()
	if err != nil {
		return nil, err
	}
	return connectTelephonyDistribution(out.TelephonyConfig), nil
}

// connectChannelsDistribution maps each region to whether it takes
// non-voice contact channels.
func connectChannelsDistribution(cfg *cntypes.ChannelsConfig) map[string]any {
	res := map[string]any{}
	if cfg == nil {
		return res
	}
	for _, d := range cfg.Distributions {
		if r := convert.ToValue(d.Region); r != "" {
			res[r] = d.Enabled
		}
	}
	return res
}

func (a *mqlAwsConnectTrafficDistributionGroup) channelsDistribution() (map[string]any, error) {
	out, err := a.getDistribution()
	if err != nil {
		return nil, err
	}
	return connectChannelsDistribution(out.ChannelsConfig), nil
}

func (a *mqlAwsConnectTrafficDistributionGroup) signInDistribution() (map[string]any, error) {
	out, err := a.getDistribution()
	if err != nil {
		return nil, err
	}
	return connectSignInDistribution(out.SignInConfig), nil
}

// --- Amazon Q in Connect integrations ---

// qConnectRoot returns the aws.qConnect resource.
func qConnectRoot(runtime *plugin.Runtime) (*mqlAwsQConnect, error) {
	res, err := NewResource(runtime, ResourceAwsQConnect, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsQConnect), nil
}

func (a *mqlAwsConnectIntegrationAssociation) qConnectAssistant() (*mqlAwsQConnectAssistant, error) {
	var res *mqlAwsQConnectAssistant
	if a.IntegrationType.Data == string(cntypes.IntegrationTypeWisdomAssistant) && a.IntegrationArn.Data != "" {
		root, err := qConnectRoot(a.MqlRuntime)
		if err != nil {
			return nil, err
		}
		list := root.GetAssistants()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, r := range list.Data {
			if as := r.(*mqlAwsQConnectAssistant); as.Arn.Data == a.IntegrationArn.Data {
				res = as
				break
			}
		}
	}
	if res == nil {
		connectNull(&a.QConnectAssistant)
	}
	return res, nil
}

func (a *mqlAwsConnectIntegrationAssociation) qConnectKnowledgeBase() (*mqlAwsQConnectKnowledgeBase, error) {
	var res *mqlAwsQConnectKnowledgeBase
	if a.IntegrationType.Data == string(cntypes.IntegrationTypeWisdomKnowledgeBase) && a.IntegrationArn.Data != "" {
		root, err := qConnectRoot(a.MqlRuntime)
		if err != nil {
			return nil, err
		}
		list := root.GetKnowledgeBases()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, r := range list.Data {
			if kb := r.(*mqlAwsQConnectKnowledgeBase); kb.Arn.Data == a.IntegrationArn.Data {
				res = kb
				break
			}
		}
	}
	if res == nil {
		connectNull(&a.QConnectKnowledgeBase)
	}
	return res, nil
}

// --- Flows ---

type mqlAwsConnectContactFlowInternal struct {
	instance *mqlAwsConnectInstance
	detail   connectMemo[*cntypes.ContactFlow]
}

func (a *mqlAwsConnectContactFlow) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) contactFlows() ([]any, error) {
	return a.flows.get(func() ([]any, error) {
		id := a.Id.Data
		res := []any{}
		paginator := connect.NewListContactFlowsPaginator(a.Connect(), &connect.ListContactFlowsInput{InstanceId: &id})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, connectError(err, "connect:ListContactFlows")
			}
			for _, f := range page.ContactFlowSummaryList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectContactFlow, map[string]*llx.RawData{
					"__id":   llx.StringDataPtr(f.Arn),
					"arn":    llx.StringDataPtr(f.Arn),
					"id":     llx.StringDataPtr(f.Id),
					"name":   llx.StringDataPtr(f.Name),
					"type":   llx.StringData(string(f.ContactFlowType)),
					"state":  llx.StringData(string(f.ContactFlowState)),
					"status": llx.StringData(string(f.ContactFlowStatus)),
				})
				if err != nil {
					return nil, err
				}
				r.(*mqlAwsConnectContactFlow).instance = a
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsConnectInstance) contactFlowByID(id string) (*mqlAwsConnectContactFlow, error) {
	if id == "" {
		return nil, nil
	}
	flows, err := a.contactFlows()
	if err != nil {
		return nil, err
	}
	for _, f := range flows {
		if cf := f.(*mqlAwsConnectContactFlow); cf.Id.Data == id {
			return cf, nil
		}
	}
	return nil, nil
}

func (a *mqlAwsConnectContactFlow) describe() (*cntypes.ContactFlow, error) {
	return a.detail.get(func() (*cntypes.ContactFlow, error) {
		instanceID := a.instance.Id.Data
		id := a.Id.Data
		out, err := a.instance.Connect().DescribeContactFlow(context.Background(), &connect.DescribeContactFlowInput{InstanceId: &instanceID, ContactFlowId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeContactFlow")
		}
		if out.ContactFlow == nil {
			return &cntypes.ContactFlow{}, nil
		}
		return out.ContactFlow, nil
	})
}

func connectStr(field *plugin.TValue[string], v *string) (string, error) {
	if convert.ToValue(v) == "" {
		connectNull(field)
		return "", nil
	}
	return *v, nil
}

func (a *mqlAwsConnectContactFlow) description() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	return connectStr(&a.Description, d.Description)
}

func (a *mqlAwsConnectContactFlow) lastModifiedRegion() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	return connectStr(&a.LastModifiedRegion, d.LastModifiedRegion)
}

func (a *mqlAwsConnectContactFlow) lastModifiedAt() (*time.Time, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	if d.LastModifiedTime == nil {
		connectNull(&a.LastModifiedAt)
	}
	return d.LastModifiedTime, nil
}

func (a *mqlAwsConnectContactFlow) tags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

// --- Queues ---

type mqlAwsConnectQueueInternal struct {
	instance *mqlAwsConnectInstance
	detail   connectMemo[*cntypes.Queue]
}

func (a *mqlAwsConnectQueue) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) queues() ([]any, error) {
	return a.queueList.get(func() ([]any, error) {
		id := a.Id.Data
		res := []any{}
		// Agent queues, one per user, are left out: they carry no configuration.
		paginator := connect.NewListQueuesPaginator(a.Connect(), &connect.ListQueuesInput{InstanceId: &id, QueueTypes: []cntypes.QueueType{cntypes.QueueTypeStandard}})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, connectError(err, "connect:ListQueues")
			}
			for _, q := range page.QueueSummaryList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectQueue, map[string]*llx.RawData{
					"__id":               llx.StringDataPtr(q.Arn),
					"arn":                llx.StringDataPtr(q.Arn),
					"id":                 llx.StringDataPtr(q.Id),
					"name":               llx.StringDataPtr(q.Name),
					"lastModifiedRegion": llx.StringDataPtr(q.LastModifiedRegion),
					"lastModifiedAt":     llx.TimeDataPtr(q.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				r.(*mqlAwsConnectQueue).instance = a
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsConnectInstance) queuesByID(ids []string) ([]any, error) {
	res := []any{}
	if len(ids) == 0 {
		return res, nil
	}
	queues, err := a.queues()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		for _, q := range queues {
			if qq := q.(*mqlAwsConnectQueue); qq.Id.Data == id {
				res = append(res, qq)
				break
			}
		}
	}
	return res, nil
}

func (a *mqlAwsConnectQueue) describe() (*cntypes.Queue, error) {
	return a.detail.get(func() (*cntypes.Queue, error) {
		instanceID := a.instance.Id.Data
		id := a.Id.Data
		out, err := a.instance.Connect().DescribeQueue(context.Background(), &connect.DescribeQueueInput{InstanceId: &instanceID, QueueId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeQueue")
		}
		if out.Queue == nil {
			return &cntypes.Queue{}, nil
		}
		return out.Queue, nil
	})
}

func (a *mqlAwsConnectQueue) description() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	return connectStr(&a.Description, d.Description)
}

func (a *mqlAwsConnectQueue) status() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	s := string(d.Status)
	return connectStr(&a.Status, &s)
}

func (a *mqlAwsConnectQueue) maxContacts() (int64, error) {
	d, err := a.describe()
	if err != nil {
		return 0, err
	}
	return connectIntPtr(&a.MaxContacts, d.MaxContacts)
}

func (a *mqlAwsConnectQueue) outboundCallerIdName() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if d.OutboundCallerConfig == nil {
		return connectStr(&a.OutboundCallerIdName, nil)
	}
	return connectStr(&a.OutboundCallerIdName, d.OutboundCallerConfig.OutboundCallerIdName)
}

func (a *mqlAwsConnectQueue) outboundFlow() (*mqlAwsConnectContactFlow, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	var flowID string
	if d.OutboundCallerConfig != nil {
		flowID = convert.ToValue(d.OutboundCallerConfig.OutboundFlowId)
	}
	f, err := a.instance.contactFlowByID(flowID)
	if err != nil {
		return nil, err
	}
	if f == nil {
		connectNull(&a.OutboundFlow)
	}
	return f, nil
}

func (a *mqlAwsConnectQueue) tags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

// --- Routing profiles ---

type mqlAwsConnectRoutingProfileInternal struct {
	instance *mqlAwsConnectInstance
	detail   connectMemo[*cntypes.RoutingProfile]
}

func (a *mqlAwsConnectRoutingProfile) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsConnectInstance) routingProfiles() ([]any, error) {
	return a.routing.get(func() ([]any, error) {
		id := a.Id.Data
		res := []any{}
		paginator := connect.NewListRoutingProfilesPaginator(a.Connect(), &connect.ListRoutingProfilesInput{InstanceId: &id})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, connectError(err, "connect:ListRoutingProfiles")
			}
			for _, p := range page.RoutingProfileSummaryList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsConnectRoutingProfile, map[string]*llx.RawData{
					"__id":               llx.StringDataPtr(p.Arn),
					"arn":                llx.StringDataPtr(p.Arn),
					"id":                 llx.StringDataPtr(p.Id),
					"name":               llx.StringDataPtr(p.Name),
					"lastModifiedRegion": llx.StringDataPtr(p.LastModifiedRegion),
					"lastModifiedAt":     llx.TimeDataPtr(p.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				r.(*mqlAwsConnectRoutingProfile).instance = a
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsConnectRoutingProfile) describe() (*cntypes.RoutingProfile, error) {
	return a.detail.get(func() (*cntypes.RoutingProfile, error) {
		instanceID := a.instance.Id.Data
		id := a.Id.Data
		out, err := a.instance.Connect().DescribeRoutingProfile(context.Background(), &connect.DescribeRoutingProfileInput{InstanceId: &instanceID, RoutingProfileId: &id})
		if err != nil {
			return nil, connectError(err, "connect:DescribeRoutingProfile")
		}
		if out.RoutingProfile == nil {
			return &cntypes.RoutingProfile{}, nil
		}
		return out.RoutingProfile, nil
	})
}

func (a *mqlAwsConnectRoutingProfile) description() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	return connectStr(&a.Description, d.Description)
}

func (a *mqlAwsConnectRoutingProfile) isDefault() (bool, error) {
	d, err := a.describe()
	if err != nil {
		return false, err
	}
	return d.IsDefault, nil
}

func (a *mqlAwsConnectRoutingProfile) defaultOutboundQueue() (*mqlAwsConnectQueue, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	var res *mqlAwsConnectQueue
	if id := convert.ToValue(d.DefaultOutboundQueueId); id != "" {
		list, err := a.instance.queuesByID([]string{id})
		if err != nil {
			return nil, err
		}
		if len(list) == 1 {
			res = list[0].(*mqlAwsConnectQueue)
		}
	}
	if res == nil {
		connectNull(&a.DefaultOutboundQueue)
	}
	return res, nil
}

func (a *mqlAwsConnectRoutingProfile) queues() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return a.instance.queuesByID(d.AssociatedQueueIds)
}

func (a *mqlAwsConnectRoutingProfile) numberOfAssociatedUsers() (int64, error) {
	d, err := a.describe()
	if err != nil {
		return 0, err
	}
	if d.NumberOfAssociatedUsers == nil {
		connectNull(&a.NumberOfAssociatedUsers)
		return 0, nil
	}
	return *d.NumberOfAssociatedUsers, nil
}

// connectMediaConcurrencies maps each channel to the number of its contacts
// an agent handles at once.
func connectMediaConcurrencies(mcs []cntypes.MediaConcurrency) map[string]any {
	res := map[string]any{}
	for _, mc := range mcs {
		if mc.Channel == "" || mc.Concurrency == nil {
			continue
		}
		res[string(mc.Channel)] = int64(*mc.Concurrency)
	}
	return res
}

func (a *mqlAwsConnectRoutingProfile) mediaConcurrencies() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return connectMediaConcurrencies(d.MediaConcurrencies), nil
}

func (a *mqlAwsConnectRoutingProfile) agentAvailabilityTimer() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	s := string(d.AgentAvailabilityTimer)
	return connectStr(&a.AgentAvailabilityTimer, &s)
}

func (a *mqlAwsConnectRoutingProfile) tags() (map[string]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

func (a *mqlAwsConnectUser) routingProfile() (*mqlAwsConnectRoutingProfile, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	var res *mqlAwsConnectRoutingProfile
	if id := convert.ToValue(d.RoutingProfileId); id != "" {
		profiles, err := a.instance.routingProfiles()
		if err != nil {
			return nil, err
		}
		for _, p := range profiles {
			if rp := p.(*mqlAwsConnectRoutingProfile); rp.Id.Data == id {
				res = rp
				break
			}
		}
	}
	if res == nil {
		connectNull(&a.RoutingProfile)
	}
	return res, nil
}
