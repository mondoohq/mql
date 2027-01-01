// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	v3 "github.com/exoscale/egoscale/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The predefined S3 groups an ACL can grant to. A grantee is matched by the
// last path segment of its URI, so the AWS form
// (http://acs.amazonaws.com/groups/global/AllUsers) and the same group under
// another host both count.
const (
	aclGroupAllUsers           = "/AllUsers"
	aclGroupAuthenticatedUsers = "/AuthenticatedUsers"
)

type mqlExoscaleSosBucketInternal struct {
	// cacheEndpoint is the Object Storage endpoint of the bucket's zone.
	cacheEndpoint string

	aclOnce  sync.Once
	cacheACL []s3types.Grant
	aclErr   error

	versioningOnce  sync.Once
	cacheVersioning s3types.BucketVersioningStatus
	versioningErr   error

	lockOnce   sync.Once
	lockConfig *s3types.ObjectLockConfiguration
	lockErr    error
}

// sosBucket is a listed bucket with the Object Storage endpoint of its zone.
type sosBucket struct {
	usage    v3.SOSBucketUsage
	endpoint string
}

func (r *mqlExoscale) sosBuckets() ([]any, error) {
	c := conn(r.MqlRuntime)
	zones, err := c.Zones()
	if err != nil {
		return nil, classifyError(err, "list-zones")
	}
	// One call lists the buckets of every zone.
	res, err := c.Client().ListSOSBucketsUsage(ctx())
	if err != nil {
		return nil, classifyError(err, "list-sos-buckets-usage")
	}

	buckets := bucketsInZones(res.SOSBucketsUsage, zones)
	out := make([]any, 0, len(buckets))
	for _, b := range buckets {
		zone := string(b.usage.ZoneName)
		res, err := CreateResource(r.MqlRuntime, "exoscale.sos.bucket", map[string]*llx.RawData{
			"__id":      llx.StringData(sosBucketID(zone, b.usage.Name)),
			"name":      llx.StringData(b.usage.Name),
			"zone":      llx.StringData(zone),
			"sizeBytes": llx.IntData(b.usage.Size),
			"createdAt": timeData(b.usage.CreatedAT),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlExoscaleSosBucket).cacheEndpoint = b.endpoint
		out = append(out, res)
	}
	return out, nil
}

func sosBucketID(zone, name string) string {
	return "exoscale.sos.bucket/" + zone + "/" + name
}

// bucketsInZones keeps the buckets stored in one of the zones the connection
// queries and pairs each with its zone's Object Storage endpoint. A bucket
// without a name is dropped: the name is its identity, and every per-bucket
// call needs it.
func bucketsInZones(usage []v3.SOSBucketUsage, zones []v3.Zone) []sosBucket {
	out := make([]sosBucket, 0, len(usage))
	for _, u := range usage {
		if u.Name == "" {
			continue
		}
		idx := slices.IndexFunc(zones, func(z v3.Zone) bool { return z.Name == u.ZoneName })
		if idx < 0 {
			log.Debug().Str("bucket", u.Name).Str("zone", string(u.ZoneName)).Msg("exoscale> skipping bucket outside the queried zones")
			continue
		}
		out = append(out, sosBucket{usage: u, endpoint: string(zones[idx].SOSEndpoint)})
	}
	return out
}

func (r *mqlExoscaleSosBucket) s3() *s3.Client {
	return conn(r.MqlRuntime).S3Client(r.Zone.Data, r.cacheEndpoint)
}

// classifyS3Error turns a failed Object Storage call into an llx error kind
// (ADR 046) by what the service answered. A failure without an answer stays
// unclassified. The asset scope is not set on a credential failure: the same
// key already authenticated against the Exoscale API, so only the Object
// Storage fields are known to fail.
func classifyS3Error(err error) error {
	if err == nil {
		return nil
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		// A 403 like every denial, but the credentials are what failed.
		switch apiErr.ErrorCode() {
		case "InvalidAccessKeyId", "SignatureDoesNotMatch":
			return llx.Unauthenticated(err)
		}
	}
	var resp *smithyhttp.ResponseError
	if errors.As(err, &resp) && resp.Response != nil && resp.Response.Response != nil {
		return plugin.ClassifyHTTPStatus(err, resp.HTTPStatusCode(), resp.Response.Header)
	}
	return err
}

// isS3Code reports an S3 error answer with one of the given codes.
func isS3Code(err error, codes ...string) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return slices.Contains(codes, apiErr.ErrorCode())
}

func getBucketACL(cl *s3.Client, bucket string) ([]s3types.Grant, error) {
	out, err := cl.GetBucketAcl(ctx(), &s3.GetBucketAclInput{Bucket: &bucket})
	if err != nil {
		return nil, classifyS3Error(err)
	}
	return out.Grants, nil
}

// fetchACL reads the bucket ACL once; it feeds aclGrants and every acl*
// predicate. A failed read is an error for each of them: an unread ACL says
// nothing about who has access.
func (r *mqlExoscaleSosBucket) fetchACL() ([]s3types.Grant, error) {
	r.aclOnce.Do(func() {
		r.cacheACL, r.aclErr = getBucketACL(r.s3(), r.Name.Data)
	})
	return r.cacheACL, r.aclErr
}

func (r *mqlExoscaleSosBucket) aclGrants() ([]any, error) {
	grants, err := r.fetchACL()
	if err != nil {
		return nil, err
	}
	return grantsToDicts(grants), nil
}

func grantsToDicts(grants []s3types.Grant) []any {
	out := make([]any, 0, len(grants))
	for _, g := range grants {
		grantee := map[string]any{}
		if g.Grantee != nil {
			grantee["type"] = string(g.Grantee.Type)
			grantee["id"] = aws.ToString(g.Grantee.ID)
			grantee["displayName"] = aws.ToString(g.Grantee.DisplayName)
			grantee["uri"] = aws.ToString(g.Grantee.URI)
		}
		out = append(out, map[string]any{
			"permission": string(g.Permission),
			"grantee":    grantee,
		})
	}
	return out
}

// aclGrantsGroup reports a grant to the predefined group that carries one of
// the permissions, or any permission when none is named. The grantee is
// matched by its URI alone, so a grant whose type the service left out still
// counts.
func aclGrantsGroup(grants []s3types.Grant, group string, permissions ...s3types.Permission) bool {
	for _, g := range grants {
		if g.Grantee == nil || !strings.HasSuffix(aws.ToString(g.Grantee.URI), group) {
			continue
		}
		if len(permissions) == 0 || slices.Contains(permissions, g.Permission) {
			return true
		}
	}
	return false
}

func aclPubliclyReadable(grants []s3types.Grant) bool {
	return aclGrantsGroup(grants, aclGroupAllUsers, s3types.PermissionRead, s3types.PermissionFullControl)
}

func aclPubliclyWritable(grants []s3types.Grant) bool {
	return aclGrantsGroup(grants, aclGroupAllUsers, s3types.PermissionWrite, s3types.PermissionWriteAcp, s3types.PermissionFullControl)
}

func (r *mqlExoscaleSosBucket) aclPubliclyReadable() (bool, error) {
	grants, err := r.fetchACL()
	if err != nil {
		return false, err
	}
	return aclPubliclyReadable(grants), nil
}

func (r *mqlExoscaleSosBucket) aclPubliclyWritable() (bool, error) {
	grants, err := r.fetchACL()
	if err != nil {
		return false, err
	}
	return aclPubliclyWritable(grants), nil
}

func (r *mqlExoscaleSosBucket) aclGrantsAuthenticatedUsers() (bool, error) {
	grants, err := r.fetchACL()
	if err != nil {
		return false, err
	}
	return aclGrantsGroup(grants, aclGroupAuthenticatedUsers), nil
}

func getBucketVersioning(cl *s3.Client, bucket string) (s3types.BucketVersioningStatus, error) {
	out, err := cl.GetBucketVersioning(ctx(), &s3.GetBucketVersioningInput{Bucket: &bucket})
	if err != nil {
		return "", classifyS3Error(err)
	}
	return out.Status, nil
}

// fetchVersioning reads the versioning state once. A bucket that never had
// versioning configured answers without a status.
func (r *mqlExoscaleSosBucket) fetchVersioning() (s3types.BucketVersioningStatus, error) {
	r.versioningOnce.Do(func() {
		r.cacheVersioning, r.versioningErr = getBucketVersioning(r.s3(), r.Name.Data)
	})
	return r.cacheVersioning, r.versioningErr
}

func (r *mqlExoscaleSosBucket) versioningStatus() (string, error) {
	status, err := r.fetchVersioning()
	if err != nil {
		return "", err
	}
	if status == "" {
		r.VersioningStatus.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return string(status), nil
}

func (r *mqlExoscaleSosBucket) versioningEnabled() (bool, error) {
	status, err := r.fetchVersioning()
	if err != nil {
		return false, err
	}
	return status == s3types.BucketVersioningStatusEnabled, nil
}

// getObjectLock returns the bucket's object lock configuration, or nil when
// the bucket has none. Only the S3 answer for a missing configuration is an
// absence; every other failure is an error.
func getObjectLock(cl *s3.Client, bucket string) (*s3types.ObjectLockConfiguration, error) {
	out, err := cl.GetObjectLockConfiguration(ctx(), &s3.GetObjectLockConfigurationInput{Bucket: &bucket})
	if err != nil {
		if isS3Code(err, "ObjectLockConfigurationNotFoundError") {
			return nil, nil
		}
		return nil, classifyS3Error(err)
	}
	return out.ObjectLockConfiguration, nil
}

// fetchObjectLock reads the object lock configuration once; it feeds every
// objectLock* field.
func (r *mqlExoscaleSosBucket) fetchObjectLock() (*s3types.ObjectLockConfiguration, error) {
	r.lockOnce.Do(func() {
		r.lockConfig, r.lockErr = getObjectLock(r.s3(), r.Name.Data)
	})
	return r.lockConfig, r.lockErr
}

func objectLockEnabled(cfg *s3types.ObjectLockConfiguration) bool {
	return cfg != nil && cfg.ObjectLockEnabled == s3types.ObjectLockEnabledEnabled
}

// defaultRetention returns the default retention rule of an object lock
// configuration, or nil when object lock is not enabled or has no such rule.
func defaultRetention(cfg *s3types.ObjectLockConfiguration) *s3types.DefaultRetention {
	if !objectLockEnabled(cfg) || cfg.Rule == nil {
		return nil
	}
	return cfg.Rule.DefaultRetention
}

func (r *mqlExoscaleSosBucket) objectLockEnabled() (bool, error) {
	cfg, err := r.fetchObjectLock()
	if err != nil {
		return false, err
	}
	return objectLockEnabled(cfg), nil
}

func (r *mqlExoscaleSosBucket) objectLockDefaultMode() (string, error) {
	cfg, err := r.fetchObjectLock()
	if err != nil {
		return "", err
	}
	if ret := defaultRetention(cfg); ret != nil && ret.Mode != "" {
		return string(ret.Mode), nil
	}
	r.ObjectLockDefaultMode.State = plugin.StateIsSet | plugin.StateIsNull
	return "", nil
}

func (r *mqlExoscaleSosBucket) objectLockDefaultRetentionDays() (int64, error) {
	cfg, err := r.fetchObjectLock()
	if err != nil {
		return 0, err
	}
	if ret := defaultRetention(cfg); ret != nil && ret.Days != nil {
		return int64(*ret.Days), nil
	}
	r.ObjectLockDefaultRetentionDays.State = plugin.StateIsSet | plugin.StateIsNull
	return 0, nil
}

func (r *mqlExoscaleSosBucket) objectLockDefaultRetentionYears() (int64, error) {
	cfg, err := r.fetchObjectLock()
	if err != nil {
		return 0, err
	}
	if ret := defaultRetention(cfg); ret != nil && ret.Years != nil {
		return int64(*ret.Years), nil
	}
	r.ObjectLockDefaultRetentionYears.State = plugin.StateIsSet | plugin.StateIsNull
	return 0, nil
}

// getBucketCors returns the bucket's CORS rules. Only the S3 answer for a
// missing CORS configuration is an empty list; every other failure is an
// error.
func getBucketCors(cl *s3.Client, bucket string) ([]any, error) {
	out, err := cl.GetBucketCors(ctx(), &s3.GetBucketCorsInput{Bucket: &bucket})
	if err != nil {
		if isS3Code(err, "NoSuchCORSConfiguration") {
			return []any{}, nil
		}
		return nil, classifyS3Error(err)
	}
	return corsToDicts(out.CORSRules), nil
}

func corsToDicts(rules []s3types.CORSRule) []any {
	out := make([]any, 0, len(rules))
	for _, c := range rules {
		rule := map[string]any{
			"allowedHeaders": strsToAny(c.AllowedHeaders),
			"allowedMethods": strsToAny(c.AllowedMethods),
			"allowedOrigins": strsToAny(c.AllowedOrigins),
			"exposeHeaders":  strsToAny(c.ExposeHeaders),
		}
		if c.MaxAgeSeconds != nil {
			rule["maxAgeSeconds"] = int64(*c.MaxAgeSeconds)
		}
		out = append(out, rule)
	}
	return out
}

func (r *mqlExoscaleSosBucket) corsRules() ([]any, error) {
	return getBucketCors(r.s3(), r.Name.Data)
}

func strsToAny(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}
