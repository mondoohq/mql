// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/scaleway/connection"
)

// bucketPartition is one Object Storage listing: buckets are listed per
// region and per project.
type bucketPartition struct {
	region    scw.Region
	projectID string
}

func (p bucketPartition) String() string { return string(p.region) + "/" + p.projectID }

type listedBucket struct {
	partition bucketPartition
	bucket    s3types.Bucket
}

type mqlScalewayObjectBucketInternal struct {
	cacheProjectID string
	aclOnce        sync.Once
	aclOut         *s3.GetBucketAclOutput
	aclErr         error
	lockOnce       sync.Once
	lockConfig     *s3types.ObjectLockConfiguration
	lockErr        error
	encryptionOnce sync.Once
	encryptionAlgo string
	encryptionErr  error
}

func (r *mqlScaleway) objectBuckets() ([]any, error) {
	c := conn(r.MqlRuntime)
	regions, err := c.Regions(scw.AllRegions)
	if err != nil {
		return nil, err
	}
	projects := r.GetProjects()
	if projects.Error != nil {
		return nil, projects.Error
	}
	var partitions []bucketPartition
	for _, rg := range regions {
		for _, p := range projects.Data {
			partitions = append(partitions, bucketPartition{region: rg, projectID: p.(*mqlScalewayProject).Id.Data})
		}
	}

	buckets, err := listPartitions(partitions, permObjectReadOnly, func(p bucketPartition) ([]listedBucket, error) {
		var out []listedBucket
		paginator := s3.NewListBucketsPaginator(c.S3Client(string(p.region), p.projectID), &s3.ListBucketsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, b := range namedBuckets(page.Buckets) {
				out = append(out, listedBucket{partition: p, bucket: b})
			}
		}
		return out, nil
	})
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(buckets))
	for _, b := range buckets {
		res, err := CreateResource(r.MqlRuntime, "scaleway.object.bucket", bucketArgs(string(b.partition.region), b.bucket))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayObjectBucket).cacheProjectID = b.partition.projectID
		out = append(out, res)
	}
	return out, nil
}

// namedBuckets drops buckets the listing returns without a name. A bucket's
// name is its identity (its __id and every per-bucket call use it), so a
// nameless entry cannot be queried, and two of them in one region would share
// a cache entry.
func namedBuckets(buckets []s3types.Bucket) []s3types.Bucket {
	out := make([]s3types.Bucket, 0, len(buckets))
	for _, b := range buckets {
		if strPtr(b.Name) == "" {
			continue
		}
		out = append(out, b)
	}
	return out
}

func bucketArgs(region string, b s3types.Bucket) map[string]*llx.RawData {
	name := strPtr(b.Name)
	return map[string]*llx.RawData{
		"__id":        llx.StringData("scaleway.object.bucket/" + region + "/" + name),
		"name":        llx.StringData(name),
		"region":      llx.StringData(region),
		"endpoint":    llx.StringData("https://" + name + ".s3." + region + ".scw.cloud"),
		"apiEndpoint": llx.StringData(connection.S3Endpoint(region)),
		"createdAt":   llx.TimeDataPtr(b.CreationDate),
	}
}

func (r *mqlScalewayObjectBucket) s3() *s3.Client {
	return conn(r.MqlRuntime).S3Client(r.Region.Data, r.cacheProjectID)
}

func (r *mqlScalewayObjectBucket) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayObjectBucket) tags() (map[string]any, error) {
	out, err := r.s3().GetBucketTagging(context.Background(), &s3.GetBucketTaggingInput{Bucket: &r.Name.Data})
	if err != nil {
		if isS3Code(err, "NoSuchTagSet", "NoSuchTagSetError") {
			return map[string]any{}, nil
		}
		return nil, classifyError(err, permObjectReadOnly)
	}
	tags := make(map[string]any, len(out.TagSet))
	for _, t := range out.TagSet {
		tags[strPtr(t.Key)] = strPtr(t.Value)
	}
	return tags, nil
}

func (r *mqlScalewayObjectBucket) versioningEnabled() (bool, error) {
	out, err := r.s3().GetBucketVersioning(context.Background(), &s3.GetBucketVersioningInput{Bucket: &r.Name.Data})
	if err != nil {
		return false, classifyError(err, permObjectReadOnly)
	}
	return out.Status == s3types.BucketVersioningStatusEnabled, nil
}

// fetchObjectLock returns the bucket's object lock configuration, or nil when
// the bucket has none. One call feeds every objectLock* field.
func (r *mqlScalewayObjectBucket) fetchObjectLock() (*s3types.ObjectLockConfiguration, error) {
	r.lockOnce.Do(func() {
		out, err := r.s3().GetObjectLockConfiguration(context.Background(), &s3.GetObjectLockConfigurationInput{Bucket: &r.Name.Data})
		if err != nil {
			if !isS3Code(err, "ObjectLockConfigurationNotFoundError") {
				r.lockErr = classifyError(err, permObjectReadOnly)
			}
			return
		}
		r.lockConfig = out.ObjectLockConfiguration
	})
	return r.lockConfig, r.lockErr
}

func (r *mqlScalewayObjectBucket) objectLockEnabled() (bool, error) {
	cfg, err := r.fetchObjectLock()
	if err != nil {
		return false, err
	}
	return cfg != nil && cfg.ObjectLockEnabled == s3types.ObjectLockEnabledEnabled, nil
}

// defaultRetention returns the default retention rule of an object lock
// configuration, or nil when object lock is not enabled or has no such rule.
func defaultRetention(cfg *s3types.ObjectLockConfiguration) *s3types.DefaultRetention {
	if cfg == nil || cfg.ObjectLockEnabled != s3types.ObjectLockEnabledEnabled || cfg.Rule == nil {
		return nil
	}
	return cfg.Rule.DefaultRetention
}

func (r *mqlScalewayObjectBucket) objectLockDefaultMode() (string, error) {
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

func (r *mqlScalewayObjectBucket) objectLockDefaultRetentionDays() (int64, error) {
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

func (r *mqlScalewayObjectBucket) objectLockDefaultRetentionYears() (int64, error) {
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

// fetchDefaultEncryption returns the algorithm of the bucket's default
// encryption, or "" when the bucket has no default encryption rule.
func (r *mqlScalewayObjectBucket) fetchDefaultEncryption() (string, error) {
	r.encryptionOnce.Do(func() {
		out, err := r.s3().GetBucketEncryption(context.Background(), &s3.GetBucketEncryptionInput{Bucket: &r.Name.Data})
		if err != nil {
			if !isS3Code(err, "ServerSideEncryptionConfigurationNotFoundError") {
				r.encryptionErr = classifyError(err, permObjectReadOnly)
			}
			return
		}
		r.encryptionAlgo = defaultEncryptionAlgorithm(out.ServerSideEncryptionConfiguration)
	})
	return r.encryptionAlgo, r.encryptionErr
}

// defaultEncryptionAlgorithm returns the algorithm of the first default
// encryption rule that names one, or "" when no rule does.
func defaultEncryptionAlgorithm(cfg *s3types.ServerSideEncryptionConfiguration) string {
	if cfg == nil {
		return ""
	}
	for _, rule := range cfg.Rules {
		if d := rule.ApplyServerSideEncryptionByDefault; d != nil && d.SSEAlgorithm != "" {
			return string(d.SSEAlgorithm)
		}
	}
	return ""
}

func (r *mqlScalewayObjectBucket) defaultEncryptionEnabled() (bool, error) {
	algo, err := r.fetchDefaultEncryption()
	if err != nil {
		return false, err
	}
	return algo != "", nil
}

func (r *mqlScalewayObjectBucket) defaultEncryptionAlgorithm() (string, error) {
	algo, err := r.fetchDefaultEncryption()
	if err != nil {
		return "", err
	}
	if algo == "" {
		r.DefaultEncryptionAlgorithm.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return algo, nil
}

func (r *mqlScalewayObjectBucket) fetchACL() (*s3.GetBucketAclOutput, error) {
	r.aclOnce.Do(func() {
		r.aclOut, r.aclErr = r.s3().GetBucketAcl(context.Background(), &s3.GetBucketAclInput{Bucket: &r.Name.Data})
		r.aclErr = classifyError(r.aclErr, permObjectReadOnly)
	})
	return r.aclOut, r.aclErr
}

func (r *mqlScalewayObjectBucket) aclOwner() (any, error) {
	acl, err := r.fetchACL()
	if err != nil {
		return nil, err
	}
	if acl.Owner == nil {
		r.AclOwner.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return map[string]any{"id": strPtr(acl.Owner.ID), "displayName": strPtr(acl.Owner.DisplayName)}, nil
}

func (r *mqlScalewayObjectBucket) aclGrants() ([]any, error) {
	acl, err := r.fetchACL()
	if err != nil {
		return nil, err
	}
	return grantsToDicts(acl.Grants), nil
}

func grantsToDicts(grants []s3types.Grant) []any {
	out := make([]any, 0, len(grants))
	for _, g := range grants {
		grantee := map[string]any{}
		if g.Grantee != nil {
			grantee["type"] = string(g.Grantee.Type)
			grantee["id"] = strPtr(g.Grantee.ID)
			grantee["displayName"] = strPtr(g.Grantee.DisplayName)
			grantee["uri"] = strPtr(g.Grantee.URI)
		}
		out = append(out, map[string]any{
			"permission": string(g.Permission),
			"grantee":    grantee,
		})
	}
	return out
}

func (r *mqlScalewayObjectBucket) policy() (any, error) {
	out, err := r.s3().GetBucketPolicy(context.Background(), &s3.GetBucketPolicyInput{Bucket: &r.Name.Data})
	if err != nil {
		if isS3Code(err, "NoSuchBucketPolicy") {
			r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, classifyError(err, permObjectReadOnly)
	}
	doc, err := parsePolicy(strPtr(out.Policy))
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	return doc, nil
}

func parsePolicy(raw string) (map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func (r *mqlScalewayObjectBucket) corsRules() ([]any, error) {
	out, err := r.s3().GetBucketCors(context.Background(), &s3.GetBucketCorsInput{Bucket: &r.Name.Data})
	if err != nil {
		if isS3Code(err, "NoSuchCORSConfiguration") {
			return []any{}, nil
		}
		return nil, classifyError(err, permObjectReadOnly)
	}
	rules := make([]any, 0, len(out.CORSRules))
	for _, c := range out.CORSRules {
		rule := map[string]any{
			"allowedHeaders": strsToAny(c.AllowedHeaders),
			"allowedMethods": strsToAny(c.AllowedMethods),
			"allowedOrigins": strsToAny(c.AllowedOrigins),
			"exposeHeaders":  strsToAny(c.ExposeHeaders),
		}
		if c.MaxAgeSeconds != nil {
			rule["maxAgeSeconds"] = int64(*c.MaxAgeSeconds)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func (r *mqlScalewayObjectBucket) lifecycleRules() ([]any, error) {
	out, err := r.s3().GetBucketLifecycleConfiguration(context.Background(), &s3.GetBucketLifecycleConfigurationInput{Bucket: &r.Name.Data})
	if err != nil {
		if isS3Code(err, "NoSuchLifecycleConfiguration") {
			return []any{}, nil
		}
		return nil, classifyError(err, permObjectReadOnly)
	}
	return lifecycleToDicts(out.Rules), nil
}

func lifecycleToDicts(rules []s3types.LifecycleRule) []any {
	out := make([]any, 0, len(rules))
	for _, lr := range rules {
		rule := map[string]any{
			"id":      strPtr(lr.ID),
			"enabled": lr.Status == s3types.ExpirationStatusEnabled,
		}
		if lr.Filter != nil {
			rule["prefix"] = strPtr(lr.Filter.Prefix)
		}
		if lr.Expiration != nil && lr.Expiration.Days != nil {
			rule["expirationDays"] = int64(*lr.Expiration.Days)
		}
		if lr.AbortIncompleteMultipartUpload != nil && lr.AbortIncompleteMultipartUpload.DaysAfterInitiation != nil {
			rule["abortIncompleteMultipartUploadDays"] = int64(*lr.AbortIncompleteMultipartUpload.DaysAfterInitiation)
		}
		transitions := make([]any, 0, len(lr.Transitions))
		for _, t := range lr.Transitions {
			tr := map[string]any{"storageClass": string(t.StorageClass)}
			if t.Days != nil {
				tr["days"] = int64(*t.Days)
			}
			transitions = append(transitions, tr)
		}
		rule["transitions"] = transitions
		out = append(out, rule)
	}
	return out
}

func (r *mqlScalewayObjectBucket) websiteEnabled() (bool, error) {
	_, err := r.s3().GetBucketWebsite(context.Background(), &s3.GetBucketWebsiteInput{Bucket: &r.Name.Data})
	if err != nil {
		if isS3Code(err, "NoSuchWebsiteConfiguration") {
			return false, nil
		}
		return false, classifyError(err, permObjectReadOnly)
	}
	return true, nil
}

func (r *mqlScalewayObjectBucket) isPublic() (bool, error) {
	acl, err := r.fetchACL()
	if err != nil {
		return false, err
	}
	if aclIsPublic(acl.Grants) {
		return true, nil
	}
	pol := r.GetPolicy()
	if pol.Error != nil {
		return false, pol.Error
	}
	doc, _ := pol.Data.(map[string]any)
	return policyIsPublic(doc), nil
}

// aclIsPublic reports a grant to the AllUsers or AuthenticatedUsers group.
func aclIsPublic(grants []s3types.Grant) bool {
	for _, g := range grants {
		if g.Grantee == nil || g.Grantee.Type != s3types.TypeGroup {
			continue
		}
		uri := strPtr(g.Grantee.URI)
		if strings.HasSuffix(uri, "/AllUsers") || strings.HasSuffix(uri, "/AuthenticatedUsers") {
			return true
		}
	}
	return false
}

// policyIsPublic reports an Allow statement that names every principal and
// has no Condition.
func policyIsPublic(doc map[string]any) bool {
	if doc == nil {
		return false
	}
	var statements []any
	switch st := doc["Statement"].(type) {
	case []any:
		statements = st
	case map[string]any:
		statements = []any{st}
	}
	for _, s := range statements {
		st, ok := s.(map[string]any)
		if !ok || st["Effect"] != "Allow" {
			continue
		}
		if c, ok := st["Condition"]; ok && c != nil {
			continue
		}
		if principalIsEveryone(st["Principal"]) {
			return true
		}
	}
	return false
}

func principalIsEveryone(p any) bool {
	switch v := p.(type) {
	case string:
		return v == "*"
	case []any:
		for _, e := range v {
			if principalIsEveryone(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range v {
			if principalIsEveryone(e) {
				return true
			}
		}
	}
	return false
}
