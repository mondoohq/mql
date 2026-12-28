// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/tencentyun/cos-go-sdk-v5"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
)

// cosAllUsers is the group URI that stands for everyone, including anonymous
// callers, in a COS ACL.
const cosAllUsers = "http://cam.qcloud.com/groups/global/AllUsers"

// cosMaxBucketPages bounds the bucket listing walk.
const cosMaxBucketPages = 1000

// fetchCosBuckets lists every bucket of the account, following the marker.
func fetchCosBuckets(c *cos.Client) ([]cos.Bucket, error) {
	res := []cos.Bucket{}
	marker := ""
	for range cosMaxBucketPages {
		opt := &cos.ServiceGetOptions{MaxKeys: 1000, Marker: marker}
		page, _, err := c.Service.Get(context.Background(), opt)
		if err != nil {
			return nil, err
		}
		res = append(res, page.Buckets...)
		if !page.IsTruncated {
			return res, nil
		}
		next := cosNextMarker(page)
		if next == "" || next == marker {
			// A truncated page without a cursor that advances would end the
			// walk early and pass a partial list off as complete.
			return nil, errors.New("COS bucket listing is truncated but returned no marker to continue from")
		}
		marker = next
	}
	return nil, errors.New("COS bucket listing did not end")
}

// cosNextMarker returns where the next page starts: NextMarker, or the last
// bucket name of the page when the service leaves NextMarker out.
func cosNextMarker(page *cos.ServiceGetResult) string {
	if page.NextMarker != "" {
		return page.NextMarker
	}
	if n := len(page.Buckets); n > 0 {
		return page.Buckets[n-1].Name
	}
	return ""
}

// cosAbsent reports whether a COS error says the requested configuration is
// not set (for example NoSuchBucketPolicy), which is an answer, not a failure.
func cosAbsent(err error) bool {
	e, ok := cos.IsCOSError(err)
	if !ok {
		return false
	}
	if strings.HasPrefix(e.Code, "NoSuch") && e.Code != "NoSuchBucket" {
		return true
	}
	return false
}

// classifyCosError maps a refused COS call to its ADR 046 kind.
func classifyCosError(err error, permission string) error {
	e, ok := cos.IsCOSError(err)
	if !ok || e.Response == nil {
		return err
	}
	switch status := e.Response.StatusCode; {
	case status == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case status == http.StatusForbidden:
		return llx.Forbidden(err, llx.WithPermissions(permission))
	case status == http.StatusTooManyRequests || e.Code == "SlowDown":
		return llx.TooManyRequests(err)
	case status >= 500:
		return plugin.ClassifyHTTPStatus(err, status, nil)
	}
	return err
}

func fetchCosACL(c *cos.Client) ([]any, error) {
	acl, _, err := c.Bucket.GetACL(context.Background())
	if err != nil {
		return nil, err
	}
	res := []any{}
	if acl == nil {
		return res, nil
	}
	for _, g := range acl.AccessControlList {
		if g.Grantee == nil {
			continue
		}
		grantee := g.Grantee.URI
		if grantee == "" {
			grantee = g.Grantee.ID
		}
		if grantee == "" {
			grantee = g.Grantee.UIN
		}
		res = append(res, map[string]any{
			"granteeType": g.Grantee.Type,
			"grantee":     grantee,
			"permission":  g.Permission,
		})
	}
	return res, nil
}

// cannedACL reduces ACL grants to the canned ACL they amount to.
func cannedACL(grants []any) string {
	read, write := false, false
	for _, g := range grants {
		m, ok := g.(map[string]any)
		if !ok || m["grantee"] != cosAllUsers {
			continue
		}
		switch m["permission"] {
		case "READ":
			read = true
		case "WRITE":
			write = true
		case "FULL_CONTROL":
			read, write = true, true
		}
	}
	switch {
	case write:
		return "public-read-write"
	case read:
		return "public-read"
	}
	return "private"
}

// fetchCosPolicy reads the bucket policy as a plain document, or nil when the
// bucket has none.
func fetchCosPolicy(c *cos.Client) (map[string]any, error) {
	p, _, err := c.Bucket.GetPolicy(context.Background())
	if err != nil {
		if cosAbsent(err) {
			return nil, nil
		}
		return nil, err
	}
	if p == nil {
		return nil, nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// cosAnyonePrincipals are the principal values that stand for every caller.
var cosAnyonePrincipals = []string{"*", "qcs::cam::anyone:anyone"}

// policyAllowsPublic reports whether a COS bucket policy has an allow
// statement for every principal without a condition.
func policyAllowsPublic(doc map[string]any) bool {
	stmts, _ := doc["statement"].([]any)
	for _, s := range stmts {
		st, ok := s.(map[string]any)
		if !ok || !strings.EqualFold(anyString(st["effect"]), "allow") {
			continue
		}
		if cond, ok := st["condition"].(map[string]any); ok && len(cond) > 0 {
			continue
		}
		if principalIsAnyone(st["principal"]) {
			return true
		}
	}
	return false
}

func principalIsAnyone(p any) bool {
	switch v := p.(type) {
	case string:
		return slices.Contains(cosAnyonePrincipals, v)
	case map[string]any:
		for _, vals := range v {
			if principalIsAnyone(vals) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if principalIsAnyone(x) {
				return true
			}
		}
	}
	return false
}

func anyString(v any) string {
	s, _ := v.(string)
	return s
}

func fetchCosVersioning(c *cos.Client) (string, error) {
	v, _, err := c.Bucket.GetVersioning(context.Background())
	if err != nil || v == nil {
		return "", err
	}
	return v.Status, nil
}

// fetchCosEncryption returns the default encryption rule, or nil when the
// bucket has none.
func fetchCosEncryption(c *cos.Client) (*cos.BucketEncryptionConfiguration, error) {
	e, _, err := c.Bucket.GetEncryption(context.Background())
	if err != nil {
		if cosAbsent(err) {
			return nil, nil
		}
		return nil, err
	}
	if e == nil {
		return nil, nil
	}
	return e.Rule, nil
}

func fetchCosLogging(c *cos.Client) (*cos.BucketLoggingEnabled, error) {
	l, _, err := c.Bucket.GetLogging(context.Background())
	if err != nil || l == nil {
		return nil, err
	}
	return l.LoggingEnabled, nil
}

// ---- resources ----

func (r *mqlTencentcloudCos) id() (string, error) {
	return "tencentcloud.cos", nil
}

type mqlTencentcloudCosInternal struct {
	bucketIdx idIndex[*mqlTencentcloudCosBucket]
}

func (r *mqlTencentcloudCos) buckets() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	client, err := conn.COSService()
	if err != nil {
		return nil, err
	}
	buckets, err := fetchCosBuckets(client)
	if err != nil {
		return nil, classifyCosError(err, "cos:GetService")
	}
	// The listing covers every region at once. Only an explicit region
	// filter narrows it: COS is offered in regions that CVM is not.
	filter := conn.RegionFilter()
	res := []any{}
	for _, b := range buckets {
		if len(filter) > 0 && !slices.Contains(filter, b.Region) {
			continue
		}
		bucket, err := CreateResource(r.MqlRuntime, "tencentcloud.cos.bucket", map[string]*llx.RawData{
			"__id":      llx.StringData("tencentcloud.cos.bucket/" + b.Name),
			"name":      llx.StringData(b.Name),
			"region":    llx.StringData(b.Region),
			"createdAt": llx.TimeDataPtr(parseTencentTime(&b.CreationDate)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, bucket)
	}
	return res, nil
}

// cosBucketByName resolves a bucket name through the cached bucket list. A
// name given without the appId suffix also matches.
func cosBucketByName(runtime *plugin.Runtime, name string) (*mqlTencentcloudCosBucket, error) {
	if name == "" {
		return nil, nil
	}
	created, err := CreateResource(runtime, "tencentcloud.cos", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	root := created.(*mqlTencentcloudCos)
	idx, err := root.bucketIdx.get(root.GetBuckets(), func(b *mqlTencentcloudCosBucket) string { return b.Name.Data })
	if err != nil {
		return nil, err
	}
	if b, ok := idx[name]; ok {
		return b, nil
	}
	for full, b := range idx {
		if strings.HasPrefix(full, name+"-") && !strings.Contains(full[len(name)+1:], "-") {
			return b, nil
		}
	}
	return nil, nil
}

type mqlTencentcloudCosBucketInternal struct {
	lock       sync.Mutex
	cacheACL   []any
	aclDone    bool
	policyDoc  map[string]any
	policyDone bool
	encryption *cos.BucketEncryptionConfiguration
	encDone    bool
	logging    *cos.BucketLoggingEnabled
	logDone    bool
}

func (r *mqlTencentcloudCosBucket) client() (*cos.Client, error) {
	return r.MqlRuntime.Connection.(*connection.TencentcloudConnection).COSBucket(r.Name.Data, r.Region.Data)
}

func (r *mqlTencentcloudCosBucket) grants() ([]any, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.aclDone {
		return r.cacheACL, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	g, err := fetchCosACL(c)
	if err != nil {
		return nil, classifyCosError(err, "cos:GetBucketACL")
	}
	r.cacheACL, r.aclDone = g, true
	return g, nil
}

func (r *mqlTencentcloudCosBucket) aclGrants() ([]any, error) {
	return r.grants()
}

func (r *mqlTencentcloudCosBucket) acl() (string, error) {
	g, err := r.grants()
	if err != nil {
		return "", err
	}
	return cannedACL(g), nil
}

func (r *mqlTencentcloudCosBucket) fetchPolicy() (map[string]any, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.policyDone {
		return r.policyDoc, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	doc, err := fetchCosPolicy(c)
	if err != nil {
		return nil, classifyCosError(err, "cos:GetBucketPolicy")
	}
	r.policyDoc, r.policyDone = doc, true
	return doc, nil
}

func (r *mqlTencentcloudCosBucket) policy() (any, error) {
	doc, err := r.fetchPolicy()
	if err != nil {
		return nil, err
	}
	if doc == nil {
		r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return doc, nil
}

func (r *mqlTencentcloudCosBucket) policyAllowsPublicAccess() (bool, error) {
	doc, err := r.fetchPolicy()
	if err != nil {
		return false, err
	}
	return doc != nil && policyAllowsPublic(doc), nil
}

func (r *mqlTencentcloudCosBucket) versioningStatus() (string, error) {
	c, err := r.client()
	if err != nil {
		return "", err
	}
	status, err := fetchCosVersioning(c)
	if err != nil {
		return "", classifyCosError(err, "cos:GetBucketVersioning")
	}
	return status, nil
}

func (r *mqlTencentcloudCosBucket) versioningEnabled() (bool, error) {
	status := r.GetVersioningStatus()
	if status.Error != nil {
		return false, status.Error
	}
	return status.Data == "Enabled", nil
}

func (r *mqlTencentcloudCosBucket) fetchEncryption() (*cos.BucketEncryptionConfiguration, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.encDone {
		return r.encryption, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	rule, err := fetchCosEncryption(c)
	if err != nil {
		return nil, classifyCosError(err, "cos:GetBucketEncryption")
	}
	r.encryption, r.encDone = rule, true
	return rule, nil
}

func (r *mqlTencentcloudCosBucket) encryptionAlgorithm() (string, error) {
	rule, err := r.fetchEncryption()
	if err != nil || rule == nil {
		return "", err
	}
	return rule.SSEAlgorithm, nil
}

func (r *mqlTencentcloudCosBucket) encrypted() (bool, error) {
	rule, err := r.fetchEncryption()
	if err != nil {
		return false, err
	}
	return rule != nil && rule.SSEAlgorithm != "", nil
}

func (r *mqlTencentcloudCosBucket) kmsKey() (*mqlTencentcloudKmsKey, error) {
	rule, err := r.fetchEncryption()
	if err != nil {
		return nil, err
	}
	return kmsKeyField(r.MqlRuntime, bucketKmsKeyID(rule), &r.KmsKey)
}

// bucketKmsKeyID is the KMS key of a bucket's default encryption, or "" when
// the bucket is not encrypted with KMS.
func bucketKmsKeyID(rule *cos.BucketEncryptionConfiguration) string {
	if rule != nil && strings.EqualFold(rule.SSEAlgorithm, "KMS") {
		return rule.KMSMasterKeyID
	}
	return ""
}

func (r *mqlTencentcloudCosBucket) fetchLogging() (*cos.BucketLoggingEnabled, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.logDone {
		return r.logging, nil
	}
	c, err := r.client()
	if err != nil {
		return nil, err
	}
	l, err := fetchCosLogging(c)
	if err != nil {
		return nil, classifyCosError(err, "cos:GetBucketLogging")
	}
	r.logging, r.logDone = l, true
	return l, nil
}

func (r *mqlTencentcloudCosBucket) loggingEnabled() (bool, error) {
	l, err := r.fetchLogging()
	if err != nil {
		return false, err
	}
	return l != nil && l.TargetBucket != "", nil
}

func (r *mqlTencentcloudCosBucket) logPrefix() (string, error) {
	l, err := r.fetchLogging()
	if err != nil || l == nil {
		return "", err
	}
	return l.TargetPrefix, nil
}

func (r *mqlTencentcloudCosBucket) logTargetBucketName() (string, error) {
	l, err := r.fetchLogging()
	if err != nil {
		return "", err
	}
	if l == nil || l.TargetBucket == "" {
		r.LogTargetBucketName.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return l.TargetBucket, nil
}

func (r *mqlTencentcloudCosBucket) logTargetBucket() (*mqlTencentcloudCosBucket, error) {
	l, err := r.fetchLogging()
	if err != nil {
		return nil, err
	}
	var target string
	if l != nil {
		target = l.TargetBucket
	}
	b, err := cosBucketByName(r.MqlRuntime, target)
	if err != nil {
		return nil, err
	}
	if b == nil {
		if target != "" {
			log.Debug().Str("bucket", target).Msg("tencentcloud> log target bucket not in the bucket list")
		}
		r.LogTargetBucket.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return b, nil
}

// initTencentcloudCosBucket resolves a bucket by name through the cached
// bucket list. The name may be given with or without the appId suffix.
func initTencentcloudCosBucket(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	var name string
	if a := args["name"]; a != nil {
		name, _ = a.Value.(string)
	}
	if name == "" {
		return nil, nil, errors.New("tencentcloud.cos.bucket requires a name")
	}
	b, err := cosBucketByName(runtime, name)
	if err != nil {
		return nil, nil, err
	}
	if b == nil {
		return nil, nil, fmt.Errorf("tencentcloud.cos.bucket with name %q not found", name)
	}
	return nil, b, nil
}
