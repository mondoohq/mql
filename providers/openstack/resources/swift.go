// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/objectstorage/v1/accounts"
	"github.com/gophercloud/gophercloud/v2/openstack/objectstorage/v1/containers"
	"github.com/gophercloud/gophercloud/v2/openstack/objectstorage/v1/objects"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ---- openstack.objectstorage.account ----

type mqlOpenstackObjectstorageAccountInternal struct {
	// accessControl is the raw X-Account-Access-Control response header. It is
	// empty when the account did not return one.
	accessControl string
}

func (r *mqlOpenstackObjectstorageAccount) id() (string, error) {
	return "openstack.objectstorage.account/" + r.Id.Data, nil
}

func (o *mqlOpenstack) objectStorageAccount() (*mqlOpenstackObjectstorageAccount, error) {
	c := conn(o.MqlRuntime)
	client, err := c.ObjectStorageClient()
	if err != nil {
		if serviceMissing(err) {
			o.ObjectStorageAccount.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	getResult := accounts.Get(ctx(), client, accounts.GetOpts{})
	resHdr, err := getResult.Extract()
	if err != nil {
		if translateGetError(err) == nil {
			o.ObjectStorageAccount.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	meta, err := getResult.ExtractMetadata()
	if err != nil {
		meta = map[string]string{}
	}

	id := c.ProjectID()

	quota := int64(-1)
	if resHdr.QuotaBytes != nil {
		quota = *resHdr.QuotaBytes
	}

	res, err := CreateResource(o.MqlRuntime, "openstack.objectstorage.account", map[string]*llx.RawData{
		"__id":           llx.StringData("openstack.objectstorage.account/" + id),
		"id":             llx.StringData(id),
		"bytesUsed":      llx.IntData(resHdr.BytesUsed),
		"containerCount": llx.IntData(resHdr.ContainerCount),
		"objectCount":    llx.IntData(resHdr.ObjectCount),
		"quotaBytes":     llx.IntData(quota),
		"tempUrlKeySet":  llx.BoolData(resHdr.TempURLKey != "" || resHdr.TempURLKey2 != ""),
		// The temp-URL signing keys are X-Account-Meta-* headers too, under the
		// same names as on a container. Their values never leave the provider.
		"metadata": stringMapData(redactContainerMetadata(meta)),
	})
	if err != nil {
		return nil, err
	}
	account := res.(*mqlOpenstackObjectstorageAccount)
	account.accessControl = getResult.Header.Get(accountACLHeader)
	return account, nil
}

// accountACLHeader carries the account ACL: a JSON object that grants other
// identities access to every container of the account.
const accountACLHeader = "X-Account-Access-Control"

// accountACL is a parsed X-Account-Access-Control header.
type accountACL struct {
	Admin     []string `json:"admin"`
	ReadWrite []string `json:"read-write"`
	ReadOnly  []string `json:"read-only"`
}

// parseAccountACL decodes an X-Account-Access-Control header value. It returns
// nil without an error for a blank value, which is how an account without a
// returned ACL reads. Anything that is not the documented object is an error
// rather than an empty ACL: a level this code cannot name may still grant
// access, so it must not read as "no grants".
func parseAccountACL(raw string) (*accountACL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var acl *accountACL
	if err := dec.Decode(&acl); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("openstack> cannot parse the %s header: %w", accountACLHeader, err))
	}
	if acl == nil {
		return nil, llx.MalformedData(fmt.Errorf("openstack> the %s header is not a JSON object", accountACLHeader))
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, llx.MalformedData(fmt.Errorf("openstack> the %s header has data after the JSON object", accountACLHeader))
	}
	return acl, nil
}

func (r *mqlOpenstackObjectstorageAccount) adminAcl() ([]any, error) {
	acl, err := parseAccountACL(r.accessControl)
	if err != nil {
		return nil, err
	}
	if acl == nil {
		r.AdminAcl.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringSlice(acl.Admin), nil
}

func (r *mqlOpenstackObjectstorageAccount) readWriteAcl() ([]any, error) {
	acl, err := parseAccountACL(r.accessControl)
	if err != nil {
		return nil, err
	}
	if acl == nil {
		r.ReadWriteAcl.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringSlice(acl.ReadWrite), nil
}

func (r *mqlOpenstackObjectstorageAccount) readOnlyAcl() ([]any, error) {
	acl, err := parseAccountACL(r.accessControl)
	if err != nil {
		return nil, err
	}
	if acl == nil {
		r.ReadOnlyAcl.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringSlice(acl.ReadOnly), nil
}

// ---- openstack.objectstorage.container ----

type mqlOpenstackObjectstorageContainerInternal struct {
	headerLock    sync.Mutex
	headerFetched bool
	headerErr     error
	header        *containers.GetHeader
	headerMeta    map[string]string
	// headerRefused is the classified 401, 403 or 404 that fetchHeader answered
	// with a nil header instead of an error.
	headerRefused error
}

func (r *mqlOpenstackObjectstorageContainer) id() (string, error) {
	return "openstack.objectstorage.container/" + r.Name.Data, nil
}

func initOpenstackObjectstorageContainer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	name, ok := stringArg(args, "name")
	if !ok || name == "" {
		return args, nil, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := root.(*mqlOpenstack).GetObjectStorageContainers()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, raw := range list.Data {
		cc := raw.(*mqlOpenstackObjectstorageContainer)
		if cc.Name.Data == name {
			return args, cc, nil
		}
	}
	initSyntheticID("openstack.objectstorage.container", "name", args)
	return args, nil, nil
}

func (o *mqlOpenstack) objectStorageContainers() ([]any, error) {
	c := conn(o.MqlRuntime)
	client, err := c.ObjectStorageClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	pages, err := containers.List(client, containers.ListOpts{}).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := containers.ExtractInfo(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, ci := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.objectstorage.container", map[string]*llx.RawData{
			"__id":        llx.StringData("openstack.objectstorage.container/" + ci.Name),
			"name":        llx.StringData(ci.Name),
			"objectCount": llx.IntData(ci.Count),
			"bytes":       llx.IntData(ci.Bytes),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlOpenstackObjectstorageContainer) fetchHeader() (*containers.GetHeader, map[string]string, error) {
	r.headerLock.Lock()
	defer r.headerLock.Unlock()
	if r.headerFetched {
		return r.header, r.headerMeta, r.headerErr
	}
	c := conn(r.MqlRuntime)
	client, err := c.ObjectStorageClient()
	if err != nil {
		r.headerFetched = true
		r.headerErr = err
		return nil, nil, err
	}
	getResult := containers.Get(ctx(), client, r.Name.Data, containers.GetOpts{})
	header, err := getResult.Extract()
	if err != nil {
		// 404 means the container was just deleted; treat as empty rather than failing the query.
		// gophercloud frequently wraps ErrUnexpectedResponseCode, so use errors.As, not a
		// direct type assertion (which misses wrapped errors and would fail the query).
		var respErr gophercloud.ErrUnexpectedResponseCode
		if errors.As(err, &respErr) && (respErr.Actual == 401 || respErr.Actual == 403 || respErr.Actual == 404) {
			r.headerFetched = true
			r.headerMeta = map[string]string{}
			r.headerRefused = plugin.ClassifyHTTPStatus(err, respErr.Actual, respErr.ResponseHeader)
			return nil, r.headerMeta, nil
		}
		r.headerFetched = true
		r.headerErr = err
		return nil, nil, err
	}
	meta, err := getResult.ExtractMetadata()
	if err != nil {
		meta = map[string]string{}
	}
	r.headerFetched = true
	r.header = header
	r.headerMeta = meta
	return header, meta, nil
}

func (r *mqlOpenstackObjectstorageContainer) created() (*time.Time, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return nil, err
	}
	// X-Timestamp is a Unix epoch (seconds, with fractional part) recording when
	// the container was created. Guard the zero/absent value so it surfaces as null.
	if h.Timestamp == 0 {
		return nil, nil
	}
	t := time.Unix(int64(h.Timestamp), 0).UTC()
	return &t, nil
}

func (r *mqlOpenstackObjectstorageContainer) readACL() ([]any, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return []any{}, err
	}
	return stringSlice(nonEmpty(h.Read)), nil
}

func (r *mqlOpenstackObjectstorageContainer) writeACL() ([]any, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return []any{}, err
	}
	return stringSlice(nonEmpty(h.Write)), nil
}

// nonEmpty drops empty/whitespace-only entries from a string slice (gophercloud
// splits comma-separated ACL headers and yields [""] for an unset header).
func nonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}

func (r *mqlOpenstackObjectstorageContainer) storagePolicy() (string, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return "", err
	}
	return h.StoragePolicy, nil
}

func (r *mqlOpenstackObjectstorageContainer) versionsLocation() (string, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return "", err
	}
	return h.VersionsLocation, nil
}

func (r *mqlOpenstackObjectstorageContainer) historyLocation() (string, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return "", err
	}
	return h.HistoryLocation, nil
}

func (r *mqlOpenstackObjectstorageContainer) versioningEnabled() (bool, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return false, err
	}
	return h.VersionsEnabled, nil
}

func (r *mqlOpenstackObjectstorageContainer) syncTo() (string, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return "", err
	}
	return h.SyncTo, nil
}

// hasSyncKey reports whether a container-sync secret is set. The key itself is
// the shared secret that authorizes the peer cluster to write into this
// container, so only its presence is exposed, never its value.
func (r *mqlOpenstackObjectstorageContainer) hasSyncKey() (bool, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return false, err
	}
	return strings.TrimSpace(h.SyncKey) != "", nil
}

// hasTempUrlKey reports whether a temporary-URL signing key is set. Anyone
// holding the key can mint URLs that read (or write) objects without
// authenticating at all, so only its presence is exposed, never its value.
func (r *mqlOpenstackObjectstorageContainer) hasTempUrlKey() (bool, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return false, err
	}
	return strings.TrimSpace(h.TempURLKey) != "", nil
}

// hasTempUrlKey2 reports whether the second temporary-URL signing key slot is
// set. Swift honours signatures from either slot, so a stale second key keeps
// minting valid URLs after the first is rotated. Presence only.
func (r *mqlOpenstackObjectstorageContainer) hasTempUrlKey2() (bool, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return false, err
	}
	return strings.TrimSpace(h.TempURLKey2) != "", nil
}

// secretContainerMetaKeys are the container metadata keys whose value is
// credential material. Swift stores the temporary-URL signing keys as ordinary
// X-Container-Meta-* headers, so they arrive in the metadata map alongside
// user-set labels. Anyone holding one can mint pre-signed URLs that read or
// write objects with no authentication, so the values are dropped from the
// metadata map; hasTempUrlKey and hasTempUrlKey2 report their presence instead.
// Keys are compared lower-cased because net/http canonicalizes header casing.
var secretContainerMetaKeys = map[string]struct{}{
	"temp-url-key":   {},
	"temp-url-key-2": {},
}

// redactContainerMetadata copies the metadata map without the entries whose
// value is credential material.
func redactContainerMetadata(meta map[string]string) map[string]string {
	out := make(map[string]string, len(meta))
	for k, v := range meta {
		if _, secret := secretContainerMetaKeys[strings.ToLower(k)]; secret {
			continue
		}
		out[k] = v
	}
	return out
}

func (r *mqlOpenstackObjectstorageContainer) metadata() (map[string]any, error) {
	_, meta, err := r.fetchHeader()
	if err != nil {
		return map[string]any{}, err
	}
	return stringMap(redactContainerMetadata(meta)), nil
}

// readMetadata returns the container metadata, or an error when the container
// headers could not be read. fetchHeader answers a 401, 403 or 404 with a nil
// header and an empty map, which the older fields report as empty or false.
// The fields below describe exposure and limits, where "could not read" must
// not look like "not set", so they return the refusal instead.
func (r *mqlOpenstackObjectstorageContainer) readMetadata() (map[string]string, error) {
	h, meta, err := r.fetchHeader()
	if err != nil {
		return nil, err
	}
	if h == nil {
		if r.headerRefused != nil {
			return nil, r.headerRefused
		}
		return nil, errors.New("openstack> the headers of container " + r.Name.Data + " could not be read")
	}
	return meta, nil
}

// containerMetaValue returns the value of a container metadata key (the header
// name without the X-Container-Meta- prefix). Keys are compared without regard
// to case because net/http canonicalizes header casing. A blank value reads as
// unset: Swift removes a metadata item that is set to an empty value.
func containerMetaValue(meta map[string]string, key string) (string, bool) {
	for k, v := range meta {
		if strings.EqualFold(k, key) {
			v = strings.TrimSpace(v)
			return v, v != ""
		}
	}
	return "", false
}

// swiftTrueValues are the strings Swift's config_true_value reads as true,
// compared lower-cased. The static web middleware runs the Web-Listings
// metadata value through it.
var swiftTrueValues = map[string]struct{}{
	"true": {}, "1": {}, "yes": {}, "on": {}, "t": {}, "y": {},
}

// containerWebListings reports whether the Web-Listings metadata value turns
// listings on, the way Swift's static web middleware decides it.
func containerWebListings(meta map[string]string) bool {
	v, ok := containerMetaValue(meta, "Web-Listings")
	if !ok {
		return false
	}
	_, isTrue := swiftTrueValues[strings.ToLower(v)]
	return isTrue
}

// containerCorsOrigins splits the Access-Control-Allow-Origin metadata value
// into its origins. Swift separates them with spaces.
func containerCorsOrigins(meta map[string]string) []string {
	v, ok := containerMetaValue(meta, "Access-Control-Allow-Origin")
	if !ok {
		return []string{}
	}
	return strings.Fields(v)
}

// containerQuota reads a quota metadata value. It returns nil without an error
// when the quota is unset. Swift's container quotas middleware accepts only
// decimal digits, so any other value is reported as malformed instead of being
// read as "no quota" or as zero.
func containerQuota(meta map[string]string, key string) (*int64, error) {
	v, ok := containerMetaValue(meta, key)
	if !ok {
		return nil, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return nil, llx.MalformedData(fmt.Errorf("openstack> container metadata %s is not a non-negative integer: %q", key, v))
	}
	return &n, nil
}

func (r *mqlOpenstackObjectstorageContainer) webIndex() (string, error) {
	meta, err := r.readMetadata()
	if err != nil {
		return "", err
	}
	v, ok := containerMetaValue(meta, "Web-Index")
	if !ok {
		r.WebIndex.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v, nil
}

func (r *mqlOpenstackObjectstorageContainer) webListingsEnabled() (bool, error) {
	meta, err := r.readMetadata()
	if err != nil {
		return false, err
	}
	return containerWebListings(meta), nil
}

func (r *mqlOpenstackObjectstorageContainer) corsAllowedOrigins() ([]any, error) {
	meta, err := r.readMetadata()
	if err != nil {
		return nil, err
	}
	return stringSlice(containerCorsOrigins(meta)), nil
}

func (r *mqlOpenstackObjectstorageContainer) quotaBytes() (int64, error) {
	meta, err := r.readMetadata()
	if err != nil {
		return 0, err
	}
	n, err := containerQuota(meta, "Quota-Bytes")
	if err != nil {
		return 0, err
	}
	if n == nil {
		r.QuotaBytes.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *n, nil
}

func (r *mqlOpenstackObjectstorageContainer) quotaObjectCount() (int64, error) {
	meta, err := r.readMetadata()
	if err != nil {
		return 0, err
	}
	n, err := containerQuota(meta, "Quota-Count")
	if err != nil {
		return 0, err
	}
	if n == nil {
		r.QuotaObjectCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *n, nil
}

func (r *mqlOpenstackObjectstorageContainer) public() (bool, error) {
	h, _, err := r.fetchHeader()
	if err != nil || h == nil {
		return false, err
	}
	for _, entry := range h.Read {
		if strings.TrimSpace(entry) == ".r:*" {
			return true, nil
		}
	}
	return false, nil
}

func (r *mqlOpenstackObjectstorageContainer) objects() ([]any, error) {
	c := conn(r.MqlRuntime)
	client, err := c.ObjectStorageClient()
	if err != nil {
		if serviceMissing(err) {
			return []any{}, nil
		}
		return nil, err
	}
	pages, err := objects.List(client, r.Name.Data, objects.ListOpts{}).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := objects.ExtractInfo(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, obj := range items {
		res, err := CreateResource(r.MqlRuntime, "openstack.objectstorage.object", map[string]*llx.RawData{
			"__id":          llx.StringData("openstack.objectstorage.object/" + r.Name.Data + "/" + obj.Name),
			"name":          llx.StringData(obj.Name),
			"containerName": llx.StringData(r.Name.Data),
			"contentType":   llx.StringData(obj.ContentType),
			"bytes":         llx.IntData(obj.Bytes),
			"hash":          llx.StringData(obj.Hash),
			"lastModified":  llx.TimeDataPtr(timePtr(obj.LastModified)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ---- openstack.objectstorage.object ----

func (r *mqlOpenstackObjectstorageObject) id() (string, error) {
	return "openstack.objectstorage.object/" + r.ContainerName.Data + "/" + r.Name.Data, nil
}

func initOpenstackObjectstorageObject(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	name, _ := stringArg(args, "name")
	containerName, _ := stringArg(args, "containerName")
	if name == "" || containerName == "" {
		return args, nil, nil
	}
	if _, ok := args["__id"]; !ok {
		args["__id"] = llx.StringData("openstack.objectstorage.object/" + containerName + "/" + name)
	}
	return args, nil, nil
}

func (r *mqlOpenstackObjectstorageObject) container() (*mqlOpenstackObjectstorageContainer, error) {
	if r.ContainerName.Data == "" {
		r.Container.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.objectstorage.container", map[string]*llx.RawData{
		"name": llx.StringData(r.ContainerName.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackObjectstorageContainer), nil
}
