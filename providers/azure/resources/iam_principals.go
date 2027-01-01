// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/azure/connection"
)

const (
	// graphScope is the OAuth scope a Microsoft Graph call needs. The same
	// credential the ARM clients use can request it, provided the app (or the
	// signed-in user) has been granted directory read access.
	graphScope = "https://graph.microsoft.com/.default"

	// graphEndpoint is the Graph v1.0 base URL for the public cloud. The
	// provider targets the public cloud throughout (see getArmSecurityConnection,
	// which pins cloud.AzurePublic the same way).
	graphEndpoint = "https://graph.microsoft.com/v1.0"

	// graphGetByIdsBatchSize is the maximum number of object IDs Graph accepts
	// in a single directoryObjects/getByIds request.
	graphGetByIdsBatchSize = 1000

	// graphRequestTimeout bounds a single getByIds round trip. Without it an
	// unresponsive Graph endpoint would hang the request forever, and because
	// resolvePrincipal deliberately holds its memo lock across the fetch to
	// coalesce concurrent resolves, that hang would stall every other
	// principal() accessor for the rest of the scan. A full 1000-ID batch
	// normally returns in a few seconds, so this bounds the failure without
	// cutting off legitimate work.
	graphRequestTimeout = 30 * time.Second
)

// graphPrincipalTypes are the directory object types worth requesting. Naming
// them explicitly (rather than letting Graph default to directoryObject) is
// what makes the type-specific properties below come back populated.
var graphPrincipalTypes = []string{"user", "group", "servicePrincipal", "application", "device"}

// graphPrincipal is the subset of a Microsoft Graph directory object this
// provider models. Graph returns a union of the requested types, so most
// fields are populated for only some of them.
type graphPrincipal struct {
	ODataType              string `json:"@odata.type"`
	ID                     string `json:"id"`
	DisplayName            string `json:"displayName"`
	UserPrincipalName      string `json:"userPrincipalName"`
	UserType               string `json:"userType"`
	AppID                  string `json:"appId"`
	AppOwnerOrganizationID string `json:"appOwnerOrganizationId"`
	ServicePrincipalType   string `json:"servicePrincipalType"`
	AccountEnabled         *bool  `json:"accountEnabled"`
	IsAssignableToRole     *bool  `json:"isAssignableToRole"`
}

// graphPrincipalSelect is every property graphPrincipal decodes. getByIds
// returns only a type's default properties unless asked, and a user's
// defaults leave out accountEnabled and userType, so without this list both
// read empty for every user.
var graphPrincipalSelect = []string{
	"id", "displayName", "userPrincipalName", "userType", "appId",
	"appOwnerOrganizationId", "servicePrincipalType", "accountEnabled", "isAssignableToRole",
}

type graphGetByIdsRequest struct {
	IDs   []string `json:"ids"`
	Types []string `json:"types"`
}

type graphGetByIdsResponse struct {
	Value []graphPrincipal `json:"value"`
}

// principalTypeFromODataType turns a Graph type annotation
// ("#microsoft.graph.servicePrincipal") into the bare type name
// ("servicePrincipal"), or "" for a type this provider does not model.
func principalTypeFromODataType(odataType string) string {
	name := strings.TrimPrefix(strings.TrimPrefix(odataType, "#"), "microsoft.graph.")
	for _, t := range graphPrincipalTypes {
		if strings.EqualFold(name, t) {
			return t
		}
	}
	return ""
}

// graphDirectoryReadDenied marks the case where the credential reached Graph
// but is not allowed to read the directory. It is reported as an error rather
// than as an absent principal: a privilege audit that silently rendered every
// grant as "no principal" would understate who holds access, which is the most
// dangerous way for this to fail.
var graphDirectoryReadDenied = errors.New(
	"cannot resolve Microsoft Entra principals: the credential is not authorized to read the directory. " +
		"Grant it Microsoft Graph Directory.Read.All (application permission, admin-consented) to resolve role assignment principals")

// fetchGraphPrincipals resolves directory object IDs to principals via
// directoryObjects/getByIds, in batches of graphGetByIdsBatchSize. The returned
// map is keyed by object ID and omits IDs Graph did not resolve: getByIds
// silently drops unknown IDs, which is how a role assignment naming a deleted
// principal is detected.
func fetchGraphPrincipals(ctx context.Context, conn *connection.AzureConnection, ids []string) (map[string]*graphPrincipal, error) {
	res := map[string]*graphPrincipal{}
	if len(ids) == 0 {
		return res, nil
	}

	client := http.Client{Timeout: graphRequestTimeout}
	url := graphEndpoint + "/directoryObjects/getByIds?$select=" + strings.Join(graphPrincipalSelect, ",")

	for start := 0; start < len(ids); start += graphGetByIdsBatchSize {
		end := min(start+graphGetByIdsBatchSize, len(ids))

		body, err := json.Marshal(graphGetByIdsRequest{IDs: ids[start:end], Types: graphPrincipalTypes})
		if err != nil {
			return nil, err
		}

		// Fetch the token per batch so resolving a large tenant doesn't fail on
		// an expired bearer token; the credential caches and only refreshes when
		// the token is near expiry (mirrors getPolicyAssignments).
		token, err := conn.Token().GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{graphScope}})
		if err != nil {
			return nil, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+token.Token)

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
			resp.Body.Close()
			return nil, graphDirectoryReadDenied
		}
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return nil, fmt.Errorf("failed to resolve Entra principals: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
		}

		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}

		page := graphGetByIdsResponse{}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, err
		}
		for i := range page.Value {
			p := page.Value[i]
			if p.ID != "" {
				res[strings.ToLower(p.ID)] = &p
			}
		}
	}
	return res, nil
}

type mqlAzureSubscriptionAuthorizationServiceInternal struct {
	// principalsMu guards the memo below and is deliberately held across the
	// Graph call, so concurrent block evaluation resolves principals in one
	// batched request instead of racing to issue one per assignment.
	//
	// Releasing it before the fetch and re-checking afterwards (ordinary
	// double-check locking) would keep the memo correct but lose the
	// coalescing: the executor evaluates block fields in goroutines, so every
	// role assignment whose principal() runs before the first fetch returns
	// would see an unseeded memo and issue its own single-ID request. On a
	// subscription with a few hundred assignments that is a few hundred Graph
	// round trips in place of one, which invites the 429 throttling that
	// batching exists to avoid. The stall this risks instead is bounded by
	// graphRequestTimeout.
	principalsMu      sync.Mutex
	principalMemo     map[string]*graphPrincipal
	principalMemoMiss map[string]struct{}
	principalMemoSeed bool
}

// assignmentPrincipalIDs returns the principal IDs named by the subscription's
// role assignments, so the first resolution can seed the memo for the whole
// subscription in one request. A failure to list assignments is not fatal here:
// the caller still resolves the single ID it was asked about.
func (a *mqlAzureSubscriptionAuthorizationService) assignmentPrincipalIDs() []string {
	assignments := a.GetRoleAssignments()
	if assignments.Error != nil {
		return nil
	}
	ids := make([]string, 0, len(assignments.Data))
	for _, item := range assignments.Data {
		assignment, ok := item.(*mqlAzureSubscriptionAuthorizationServiceRoleAssignment)
		if !ok {
			continue
		}
		if assignment.PrincipalId.Data != "" {
			ids = append(ids, assignment.PrincipalId.Data)
		}
	}
	return ids
}

// resolvePrincipal resolves one principal ID against the directory. The first
// call also pulls in every principal the subscription's role assignments name,
// so auditing a whole subscription costs a single Graph round trip; later calls
// are served from the memo. IDs that arrive from another scope (a management
// group's assignment listing, say) are not in that seed, so they are fetched on
// demand rather than being mistaken for deleted principals.
//
// Returns (nil, nil) when Graph does not know the ID, which means the principal
// was deleted and the assignment is an orphaned grant.
func (a *mqlAzureSubscriptionAuthorizationService) resolvePrincipal(principalID string) (*graphPrincipal, error) {
	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}

	key := strings.ToLower(principalID)

	a.principalsMu.Lock()
	defer a.principalsMu.Unlock()

	if a.principalMemo == nil {
		a.principalMemo = map[string]*graphPrincipal{}
		a.principalMemoMiss = map[string]struct{}{}
	}
	if p, ok := a.principalMemo[key]; ok {
		return p, nil
	}
	if _, ok := a.principalMemoMiss[key]; ok {
		return nil, nil
	}

	wanted := []string{principalID}
	if !a.principalMemoSeed {
		wanted = append(wanted, a.assignmentPrincipalIDs()...)
		a.principalMemoSeed = true
	}

	// Deduplicate while preserving the requested ID first, and skip anything
	// already memoized from an earlier batch.
	seen := map[string]struct{}{}
	ids := make([]string, 0, len(wanted))
	for _, id := range wanted {
		k := strings.ToLower(id)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		if _, done := a.principalMemo[k]; done {
			continue
		}
		if _, done := a.principalMemoMiss[k]; done {
			continue
		}
		ids = append(ids, id)
	}

	found, err := fetchGraphPrincipals(context.Background(), conn, ids)
	if err != nil {
		return nil, err
	}
	maps.Copy(a.principalMemo, found)
	// Every ID we asked about and did not get back is a principal Graph cannot
	// resolve; record it so a repeat query doesn't re-request it.
	for _, id := range ids {
		k := strings.ToLower(id)
		if _, ok := a.principalMemo[k]; !ok {
			a.principalMemoMiss[k] = struct{}{}
		}
	}

	if p, ok := a.principalMemo[key]; ok {
		return p, nil
	}
	return nil, nil
}

func (a *mqlAzureSubscriptionAuthorizationServiceRoleAssignment) principal() (*mqlAzureEntraPrincipal, error) {
	return entraPrincipalByObjectID(a.MqlRuntime, a.PrincipalId.Data, &a.Principal)
}

// entraPrincipalByObjectID resolves a directory object ID to the principal
// resource, for any field that names a Microsoft Entra principal by its object
// ID. The field is marked null when the ID is empty or when Graph does not know
// the object, which means the principal was deleted (or lives in a directory
// other than the one the credential signs in to). A refused directory read is
// returned as an error, never as a null.
func entraPrincipalByObjectID(runtime *plugin.Runtime, objectID string, field *plugin.TValue[*mqlAzureEntraPrincipal]) (*mqlAzureEntraPrincipal, error) {
	if objectID == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	conn, ok := runtime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}

	// Route through the subscription's authorization service so every lookup
	// shares one memo and one batched Graph fetch.
	r, err := CreateResource(runtime, ResourceAzureSubscription, map[string]*llx.RawData{
		"__id":           llx.StringData("/subscriptions/" + conn.SubId()),
		"subscriptionId": llx.StringData(conn.SubId()),
	})
	if err != nil {
		return nil, err
	}
	iamVal := r.(*mqlAzureSubscription).GetIam()
	if iamVal.Error != nil {
		return nil, iamVal.Error
	}
	if iamVal.Data == nil {
		return nil, errors.New("cannot resolve the authorization service for the subscription")
	}

	p, err := iamVal.Data.resolvePrincipal(objectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		// Graph does not know this object.
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlEntraPrincipal(runtime, conn.SubId(), p)
}

// entraPrincipalID keys a principal by the subscription it was resolved for.
// Discovered subscriptions share one resource cache, and roleAssignments on the
// principal answers for its own subscription, so keying on the object ID alone
// would hand one subscription's grants to every other subscription the same
// principal appears in.
func entraPrincipalID(subscriptionID, objectID string) string {
	return "/subscriptions/" + subscriptionID + "/principals/" + strings.ToLower(objectID)
}

func newMqlEntraPrincipal(runtime *plugin.Runtime, subscriptionID string, p *graphPrincipal) (*mqlAzureEntraPrincipal, error) {
	res, err := CreateResource(runtime, ResourceAzureEntraPrincipal,
		map[string]*llx.RawData{
			"__id":                 llx.StringData(entraPrincipalID(subscriptionID, p.ID)),
			"id":                   llx.StringData(p.ID),
			"displayName":          llx.StringData(p.DisplayName),
			"principalType":        llx.StringData(principalTypeFromODataType(p.ODataType)),
			"userPrincipalName":    llx.StringData(p.UserPrincipalName),
			"userType":             llx.StringData(p.UserType),
			"appId":                llx.StringData(p.AppID),
			"appOwnerTenantId":     llx.StringData(p.AppOwnerOrganizationID),
			"servicePrincipalType": llx.StringData(p.ServicePrincipalType),
			"accountEnabled":       llx.BoolDataPtr(p.AccountEnabled),
			"isAssignableToRole":   llx.BoolDataPtr(p.IsAssignableToRole),
		})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAzureEntraPrincipal), nil
}

func (a *mqlAzureEntraPrincipal) roleAssignments() ([]any, error) {
	return roleAssignmentsForPrincipal(a.MqlRuntime, a.Id.Data)
}

// principals resolves every distinct principal the subscription's role
// assignments name, in the order the assignments list them. The first
// resolution seeds the memo with all of them in one batched Graph request, so
// the rest are served without further calls. Principals Graph does not know
// (deleted objects) are left out.
func (a *mqlAzureSubscriptionAuthorizationService) principals() ([]any, error) {
	// Read the list here rather than through assignmentPrincipalIDs, which
	// swallows a listing failure: an empty principal list would claim nobody
	// holds access.
	assignments := a.GetRoleAssignments()
	if assignments.Error != nil {
		return nil, assignments.Error
	}
	ids := make([]string, 0, len(assignments.Data))
	for _, item := range assignments.Data {
		if assignment, ok := item.(*mqlAzureSubscriptionAuthorizationServiceRoleAssignment); ok {
			ids = append(ids, assignment.PrincipalId.Data)
		}
	}

	res := []any{}
	for _, id := range distinctPrincipalIDs(ids) {
		p, err := a.resolvePrincipal(id)
		if err != nil {
			return nil, err
		}
		if p == nil {
			continue
		}
		mqlPrincipal, err := newMqlEntraPrincipal(a.MqlRuntime, a.SubscriptionId.Data, p)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPrincipal)
	}
	return res, nil
}

// distinctPrincipalIDs drops empty and repeated principal IDs, comparing case
// insensitively, and keeps the first spelling of each in its original order.
func distinctPrincipalIDs(ids []string) []string {
	seen := map[string]struct{}{}
	res := []string{}
	for _, id := range ids {
		if id == "" {
			continue
		}
		k := strings.ToLower(id)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		res = append(res, id)
	}
	return res
}

// managedIdentity resolves a managed-identity principal to the identity in the
// subscription: a user-assigned identity by its principal ID, or else the
// system-assigned identity of the resource that carries this principal. Both
// lookups read lists the runtime already caches, and run only for principals
// Graph reports as managed identities.
func (a *mqlAzureEntraPrincipal) managedIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	if a.Id.Data == "" || !strings.EqualFold(a.ServicePrincipalType.Data, "ManagedIdentity") {
		a.ManagedIdentity.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	conn, ok := a.MqlRuntime.Connection.(*connection.AzureConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not an Azure connection")
	}
	r, err := CreateResource(a.MqlRuntime, ResourceAzureSubscription, map[string]*llx.RawData{
		"__id":           llx.StringData("/subscriptions/" + conn.SubId()),
		"subscriptionId": llx.StringData(conn.SubId()),
	})
	if err != nil {
		return nil, err
	}
	sub := r.(*mqlAzureSubscription)

	iamVal := sub.GetIam()
	if iamVal.Error != nil {
		return nil, iamVal.Error
	}
	if iamVal.Data == nil {
		return nil, errors.New("cannot resolve the authorization service for the subscription")
	}
	userAssigned := iamVal.Data.GetManagedIdentities()
	if userAssigned.Error != nil {
		return nil, userAssigned.Error
	}
	if mi := userAssignedIdentityByPrincipal(userAssigned.Data, a.Id.Data); mi != nil {
		return mi, nil
	}

	resources := sub.GetResources()
	if resources.Error != nil {
		return nil, resources.Error
	}
	owner := systemIdentityOwner(resources.Data, a.Id.Data)
	if owner == nil {
		a.ManagedIdentity.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newSystemAssignedManagedIdentity(a.MqlRuntime, owner.cacheOwnerId, owner.PrincipalId.Data, owner.TenantId.Data, &a.ManagedIdentity)
}

// userAssignedIdentityByPrincipal finds the user-assigned identity whose
// service principal has the given object ID.
func userAssignedIdentityByPrincipal(identities []any, principalID string) *mqlAzureSubscriptionManagedIdentity {
	for _, item := range identities {
		mi, ok := item.(*mqlAzureSubscriptionManagedIdentity)
		if ok && mi.PrincipalId.Data != "" && strings.EqualFold(mi.PrincipalId.Data, principalID) {
			return mi
		}
	}
	return nil
}

// systemIdentityOwner finds the identity block of the resource whose
// system-assigned identity has the given principal ID.
func systemIdentityOwner(resources []any, principalID string) *mqlAzureSubscriptionResourceIdentity {
	for _, item := range resources {
		resource, ok := item.(*mqlAzureSubscriptionResource)
		if !ok {
			continue
		}
		identity := resource.GetResourceIdentity()
		if identity.Error != nil || identity.Data == nil {
			continue
		}
		if identity.Data.PrincipalId.Data != "" && strings.EqualFold(identity.Data.PrincipalId.Data, principalID) {
			return identity.Data
		}
	}
	return nil
}
