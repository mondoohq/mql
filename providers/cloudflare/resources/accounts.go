// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1
package resources

import (
	"context"
	"errors"
	"strings"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/accounts"
	"github.com/cloudflare/cloudflare-go/v7/security_center"
	"github.com/cloudflare/cloudflare-go/v7/zero_trust"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudflare/connection"
)

func (c *mqlCloudflareAccount) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func initCloudflareAccount(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		resource, err := CreateResource(runtime, "cloudflare.account", args)
		if err != nil {
			return nil, nil, err
		}
		return args, resource, nil
	}

	conn := runtime.Connection.(*connection.CloudflareConnection)

	if conn.Asset() == nil {
		return nil, nil, errors.New("no asset found")
	}

	for _, platformId := range conn.Asset().PlatformIds {
		if accId, ok := strings.CutPrefix(platformId, connection.PlatformIdCloudflareAccount); ok {
			acc, ok := runtime.Resources.Get("cloudflare.account\x00" + accId)
			if !ok {
				return nil, nil, errors.New("account not found")
			}

			return args, acc, nil
		}
	}
	return nil, nil, errors.New("account not found or asset not set")
}

// listedAccountsByID indexes the accounts the connection can list by id,
// reusing the root account list.
func listedAccountsByID(runtime *plugin.Runtime) (map[string]any, error) {
	root, err := CreateResource(runtime, "cloudflare", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	known := root.(*mqlCloudflare).GetAccounts()
	if known.Error != nil {
		return nil, known.Error
	}
	byID := make(map[string]any, len(known.Data))
	for _, a := range known.Data {
		if acc, ok := a.(*mqlCloudflareAccount); ok {
			byID[acc.Id.Data] = acc
		}
	}
	return byID, nil
}

// accountByID returns the account with the given id, preferring the instance the
// scan already holds, so that what it caches is shared.
func accountByID(runtime *plugin.Runtime, id string) (*mqlCloudflareAccount, error) {
	if cached, ok := runtime.Resources.Get("cloudflare.account\x00" + id); ok {
		if acc, ok := cached.(*mqlCloudflareAccount); ok {
			return acc, nil
		}
	}
	byID, err := listedAccountsByID(runtime)
	if err != nil {
		return nil, err
	}
	res, err := accountOrStub(runtime, byID, id)
	if err != nil {
		return nil, err
	}
	return res.(*mqlCloudflareAccount), nil
}

// accountOrStub returns the listed account with the given id. An account
// outside the token's reach keeps its id, with every field the accounts list
// would have supplied set to null.
func accountOrStub(runtime *plugin.Runtime, byID map[string]any, id string) (plugin.Resource, error) {
	if acc, ok := byID[id]; ok {
		return acc.(plugin.Resource), nil
	}
	return CreateResource(runtime, "cloudflare.account", map[string]*llx.RawData{
		"id":        llx.StringData(id),
		"name":      llx.NilData,
		"type":      llx.NilData,
		"settings":  llx.NilData,
		"createdOn": llx.NilData,
	})
}

func (c *mqlCloudflareAccountRole) id() (string, error) {
	if c.Id.Error != nil {
		return "", c.Id.Error
	}
	return c.Id.Data, nil
}

func (c *mqlCloudflareAccount) roles() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	var result []any
	iter := conn.Cf.Accounts.Roles.ListAutoPaging(context.TODO(), accounts.RoleListParams{
		AccountID: cloudflare.F(c.Id.Data),
	})
	for iter.Next() {
		rec := iter.Current()

		res, err := NewResource(c.MqlRuntime, "cloudflare.account.role", map[string]*llx.RawData{
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringData(rec.Description),
			"permissions": rawJSONDict(rec.JSON.Permissions.Raw()),
		})
		if err != nil {
			return nil, err
		}

		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

// dataLocalizationRegion reports the Data Localization Suite region the
// account selected for Cloudflare One, null when it selected none.
func (c *mqlCloudflareAccount) dataLocalizationRegion() (string, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)
	resp, err := conn.Cf.ZeroTrust.Regions.Get(context.TODO(), zero_trust.RegionGetParams{
		AccountID: cloudflare.F(c.Id.Data),
	})
	if err != nil {
		null, err := singularErr(err)
		if null {
			c.DataLocalizationRegion.State = plugin.StateIsSet | plugin.StateIsNull
		}
		return "", err
	}
	if resp.JSON.RegionKey.IsNull() || resp.RegionKey == "" {
		c.DataLocalizationRegion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return resp.RegionKey, nil
}

// availableDataLocalizationRegions lists the regions the account can select
// for Cloudflare One.
func (c *mqlCloudflareAccount) availableDataLocalizationRegions() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)
	result := []any{}
	iter := conn.Cf.ZeroTrust.Regions.ListAutoPaging(context.TODO(), zero_trust.RegionListParams{
		AccountID: cloudflare.F(c.Id.Data),
	})
	for iter.Next() {
		if key := iter.Current().RegionKey; key != "" {
			result = append(result, key)
		}
	}
	if err := iter.Err(); err != nil {
		return refusedList(err)
	}
	return result, nil
}

// securityCenterScansEnabled reports whether Security Center scans run for the
// account.
func (c *mqlCloudflareAccount) securityCenterScansEnabled() (bool, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)
	resp, err := conn.Cf.SecurityCenter.State.Get(context.TODO(), security_center.StateGetParams{
		AccountID: cloudflare.F(c.Id.Data),
	})
	if err != nil {
		null, err := singularErr(err)
		if null {
			c.SecurityCenterScansEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		}
		return false, err
	}
	if resp.JSON.ScansEnabled.IsNull() {
		c.SecurityCenterScansEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return resp.ScansEnabled, nil
}
