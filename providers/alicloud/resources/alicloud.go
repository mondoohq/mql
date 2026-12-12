// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
)

func (r *mqlAlicloud) id() (string, error) {
	return "alicloud", nil
}

func (r *mqlAlicloud) accountId() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	return conn.Identify()
}

func (r *mqlAlicloud) regions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}
	return llx.TArr2Raw(regions), nil
}

func (r *mqlAlicloud) accountAlias() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RamClient()
	if err != nil {
		return "", err
	}
	resp, err := client.GetAccountAlias()
	if err != nil {
		return "", classifyAlicloudError(err, "ram:GetAccountAlias")
	}
	if resp == nil || resp.Body == nil || resp.Body.AccountAlias == nil {
		r.AccountAlias.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *resp.Body.AccountAlias, nil
}
