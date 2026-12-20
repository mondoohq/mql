// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers/tencentcloud/connection"
)

func (r *mqlTencentcloud) id() (string, error) {
	return "tencentcloud", nil
}

func (r *mqlTencentcloud) identity() (*connection.Identity, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	id, err := conn.Identify()
	if err != nil {
		return nil, classifyError(err, "cam:GetUserAppId")
	}
	return id, nil
}

func (r *mqlTencentcloud) ownerUin() (string, error) {
	id, err := r.identity()
	if err != nil {
		return "", err
	}
	return id.OwnerUin, nil
}

func (r *mqlTencentcloud) uin() (string, error) {
	id, err := r.identity()
	if err != nil {
		return "", err
	}
	return id.Uin, nil
}

func (r *mqlTencentcloud) appId() (int64, error) {
	id, err := r.identity()
	if err != nil {
		return 0, err
	}
	return int64(id.AppID), nil
}

func (r *mqlTencentcloud) regions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, classifyError(err, "cvm:DescribeRegions")
	}
	res := make([]any, 0, len(regions))
	for _, r := range regions {
		res = append(res, r)
	}
	return res, nil
}
