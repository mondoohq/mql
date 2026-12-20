// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"

	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"
	cbs "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cbs/v20170312"
	cvm "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cvm/v20170312"
	vpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"
)

// CAM returns the Cloud Access Management client. CAM is a global service, so
// it is bound to the default region.
func (c *TencentcloudConnection) CAM() (*cam.Client, error) {
	return cachedClient(c, "cam", func() (*cam.Client, error) {
		client, err := cam.NewClient(c.cred, c.region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// CVM returns the Cloud Virtual Machine client for a region.
func (c *TencentcloudConnection) CVM(region string) (*cvm.Client, error) {
	return cachedClient(c, "cvm/"+region, func() (*cvm.Client, error) {
		client, err := cvm.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// VPC returns the Virtual Private Cloud client for a region.
func (c *TencentcloudConnection) VPC(region string) (*vpc.Client, error) {
	return cachedClient(c, "vpc/"+region, func() (*vpc.Client, error) {
		client, err := vpc.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// CBS returns the Cloud Block Storage client for a region.
func (c *TencentcloudConnection) CBS(region string) (*cbs.Client, error) {
	return cachedClient(c, "cbs/"+region, func() (*cbs.Client, error) {
		client, err := cbs.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// Identity is the account and caller the credential belongs to.
type Identity struct {
	// OwnerUin is the root account (main account) UIN.
	OwnerUin string
	// Uin is the caller's own UIN: the root account itself, or a CAM user.
	Uin string
	// AppID is the account's application ID, used in COS bucket names.
	AppID uint64
}

// Identify resolves the account the credential belongs to. The result is
// cached for the life of the connection.
func (c *TencentcloudConnection) Identify() (*Identity, error) {
	c.identityLock.Lock()
	defer c.identityLock.Unlock()
	if c.identity != nil {
		return c.identity, nil
	}
	client, err := c.CAM()
	if err != nil {
		return nil, err
	}
	resp, err := client.GetUserAppId(cam.NewGetUserAppIdRequest())
	if err != nil {
		return nil, err
	}
	id, err := identityFromResponse(resp)
	if err != nil {
		return nil, err
	}
	c.identity = id
	return id, nil
}

func identityFromResponse(resp *cam.GetUserAppIdResponse) (*Identity, error) {
	if resp == nil || resp.Response == nil {
		return nil, errors.New("tencentcloud: empty GetUserAppId response")
	}
	r := resp.Response
	id := &Identity{
		OwnerUin: stringValue(r.OwnerUin),
		Uin:      stringValue(r.Uin),
	}
	if r.AppId != nil {
		id.AppID = *r.AppId
	}
	if id.OwnerUin == "" {
		return nil, errors.New("tencentcloud: GetUserAppId returned no OwnerUin")
	}
	return id, nil
}

// regionStateAvailable is the RegionState of a region the account can use.
const regionStateAvailable = "AVAILABLE"

// Regions returns the regions in scope: the CVM regions available to the
// account, narrowed by the region filter. The list is cached.
func (c *TencentcloudConnection) Regions() ([]string, error) {
	c.regionsLock.Lock()
	defer c.regionsLock.Unlock()
	if c.regions != nil {
		return c.regions, nil
	}
	client, err := c.CVM(c.region)
	if err != nil {
		return nil, err
	}
	resp, err := client.DescribeRegions(cvm.NewDescribeRegionsRequest())
	if err != nil {
		return nil, err
	}
	c.regions = FilterRegions(availableRegions(resp), c.regionFilter)
	return c.regions, nil
}

func availableRegions(resp *cvm.DescribeRegionsResponse) []string {
	res := []string{}
	if resp == nil || resp.Response == nil {
		return res
	}
	for _, r := range resp.Response.RegionSet {
		if r == nil || r.Region == nil || *r.Region == "" {
			continue
		}
		if r.RegionState != nil && *r.RegionState != regionStateAvailable {
			continue
		}
		res = append(res, *r.Region)
	}
	return res
}

// AccountIdentifier returns the platform ID of a Tencent Cloud account asset.
func AccountIdentifier(ownerUin string) string {
	return platformIDAccount + ownerUin
}

func stringValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
