// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	autoscaling "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/as/v20180419"
	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"
	cbs "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cbs/v20170312"
	cdb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cdb/v20170320"
	clb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/clb/v20180317"
	cloudaudit "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cloudaudit/v20190319"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	cvm "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cvm/v20170312"
	kms "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/kms/v20190118"
	postgres "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/postgres/v20170312"
	ssl "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/ssl/v20191205"
	tke "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/tke/v20180525"
	vpc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/vpc/v20170312"
	"github.com/tencentyun/cos-go-sdk-v5"

	"go.mondoo.com/mql/llx"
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

// CLB returns the Cloud Load Balancer client for a region.
func (c *TencentcloudConnection) CLB(region string) (*clb.Client, error) {
	return cachedClient(c, "clb/"+region, func() (*clb.Client, error) {
		client, err := clb.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// TKE returns the Tencent Kubernetes Engine client for a region.
func (c *TencentcloudConnection) TKE(region string) (*tke.Client, error) {
	return cachedClient(c, "tke/"+region, func() (*tke.Client, error) {
		client, err := tke.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// AutoScaling returns the Auto Scaling client for a region. TKE node pools
// keep the launch configuration of their nodes there.
func (c *TencentcloudConnection) AutoScaling(region string) (*autoscaling.Client, error) {
	return cachedClient(c, "as/"+region, func() (*autoscaling.Client, error) {
		client, err := autoscaling.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// CDB returns the TencentDB for MySQL client for a region.
func (c *TencentcloudConnection) CDB(region string) (*cdb.Client, error) {
	return cachedClient(c, "cdb/"+region, func() (*cdb.Client, error) {
		client, err := cdb.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// Postgres returns the TencentDB for PostgreSQL client for a region.
func (c *TencentcloudConnection) Postgres(region string) (*postgres.Client, error) {
	return cachedClient(c, "postgres/"+region, func() (*postgres.Client, error) {
		client, err := postgres.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// KMS returns the Key Management Service client for a region.
func (c *TencentcloudConnection) KMS(region string) (*kms.Client, error) {
	return cachedClient(c, "kms/"+region, func() (*kms.Client, error) {
		client, err := kms.NewClient(c.cred, region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// CloudAudit returns the CloudAudit client. The tracking configuration is
// account-wide, so it is bound to the default region.
func (c *TencentcloudConnection) CloudAudit() (*cloudaudit.Client, error) {
	return cachedClient(c, "cloudaudit", func() (*cloudaudit.Client, error) {
		client, err := cloudaudit.NewClient(c.cred, c.region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// SSL returns the SSL Certificate Service client. Certificates are
// account-wide, so it is bound to the default region.
func (c *TencentcloudConnection) SSL() (*ssl.Client, error) {
	return cachedClient(c, "ssl", func() (*ssl.Client, error) {
		client, err := ssl.NewClient(c.cred, c.region, c.ClientProfile())
		if err != nil {
			return nil, err
		}
		client.WithHttpTransport(c.transport)
		return client, nil
	})
}

// COSService returns the COS client that lists the account's buckets.
func (c *TencentcloudConnection) COSService() (*cos.Client, error) {
	return cachedClient(c, "cos", func() (*cos.Client, error) {
		u, err := c.cosURL("service.cos.myqcloud.com")
		if err != nil {
			return nil, err
		}
		return cos.NewClient(&cos.BaseURL{ServiceURL: u}, c.cosHTTPClient), nil
	})
}

// COSBucket returns a COS client of one bucket. It is not cached: a client
// is a small struct over the shared HTTP client, and keeping one per bucket
// for the life of the connection grows with the bucket count.
func (c *TencentcloudConnection) COSBucket(bucket, region string) (*cos.Client, error) {
	u, err := c.cosURL(bucket + ".cos." + region + ".myqcloud.com")
	if err != nil {
		return nil, err
	}
	return cos.NewClient(&cos.BaseURL{BucketURL: u}, c.cosHTTPClient), nil
}

// cosURL builds a COS endpoint URL. Under the endpoint override every request
// goes to the override host instead.
func (c *TencentcloudConnection) cosURL(host string) (*url.URL, error) {
	scheme := "https"
	if c.insecureHTTP {
		scheme = "http"
	}
	if c.endpoint != "" {
		host = c.endpoint
	}
	return url.Parse(scheme + "://" + host)
}

// newCosHTTPClient returns the HTTP client every COS client shares. It signs
// each request and sends it through the retrying transport.
func newCosHTTPClient(cred common.CredentialIface, transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: &cosCredentialTransport{cred: cred, next: transport}}
}

// cosCredentialTransport signs COS requests with the connection's credential,
// reading it per request so a refreshed temporary credential is picked up.
type cosCredentialTransport struct {
	cred common.CredentialIface
	next http.RoundTripper
}

func (t *cosCredentialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// One read, so a refresh between fields cannot mix two credentials.
	secretID, secretKey, token := t.cred.GetCredential()
	auth := &cos.AuthorizationTransport{
		SecretID:     secretID,
		SecretKey:    secretKey,
		SessionToken: token,
		Transport:    t.next,
	}
	return auth.RoundTrip(req)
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
// account, narrowed by the region filter. The list is cached. Having no region
// in scope is an error: every regional list would be empty without a single
// request.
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
	regions, err := regionsInScope(availableRegions(resp), c.regionFilter)
	if err != nil {
		return nil, err
	}
	c.regions = regions
	return c.regions, nil
}

// regionsInScope applies the region filter and fails when it leaves no region.
func regionsInScope(available, filter []string) ([]string, error) {
	if len(available) == 0 {
		return nil, llx.NotFound(errors.New("Tencent Cloud reports no region available to this account"))
	}
	regions := FilterRegions(available, filter)
	if len(regions) == 0 {
		return nil, llx.NotFound(fmt.Errorf("none of the requested regions (%s) is available to this Tencent Cloud account", strings.Join(filter, ", ")))
	}
	return regions, nil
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
