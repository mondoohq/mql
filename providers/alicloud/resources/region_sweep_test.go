// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	rdsclient "github.com/alibabacloud-go/rds-20140815/v17/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// All errors in this file are synthetic, in the shapes the SDKs return.

func dnsErr(notFound bool) error {
	return fmt.Errorf("Post: %w", &net.OpError{Op: "dial", Err: &net.DNSError{Err: "lookup", Name: "example.invalid", IsNotFound: notFound}})
}

func TestRegionSweepFailed(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		skip bool
	}{
		{"refused", teaErr(403, "NoPermission"), true},
		{"service not open", teaErr(400, "Forbidden.NotOpen"), true},
		{"region unknown to the service", teaErr(404, "InvalidRegionId.NotFound"), true},
		{"region without a service host", dnsErr(true), true},
		{"other client error", teaErr(400, "InvalidParameter"), true},
		{"throttled", teaErr(400, "Throttling.User"), false},
		{"throttled with a 403", teaErr(403, "ReadQuotaExceed"), false},
		{"transient with a 400", teaErr(400, "TimeoutRetryLater"), false},
		{"server fault", teaErr(500, "InternalError"), false},
		{"access key rejected", teaErr(404, "InvalidAccessKeyId.NotFound"), false},
		{"token expired", teaErr(400, "InvalidSecurityToken.Expired"), false},
		{"lookup failed", dnsErr(false), false},
		{"connection lost", errors.New("read: connection reset by peer"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := newRegionSweep("RDS", "rds:DescribeDBInstances").failed("cn-shanghai", tc.err)
			if tc.skip {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.err)
			assert.Contains(t, err.Error(), "cn-shanghai")
		})
	}

	t.Run("a refusal after the first page is returned", func(t *testing.T) {
		s := newRegionSweep("RDS", "rds:DescribeDBInstances")
		s.answered("cn-shanghai")
		require.Error(t, s.failed("cn-shanghai", teaErr(403, "NoPermission")))
		require.NoError(t, s.failed("cn-beijing", teaErr(403, "NoPermission")), "another region starts over")
		require.Error(t, s.failed("cn-hongkong", pageError(false, teaErr(403, "NoPermission"))))
		require.NoError(t, s.failed("cn-hongkong", pageError(true, teaErr(403, "NoPermission"))))
	})
}

func TestRegionSweepResult(t *testing.T) {
	sweep := func(errs ...error) (*regionSweep, *plugin.TValue[[]any]) {
		s := newRegionSweep("RDS", "rds:DescribeDBInstances")
		for i, err := range errs {
			region := fmt.Sprintf("region-%d", i)
			if err == nil {
				s.answered(region)
				continue
			}
			require.NoError(t, s.failed(region, err))
		}
		return s, &plugin.TValue[[]any]{}
	}
	refused, notOpen := teaErr(403, "NoPermission"), teaErr(400, "Forbidden.NotOpen")

	for _, tc := range []struct {
		name     string
		errs     []error
		null     bool
		err      bool
		kindWhen llx.ErrorKind // with structured errors
	}{
		{"one region answered", []error{refused, nil}, false, false, 0},
		{"no regions", nil, false, false, 0},
		{"every region refused", []error{notOpen, refused}, true, false, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"service not open anywhere", []error{notOpen, notOpen}, false, false, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		{"no service host anywhere", []error{dnsErr(true)}, true, false, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		{"request rejected everywhere", []error{teaErr(400, "InvalidParameter")}, false, true, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, field := sweep(tc.errs...)
			res, err := s.result([]any{}, field)
			assert.Equal(t, tc.err, err != nil)
			assert.Equal(t, tc.null, field.IsNull())
			assert.Equal(t, !tc.null && !tc.err, res != nil)
		})
		t.Run(tc.name+" with structured errors", func(t *testing.T) {
			enableStructuredErrors(t)
			s, field := sweep(tc.errs...)
			_, err := s.result([]any{}, field)
			assert.Equal(t, tc.err || tc.kindWhen != 0, err != nil)
			assert.Equal(t, tc.kindWhen, llx.KindOf(err))
			assert.False(t, field.IsNull())
		})
	}
}

// rdsRegion is an RDS client answered by handler, which gets the page number.
func rdsRegion(t *testing.T, handler func(page string) (int, string)) *rdsclient.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, body := handler(r.FormValue("PageNumber"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := rdsclient.NewClient(testOpenAPIConfig(srv))
	require.NoError(t, err)
	return client
}

func rdsFailure(status int, code string) (int, string) {
	return status, `{"Code":"` + code + `","Message":"m","RequestId":"r"}`
}

const rdsPage = `{"TotalRecordCount":%d,"Items":{"DBInstance":[{"DBInstanceId":"rm-example","Engine":"MySQL"}]}}`

func testRds(t *testing.T, clients map[string]*rdsclient.Client) *mqlAlicloudRds {
	t.Helper()
	regions, byKey := []string{}, map[string]any{}
	for _, region := range []string{"cn-beijing", "cn-shanghai"} {
		if c, ok := clients[region]; ok {
			regions = append(regions, region)
			byKey["rds/"+region] = c
		}
	}
	return &mqlAlicloudRds{MqlRuntime: testRuntime(regions, byKey)}
}

func TestRdsInstancesAcrossRegions(t *testing.T) {
	one := func(string) (int, string) { return 200, fmt.Sprintf(rdsPage, 1) }
	fail := func(status int, code string) func(string) (int, string) {
		return func(string) (int, string) { return rdsFailure(status, code) }
	}

	t.Run("a refused region is skipped", func(t *testing.T) {
		rds := testRds(t, map[string]*rdsclient.Client{"cn-beijing": rdsRegion(t, fail(403, "NoPermission")), "cn-shanghai": rdsRegion(t, one)})
		v := rds.GetInstances()
		require.NoError(t, v.Error)
		assert.Len(t, v.Data, 1)
	})
	t.Run("a throttled region fails the list", func(t *testing.T) {
		rds := testRds(t, map[string]*rdsclient.Client{"cn-beijing": rdsRegion(t, fail(400, "Throttling.User")), "cn-shanghai": rdsRegion(t, one)})
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(rds.GetInstances().Error))
	})
	t.Run("a failed second page fails the list", func(t *testing.T) {
		rds := testRds(t, map[string]*rdsclient.Client{"cn-beijing": rdsRegion(t, func(page string) (int, string) {
			if page == "1" {
				return 200, fmt.Sprintf(rdsPage, 150)
			}
			return rdsFailure(403, "NoPermission")
		})})
		require.Error(t, rds.GetInstances().Error)
	})
	t.Run("every region refused is null", func(t *testing.T) {
		rds := testRds(t, map[string]*rdsclient.Client{"cn-beijing": rdsRegion(t, fail(403, "NoPermission"))})
		v := rds.GetInstances()
		require.NoError(t, v.Error)
		assert.True(t, v.IsNull())
	})
}

func TestDiscoverSkipsRefusedTarget(t *testing.T) {
	enableStructuredErrors(t)
	discover := func(status int, code string) error {
		client := rdsRegion(t, func(string) (int, string) { return rdsFailure(status, code) })
		_, err := Discover(testRuntime([]string{"cn-beijing"}, map[string]any{"rds/cn-beijing": client}),
			&inventory.Config{Discover: &inventory.Discovery{Targets: []string{DiscoveryRdsInstances}}})
		return err
	}
	require.NoError(t, discover(403, "NoPermission"))
	require.Error(t, discover(500, "InternalError"))
}
