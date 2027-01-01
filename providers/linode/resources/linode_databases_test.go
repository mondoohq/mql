// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: the MySQL example of
// https://techdocs.akamai.com/linode-api/reference/get-databases-instances,
// with a pending update added. A forked cluster in no VPC.
const databaseMySQL = `{"allow_list":["192.0.2.202/24","192.0.2.14/24"],"cluster_size":3,"created":"2022-01-01T00:01:01","encrypted":true,"engine":"mysql","fork":{"restore_time":"2024-10-14T19:55:12","source":124},"hosts":{"primary":"lin-123-456-mysql-mysql-primary.servers.linodedb.net","standby":"lin-123-456-mysql-primary-private.servers.linodedb.net"},"id":123,"instance_uri":"/v4/databases/mysql/instances/123","label":"example-db","members":{"45.56.110.70":"primary","45.79.159.239":"failover","69.164.209.80":"failover"},"oldest_restore_time":"2024-10-03T20:48:05","platform":"rdbms-default","port":3306,"private_network":null,"region":"us-east","status":"active","total_disk_size_gb":15,"type":"g6-dedicated-2","updated":"2022-01-01T00:01:01","updates":{"day_of_week":1,"duration":4,"frequency":"weekly","hour_of_day":0,"pending":[{"deadline":null,"description":"Log configuration options changes required","planned_for":"2044-09-15T17:15:12"}]},"used_disk_size_gb":2,"version":"8.0.26"}`

// Synthetic: a PostgreSQL cluster open to every address, in a VPC that keeps
// public access; no target showed this.
const databasePostgresOpen = `{"allow_list":["0.0.0.0/0"],"cluster_size":1,"created":"2023-02-01T00:01:01","encrypted":true,"engine":"postgresql","fork":null,"hosts":{"primary":"lin-124-pg-primary.servers.linodedb.net","standby":null},"id":124,"label":"open-pg","members":{},"oldest_restore_time":null,"platform":"rdbms-default","port":5432,"private_network":{"vpc_id":77,"subnet_id":78,"public_access":true},"region":"eu-central","status":"active","type":"g6-nanode-1","updated":"2023-02-02T00:01:01","updates":{"day_of_week":7,"duration":4,"frequency":"weekly","hour_of_day":22,"pending":[]},"version":"16.4"}`

// Synthetic: a cluster open to every address but reachable only inside its
// VPC, forked from a cluster that no longer exists; no target showed this.
const databaseVPCOnly = `{"allow_list":["::/0","10.0.0.0/8"],"cluster_size":2,"engine":"mysql","fork":{"source":999},"hosts":{"primary":"lin-125-private.servers.linodedb.net"},"id":125,"label":"vpc-only","port":3306,"private_network":{"vpc_id":77,"subnet_id":78,"public_access":false},"region":"us-east","status":"active","type":"g6-dedicated-2","updates":{},"version":"8.0.26"}`

// Synthetic: a cluster with an empty allow list; no target showed this.
const databaseClosed = `{"allow_list":[],"cluster_size":1,"engine":"postgresql","hosts":{"primary":"lin-126.servers.linodedb.net"},"id":126,"label":"closed","port":5432,"region":"us-east","status":"provisioning","type":"g6-nanode-1","version":"16.4"}`

func TestDatabases(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/databases/instances": page(databaseMySQL, databasePostgresOpen, databaseVPCOnly, databaseClosed),
	})
	list := r.GetDatabases()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 4)

	my := list.Data[0].(*mqlLinodeDatabase)
	assert.Equal(t, int64(123), my.Id.Data)
	assert.Equal(t, "example-db", my.Label.Data)
	assert.Equal(t, "mysql", my.Engine.Data)
	assert.Equal(t, "8.0.26", my.Version.Data)
	assert.Equal(t, "us-east", my.Region.Data)
	assert.Equal(t, "active", my.Status.Data)
	assert.Equal(t, "g6-dedicated-2", my.Type.Data)
	assert.Equal(t, int64(3), my.ClusterSize.Data)
	assert.Equal(t, "rdbms-default", my.Platform.Data)
	assert.True(t, my.Encrypted.Data)
	assert.Equal(t, "lin-123-456-mysql-mysql-primary.servers.linodedb.net", my.PrimaryHost.Data)
	assert.Equal(t, "lin-123-456-mysql-primary-private.servers.linodedb.net", my.StandbyHost.Data)
	assert.Equal(t, int64(3306), my.Port.Data)
	assert.Equal(t, map[string]any{"45.56.110.70": "primary", "45.79.159.239": "failover", "69.164.209.80": "failover"}, my.Members.Data)
	assert.Equal(t, []any{"192.0.2.202/24", "192.0.2.14/24"}, my.AllowList.Data)
	assert.False(t, my.AllowsAnyAddress.Data)
	assert.Zero(t, my.cacheVpcId, "a cluster in no VPC keeps no VPC id")
	assert.Zero(t, my.cacheSubnetId)
	assert.True(t, my.PublicNetworkAccess.Data, "a cluster in no VPC has only a public endpoint")
	assert.False(t, my.InternetReachable.Data)
	assert.Equal(t, "weekly", my.MaintenanceFrequency.Data)
	assert.Equal(t, int64(1), my.MaintenanceDayOfWeek.Data)
	assert.Equal(t, int64(0), my.MaintenanceHourOfDay.Data)
	assert.Equal(t, int64(4), my.MaintenanceDurationHours.Data)
	assert.Equal(t, []any{map[string]any{
		"description": "Log configuration options changes required",
		"deadline":    nil,
		"plannedFor":  "2044-09-15T17:15:12Z",
	}}, my.PendingUpdates.Data)
	assert.Equal(t, time.Date(2024, 10, 14, 19, 55, 12, 0, time.UTC), my.ForkRestoredAt.Data.UTC())
	assert.Equal(t, time.Date(2024, 10, 3, 20, 48, 5, 0, time.UTC), my.OldestRestoreAt.Data.UTC())
	assert.Equal(t, 2022, my.CreatedAt.Data.Year())
	assert.Equal(t, 2022, my.UpdatedAt.Data.Year())
	src := my.GetForkSource()
	require.NoError(t, src.Error)
	require.NotNil(t, src.Data)
	assert.Equal(t, int64(124), src.Data.Id.Data)

	pg := list.Data[1].(*mqlLinodeDatabase)
	assert.Equal(t, "postgresql", pg.Engine.Data)
	assert.True(t, pg.StandbyHost.IsNull())
	assert.Empty(t, pg.Members.Data)
	assert.True(t, pg.AllowsAnyAddress.Data)
	assert.Equal(t, 77, pg.cacheVpcId)
	assert.Equal(t, 78, pg.cacheSubnetId)
	assert.True(t, pg.PublicNetworkAccess.Data)
	assert.True(t, pg.InternetReachable.Data)
	assert.Equal(t, int64(7), pg.MaintenanceDayOfWeek.Data)
	assert.Equal(t, int64(22), pg.MaintenanceHourOfDay.Data)
	assert.Empty(t, pg.PendingUpdates.Data)
	assert.True(t, pg.OldestRestoreAt.IsNull(), "an absent restore time is null, not year 1")
	assert.True(t, pg.ForkRestoredAt.IsNull())
	assert.True(t, pg.GetForkSource().IsNull(), "a cluster that is not a fork has no source")

	vpc := list.Data[2].(*mqlLinodeDatabase)
	assert.True(t, vpc.AllowsAnyAddress.Data, "an IPv6 zero prefix admits every address")
	assert.False(t, vpc.PublicNetworkAccess.Data)
	assert.False(t, vpc.InternetReachable.Data, "an open allow list behind a VPC without public access")
	assert.True(t, vpc.MaintenanceFrequency.IsNull())
	assert.True(t, vpc.Platform.IsNull())
	assert.True(t, vpc.CreatedAt.IsNull())
	gone := vpc.GetForkSource()
	require.NoError(t, gone.Error)
	assert.True(t, gone.IsNull(), "a source the list does not hold is null")
	assert.True(t, vpc.ForkRestoredAt.IsNull())

	closed := list.Data[3].(*mqlLinodeDatabase)
	assert.Empty(t, closed.AllowList.Data)
	assert.False(t, closed.AllowsAnyAddress.Data)
	assert.True(t, closed.PublicNetworkAccess.Data)
	assert.False(t, closed.InternetReachable.Data)

	assert.Equal(t, 1, calls.get("/databases/instances"), "fork sources resolve from the one list")
}

// Synthetic: a token without databases:read_only.
func TestDatabasesRefused(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/databases/instances": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
	})
	list := r.GetDatabases()
	require.Error(t, list.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(list.Error))
	var lerr *llx.Error
	require.True(t, errors.As(list.Error, &lerr))
	assert.Equal(t, []string{"databases:read_only"}, lerr.Permissions)
}

// Synthetic: the VPC attachments the API can describe; no target showed these.
func TestDatabasePublicAccess(t *testing.T) {
	assert.True(t, databasePublicAccess(nil), "no VPC")
	assert.True(t, databasePublicAccess(&linodego.DatabasePrivateNetwork{}), "an attachment that names no VPC")
	assert.True(t, databasePublicAccess(&linodego.DatabasePrivateNetwork{VPCID: 1, SubnetID: 2, PublicAccess: true}))
	assert.False(t, databasePublicAccess(&linodego.DatabasePrivateNetwork{VPCID: 1, SubnetID: 2}))
}

// Synthetic: an update with both times, in another zone, and one with none.
func TestPendingUpdates(t *testing.T) {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.FixedZone("x", 2*3600))
	got := pendingUpdates([]linodego.DatabaseMaintenanceWindowPending{
		{Description: "minor version", Deadline: &at, PlannedFor: &at},
		{Description: "none"},
	})
	assert.Equal(t, []any{
		map[string]any{"description": "minor version", "deadline": "2026-03-01T10:00:00Z", "plannedFor": "2026-03-01T10:00:00Z"},
		map[string]any{"description": "none", "deadline": nil, "plannedFor": nil},
	}, got)
	assert.Empty(t, pendingUpdates(nil))
}
