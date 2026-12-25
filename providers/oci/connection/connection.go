// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"sync"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/identity"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type OciConnection struct {
	plugin.Connection
	Conf        *inventory.Config
	asset       *inventory.Asset
	config      common.ConfigurationProvider
	tenancyOcid string

	// Filters narrows what the scan looks at. Region and compartment filters
	// are applied where the region x compartment fan-out is built, so they
	// affect every lister; tag filters only choose which resources discovery
	// turns into assets. See filters.go.
	Filters DiscoveryFilters

	// The compartment tree, resolved once per connection. Every
	// compartment-scoped lister needs the full list to fan out over, and there
	// are a dozen of them, so without this a scan re-walked the paginated
	// ListCompartments for each one. The tree does not change mid-scan, and on
	// a large tenancy those repeats are both slow and a good way to run into
	// Identity rate limits.
	// compartmentIndex is that same list keyed by OCID, built on first use.
	// Nearly every resource in the provider reports the compartment it lives
	// in, so the lookup runs once per resource rather than once per scan; a
	// walk of the list per lookup would be O(resources x compartments).
	// compartmentFetchErr holds the last tree fetch failure, honoured for
	// compartmentFetchRetryAfter so a throttled Identity API is retried a
	// handful of times per scan rather than once per resource. See
	// GetCompartments for why the failure is held briefly instead of forever.
	compartmentLock     sync.Mutex
	compartmentList     []identity.Compartment
	compartmentIndex    map[string]identity.Compartment
	compartmentsDone    bool
	compartmentFetchErr error
	compartmentFetchAt  time.Time

	// The subset of the tree the caller holds INSPECT on, resolved once per
	// connection and only when something asks. It cannot come from the walk
	// above: ListCompartments fills in isAccessible only when it is asked for
	// the accessible subset, and asking for that subset also truncates the
	// listing to it - so a scan cannot both enumerate the whole tree and read
	// the flag from the same call. See AccessibleCompartmentIDs.
	accessibleLock sync.Mutex
	accessibleIDs  map[string]struct{}
	accessibleDone bool

	// Service clients, keyed by "<service>/<region-or-endpoint>". See
	// cachedClient in clients.go for why they are shared rather than rebuilt.
	clients sync.Map
}

func NewOciConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*OciConnection, error) {
	conn := &OciConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		Filters:    DiscoveryFiltersFromOpts(conf.Options),
	}

	var (
		configProvider common.ConfigurationProvider
		err            error
	)
	// A private key given on the command line or in an inventory keeps
	// precedence over --auth-method, as it always has.
	if authMethod := conf.Options["auth-method"]; usesPrincipalAuth(authMethod) && !hasPrivateKeyCredential(conf) {
		profile := firstNonEmpty(conf.Options["profile"], os.Getenv(EnvProfile))
		configProvider, err = principalConfigProvider(authMethod, profile)
	} else {
		// API key: each field from its flag, else its OCI_CLI_* variable,
		// else the config file profile. See apiKeyConfig.
		configProvider, err = apiKeyConfig(conf)
	}
	if err != nil {
		return nil, err
	}
	tenancyOcid, err := configProvider.TenancyOCID()
	if err != nil {
		return nil, err
	}

	conn.config = configProvider
	conn.tenancyOcid = tenancyOcid

	return conn, nil
}

func (s *OciConnection) Name() string {
	return "oci"
}

func (s *OciConnection) Asset() *inventory.Asset {
	return s.asset
}
