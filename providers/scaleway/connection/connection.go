// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/hashicorp/go-retryablehttp"
	account "github.com/scaleway/scaleway-sdk-go/api/account/v3"
	iam "github.com/scaleway/scaleway-sdk-go/api/iam/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// requestTimeout bounds a single Scaleway API request. The SDK's default
// HTTP client has no timeout, and the plugin runtime hands resources no
// context to carry a deadline, so without this a request that never answers
// hangs the scan. retryablehttp issues each retry as its own request, so this
// bounds an attempt rather than the whole retried operation.
var requestTimeout = 30 * time.Second

const PlatformIdScalewayOrganization = "//platformid.api.mondoo.app/runtime/scaleway/organization/"

type ScalewayConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client *scw.Client
	creds  Credentials
	// zoneFilter and regionFilter restrict the zones and regions queried;
	// empty means every one.
	zoneFilter   []string
	regionFilter []string

	httpClient *http.Client
	// s3Endpoint overrides the Object Storage endpoint (SCW_S3_ENDPOINT).
	s3Endpoint string
	s3Mu       sync.Mutex
	s3Clients  map[string]*s3.Client
}

func NewScalewayConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*ScalewayConnection, error) {
	creds := GetCredentials(conf)
	if creds.AccessKey == "" || creds.SecretKey == "" {
		return nil, fmt.Errorf("a Scaleway access key and secret key are required. "+
			"Use the --%s and --%s flags or set the %s and %s environment variables",
			OPTION_ACCESS_KEY, OPTION_SECRET_KEY, SCW_ACCESS_KEY_VAR, SCW_SECRET_KEY_VAR)
	}

	httpClient := newHTTPClient()
	client, err := newClient(creds, optionOrEnv(conf, OPTION_API_URL, SCW_API_URL_VAR), httpClient,
		optionOrEnv(conf, OPTION_DEFAULT_REGION, SCW_DEFAULT_REGION_VAR),
		optionOrEnv(conf, OPTION_DEFAULT_ZONE, SCW_DEFAULT_ZONE_VAR))
	if err != nil {
		return nil, err
	}

	return &ScalewayConnection{
		Connection:   plugin.NewConnection(id, asset),
		Conf:         conf,
		asset:        asset,
		client:       client,
		creds:        creds,
		zoneFilter:   GetZones(conf),
		regionFilter: GetRegions(conf),
		httpClient:   httpClient,
		s3Endpoint:   optionOrEnv(conf, OPTION_S3_ENDPOINT, SCW_S3_ENDPOINT_VAR),
	}, nil
}

// optionOrEnv returns the connection option, else the environment variable.
// An option set from a Scaleway CLI profile pins the profile's own endpoint.
func optionOrEnv(conf *inventory.Config, option, env string) string {
	if v := AssetOption(conf, option); v != "" {
		return v
	}
	return os.Getenv(env)
}

func newClient(creds Credentials, apiURL string, httpClient *http.Client, region, zone string) (*scw.Client, error) {
	opts := []scw.ClientOption{
		scw.WithAuth(creds.AccessKey, creds.SecretKey),
		scw.WithHTTPClient(httpClient),
		scw.WithUserAgent("mql-scaleway"),
		// Fewer, larger pages: list calls walk every page.
		scw.WithDefaultPageSize(100),
	}
	if creds.OrganizationID != "" {
		opts = append(opts, scw.WithDefaultOrganizationID(creds.OrganizationID))
	}
	if creds.ProjectID != "" {
		opts = append(opts, scw.WithDefaultProjectID(creds.ProjectID))
	}
	if apiURL != "" {
		opts = append(opts, scw.WithAPIURL(apiURL))
	}
	if region != "" {
		opts = append(opts, scw.WithDefaultRegion(scw.Region(region)))
	}
	if zone != "" {
		opts = append(opts, scw.WithDefaultZone(scw.Zone(zone)))
	}
	client, err := scw.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create Scaleway client: %w", err)
	}
	return client, nil
}

// newHTTPClient retries 429 and 5xx answers with backoff and adds a
// per-attempt timeout.
func newHTTPClient() *http.Client {
	rc := retryablehttp.NewClient()
	rc.Logger = log.New(io.Discard, "", 0)
	rc.HTTPClient.Timeout = requestTimeout
	return rc.StandardClient()
}

// Verify confirms the credentials work and settles the organization the
// connection is scoped to. Without an organization id it is read from the
// bearer of the API key the connection authenticates with.
func (c *ScalewayConnection) Verify() error {
	if c.creds.OrganizationID != "" {
		// Listing one project proves the credentials. A permission denial
		// still proves them: the key authenticated, it may only lack
		// project read access.
		_, err := account.NewProjectAPI(c.client).ListProjects(&account.ProjectAPIListProjectsRequest{
			OrganizationID: c.creds.OrganizationID,
			PageSize:       scw.Uint32Ptr(1),
		})
		var denied *scw.PermissionsDeniedError
		if err != nil && !errors.As(err, &denied) {
			return verifyError(err)
		}
		return nil
	}

	orgID, err := organizationFromAPIKey(iam.NewAPI(c.client), c.creds.AccessKey)
	if err != nil {
		return verifyError(err)
	}
	c.creds.OrganizationID = orgID
	return nil
}

// organizationFromAPIKey reads the organization of the user or application
// that bears the access key.
func organizationFromAPIKey(api *iam.API, accessKey string) (string, error) {
	key, err := api.GetAPIKey(&iam.GetAPIKeyRequest{AccessKey: accessKey})
	if err != nil {
		return "", err
	}
	switch {
	case key.UserID != nil && *key.UserID != "":
		u, err := api.GetUser(&iam.GetUserRequest{UserID: *key.UserID})
		if err != nil {
			return "", err
		}
		return u.OrganizationID, nil
	case key.ApplicationID != nil && *key.ApplicationID != "":
		a, err := api.GetApplication(&iam.GetApplicationRequest{ApplicationID: *key.ApplicationID})
		if err != nil {
			return "", err
		}
		return a.OrganizationID, nil
	}
	return "", errors.New("the API key has neither a user nor an application bearer")
}

// verifyError classifies a failed Verify by what the API answered (ADR 046).
// A failure without an answer stays unclassified.
func verifyError(err error) error {
	var denied *scw.DeniedAuthenticationError
	var resp *scw.ResponseError
	if errors.As(err, &denied) || (errors.As(err, &resp) && resp.StatusCode == http.StatusUnauthorized) {
		return llx.Unauthenticated(fmt.Errorf("invalid Scaleway credentials; verify the access key and secret key: %w", err),
			llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	}
	var perm *scw.PermissionsDeniedError
	if errors.As(err, &perm) {
		return llx.Forbidden(fmt.Errorf("could not determine the Scaleway organization; set --%s or %s: %w",
			OPTION_ORGANIZATION_ID, SCW_ORGANIZATION_ID_VAR, err), llx.WithPermissions("IAMReadOnly"))
	}
	wrapped := fmt.Errorf("failed to verify Scaleway connection: %w", err)
	if resp != nil {
		return plugin.ClassifyHTTPStatus(wrapped, resp.StatusCode, nil)
	}
	return wrapped
}

func (c *ScalewayConnection) Name() string            { return "scaleway" }
func (c *ScalewayConnection) Asset() *inventory.Asset { return c.asset }
func (c *ScalewayConnection) Client() *scw.Client     { return c.client }

// OrganizationID is the organization the connection is scoped to.
func (c *ScalewayConnection) OrganizationID() string { return c.creds.OrganizationID }

// DefaultProjectID is the project the client falls back to, or "".
func (c *ScalewayConnection) DefaultProjectID() string { return c.creds.ProjectID }

// Zones narrows the zones a product is offered in to the --zones filter. A
// filter naming a zone the product does not exist in is an error rather than
// a silently smaller scan.
func (c *ScalewayConnection) Zones(available []scw.Zone) ([]scw.Zone, error) {
	return filterZones(available, c.zoneFilter)
}

func filterZones(all []scw.Zone, filter []string) ([]scw.Zone, error) {
	return filterLocalities(all, filter, "zone")
}

// Regions narrows the regions a product is offered in to the --regions
// filter, the same way Zones does for zones.
func (c *ScalewayConnection) Regions(available []scw.Region) ([]scw.Region, error) {
	return filterLocalities(available, c.regionFilter, "region")
}

func filterLocalities[L ~string](all []L, filter []string, kind string) ([]L, error) {
	if len(filter) == 0 {
		return all, nil
	}
	out := make([]L, 0, len(filter))
	for _, name := range filter {
		if !slices.Contains(all, L(name)) {
			return nil, fmt.Errorf("unknown Scaleway %s %q (available: %v)", kind, name, all)
		}
		out = append(out, L(name))
	}
	return out, nil
}

// S3Client returns an Object Storage client for the region, scoped to the
// project. Object Storage is S3-compatible; a project is selected by
// appending "@<project id>" to the access key, as the Scaleway CLI and
// Terraform provider do. Clients are cached per region and project.
func (c *ScalewayConnection) S3Client(region, projectID string) *s3.Client {
	key := region + "/" + projectID
	c.s3Mu.Lock()
	defer c.s3Mu.Unlock()
	if cl, ok := c.s3Clients[key]; ok {
		return cl
	}
	if c.s3Clients == nil {
		c.s3Clients = map[string]*s3.Client{}
	}
	cl := newS3Client(c.creds, region, projectID, c.s3Endpoint, c.httpClient)
	c.s3Clients[key] = cl
	return cl
}

// S3Endpoint is the Object Storage API endpoint of a region.
func S3Endpoint(region string) string {
	return "https://s3." + region + ".scw.cloud"
}

func newS3Client(creds Credentials, region, projectID, endpoint string, httpClient *http.Client) *s3.Client {
	accessKey := creds.AccessKey
	if projectID != "" {
		accessKey += "@" + projectID
	}
	pathStyle := endpoint != ""
	if endpoint == "" {
		endpoint = S3Endpoint(region)
	}
	return s3.New(s3.Options{
		Region:       region,
		BaseEndpoint: aws.String(endpoint),
		UsePathStyle: pathStyle,
		Credentials:  credentials.NewStaticCredentialsProvider(accessKey, creds.SecretKey, ""),
		HTTPClient:   httpClient,
		// httpClient already retries 429 and 5xx answers; a second retry
		// layer would multiply the attempts of a failing request.
		Retryer: aws.NopRetryer{},
	})
}

func (c *ScalewayConnection) PlatformInfo() *inventory.Platform {
	p := &inventory.Platform{
		TechnologyUrlSegments: []string{"cloud", "scaleway", "organization"},
	}
	PlatformByName("scaleway-organization").Apply(p)
	return p
}

// Identifier is the platform id of the organization.
func (c *ScalewayConnection) Identifier() string {
	return PlatformIdScalewayOrganization + c.creds.OrganizationID
}
