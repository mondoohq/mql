// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// OptionRegion is the connection option that names the CertCentral instance.
const OptionRegion = "region"

// OptionAPIURL is a connection option that replaces the root of the Services
// API. It has no flag: an inventory sets it for a proxy in front of
// CertCentral. The API key is sent to this address.
const OptionAPIURL = "api-url"

// DefaultRegion is the instance an account is on unless it was created on
// another one.
const DefaultRegion = "us"

// regionBaseURLs maps each CertCentral instance to the root of its Services
// API. The instances are separate: an account and its API keys exist on one
// of them only.
var regionBaseURLs = map[string]string{
	"us": "https://www.digicert.com/services/v2",
	"eu": "https://certcentral.digicert.eu/services/v2",
}

// Regions returns the names of the supported CertCentral instances.
func Regions() []string {
	out := make([]string, 0, len(regionBaseURLs))
	for k := range regionBaseURLs {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// NormalizeRegion returns the canonical name of a CertCentral instance, the
// default for an empty value, and an error for a name that is not known.
func NormalizeRegion(region string) (string, error) {
	region = strings.ToLower(strings.TrimSpace(region))
	if region == "" {
		return DefaultRegion, nil
	}
	if _, ok := regionBaseURLs[region]; !ok {
		return "", fmt.Errorf("unknown DigiCert region %q (supported: %s)", region, strings.Join(Regions(), ", "))
	}
	return region, nil
}

// EnvironmentAPIKey returns the API key from the environment, or the empty
// string when none is set.
func EnvironmentAPIKey() string {
	return strings.TrimSpace(os.Getenv("DIGICERT_API_KEY"))
}

// EnvironmentRegion returns the CertCentral instance named in the
// environment, or the empty string when none is set.
func EnvironmentRegion() string {
	return strings.TrimSpace(os.Getenv("DIGICERT_REGION"))
}

type DigicertConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	apiKey  string
	region  string
	baseURL string
	client  *http.Client
}

func NewDigicertConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*DigicertConnection, error) {
	region := conf.Options[OptionRegion]
	if region == "" {
		region = EnvironmentRegion()
	}
	region, err := NormalizeRegion(region)
	if err != nil {
		return nil, err
	}

	conn := &DigicertConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		region:     region,
		baseURL:    regionBaseURLs[region],
		client:     &http.Client{Timeout: 60 * time.Second},
	}
	if u := strings.TrimRight(strings.TrimSpace(conf.Options[OptionAPIURL]), "/"); u != "" {
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return nil, fmt.Errorf("the %s option must be an http or https URL", OptionAPIURL)
		}
		conn.baseURL = u
	}

	apiKey := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && len(cred.GetSecret()) != 0 {
			apiKey = string(cred.GetSecret())
		}
	}
	if apiKey == "" {
		apiKey = EnvironmentAPIKey()
	}
	if apiKey == "" {
		return nil, errors.New("a DigiCert CertCentral API key is required (use --api-key or set DIGICERT_API_KEY)")
	}
	conn.apiKey = apiKey

	return conn, nil
}

func (c *DigicertConnection) Name() string {
	return "digicert"
}

func (c *DigicertConnection) Asset() *inventory.Asset {
	return c.asset
}

// Region returns the name of the CertCentral instance this connection reads.
func (c *DigicertConnection) Region() string {
	return c.region
}
