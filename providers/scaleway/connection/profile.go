// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// OPTION_PROFILE names the Scaleway CLI profile to read.
	OPTION_PROFILE = "profile"
	// OPTION_API_URL and OPTION_S3_ENDPOINT pin the hosts the credentials of
	// a CLI profile are sent to. They are set from the profile, not by flags.
	OPTION_API_URL     = "api-url"
	OPTION_S3_ENDPOINT = "s3-endpoint"
	// OPTION_DEFAULT_REGION and OPTION_DEFAULT_ZONE are the client's default
	// region and zone, set from the profile.
	OPTION_DEFAULT_REGION = "default-region"
	OPTION_DEFAULT_ZONE   = "default-zone"

	// The variables the Scaleway CLI and SDK read.
	SCW_PROFILE_VAR        = "SCW_PROFILE"
	SCW_DEFAULT_REGION_VAR = "SCW_DEFAULT_REGION"
	SCW_DEFAULT_ZONE_VAR   = "SCW_DEFAULT_ZONE"

	// DefaultAPIURL is the API the Scaleway SDK talks to unless a profile
	// or SCW_API_URL names another one.
	DefaultAPIURL = "https://api.scaleway.com"
)

// ApplyCLIProfile fills conf from a profile of the Scaleway CLI's config file
// (~/.config/scw/config.yaml, or SCW_CONFIG_PATH), read with the Scaleway
// SDK. It runs where the CLI runs, so what it reads travels with the
// inventory.
//
// The profile is profileName (the --profile flag), else SCW_PROFILE, else the
// file's active_profile, else the default profile. A named profile that does
// not exist, or has no API key, is an error. The API key of the profile is
// used only when neither a flag nor SCW_ACCESS_KEY/SCW_SECRET_KEY supplies
// one; without a named profile the file is then not read at all. The
// profile's organization, project, region and zone fill only what flags and
// the environment leave unset.
//
// The profile's API key is sent only to the profile's api_url (or the
// default Scaleway API) and s3_endpoint (or the regional Object Storage
// endpoints). SCW_API_URL or SCW_S3_ENDPOINT naming another host is an error.
func ApplyCLIProfile(conf *inventory.Config, profileName string) error {
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}
	haveKeys := os.Getenv(SCW_ACCESS_KEY_VAR) != "" || os.Getenv(SCW_SECRET_KEY_VAR) != ""
	for _, cred := range conf.Credentials {
		if cred.User != "" || len(cred.Secret) != 0 {
			haveKeys = true
		}
	}

	if profileName == "" {
		profileName = strings.TrimSpace(os.Getenv(SCW_PROFILE_VAR))
	}
	named := profileName != ""
	if haveKeys && !named {
		return nil
	}

	path := scw.GetConfigPath()
	cfg, err := scw.LoadConfig()
	if err != nil {
		var notFound *scw.ConfigFileNotFoundError
		if errors.As(err, &notFound) {
			if named {
				return fmt.Errorf("the Scaleway CLI profile %q was requested, but there is no Scaleway config file at %s", profileName, path)
			}
			return nil
		}
		return fmt.Errorf("cannot read the Scaleway config file %s: %w", path, err)
	}

	if !named {
		profileName = scw.DefaultProfileName
		if cfg.ActiveProfile != nil && *cfg.ActiveProfile != "" {
			profileName = *cfg.ActiveProfile
		}
	}
	profile, err := getProfile(cfg, profileName)
	if err != nil {
		return fmt.Errorf("%w in %s", err, path)
	}

	if !haveKeys {
		accessKey, secretKey := deref(profile.AccessKey), deref(profile.SecretKey)
		if accessKey == "" || secretKey == "" {
			if named {
				return fmt.Errorf("the Scaleway CLI profile %q in %s has no access_key and secret_key (run `scw init`)", profileName, path)
			}
			log.Debug().Str("profile", profileName).Msg("scaleway> the active Scaleway CLI profile has no API key")
			return nil
		}
		if err := pinProfileHosts(conf, profile, profileName); err != nil {
			return err
		}
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(accessKey, secretKey))
		log.Debug().Str("profile", profileName).Str("path", path).Msg("scaleway> using the API key of a Scaleway CLI profile")
	}

	for _, fill := range []struct {
		option, env string
		value       *string
	}{
		{OPTION_ORGANIZATION_ID, SCW_ORGANIZATION_ID_VAR, profile.DefaultOrganizationID},
		{OPTION_PROJECT_ID, SCW_PROJECT_ID_VAR, profile.DefaultProjectID},
		{OPTION_DEFAULT_REGION, SCW_DEFAULT_REGION_VAR, profile.DefaultRegion},
		{OPTION_DEFAULT_ZONE, SCW_DEFAULT_ZONE_VAR, profile.DefaultZone},
	} {
		if conf.Options[fill.option] != "" || os.Getenv(fill.env) != "" {
			continue
		}
		if v := deref(fill.value); v != "" {
			conf.Options[fill.option] = v
		}
	}
	return nil
}

// getProfile returns a profile of the config. A named profile inherits what
// it leaves unset from the default profile, as it does for the Scaleway CLI.
func getProfile(cfg *scw.Config, name string) (*scw.Profile, error) {
	if name != scw.DefaultProfileName {
		if p, ok := cfg.Profiles[name]; !ok || p == nil {
			return nil, fmt.Errorf("the Scaleway CLI profile %q was not found", name)
		}
	}
	return cfg.GetProfile(name)
}

// pinProfileHosts records the API and Object Storage hosts of the profile on
// conf, so its API key is never sent anywhere else, and fails when the
// environment points the connection at a different host.
func pinProfileHosts(conf *inventory.Config, profile *scw.Profile, profileName string) error {
	apiURL := deref(profile.APIURL)
	if apiURL == "" {
		apiURL = DefaultAPIURL
	}
	for _, want := range []struct {
		option, env, profileValue string
	}{
		{OPTION_API_URL, SCW_API_URL_VAR, apiURL},
		{OPTION_S3_ENDPOINT, SCW_S3_ENDPOINT_VAR, deref(profile.S3Endpoint)},
	} {
		if other := os.Getenv(want.env); other != "" && !sameURL(other, want.profileValue) {
			return fmt.Errorf("the API key of the Scaleway CLI profile %q is only sent to the profile's own endpoint, but %s is %q; unset it or pass --%s and --%s",
				profileName, want.env, other, OPTION_ACCESS_KEY, OPTION_SECRET_KEY)
		}
		if want.profileValue != "" {
			conf.Options[want.option] = want.profileValue
		}
	}
	return nil
}

// sameURL reports whether two endpoint URLs name the same scheme, host and
// path. An empty side matches only another empty side.
func sameURL(a, b string) bool {
	if a == "" || b == "" {
		return a == b
	}
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Host, ub.Host) &&
		strings.TrimRight(ua.Path, "/") == strings.TrimRight(ub.Path, "/")
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(*s)
}
