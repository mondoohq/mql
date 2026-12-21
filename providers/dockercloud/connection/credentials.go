// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/docker/cli/cli/config"
	dockercredentials "github.com/docker/cli/cli/config/credentials"
	"github.com/rs/zerolog/log"
)

const (
	// EnvUsername and EnvToken are the Docker Hub variables the provider has
	// always read. Docker's documentation uses the same names for Docker Hub
	// credentials in CI.
	EnvUsername = "DOCKERHUB_USERNAME"
	EnvToken    = "DOCKERHUB_TOKEN"
	// EnvDockerUsername and EnvDockerPassword are the variables Docker's
	// Terraform provider (docker/docker) reads.
	EnvDockerUsername = "DOCKER_USERNAME"
	EnvDockerPassword = "DOCKER_PASSWORD"
	// EnvOrganization sets the organization to scan.
	EnvOrganization = "DOCKERHUB_ORGANIZATION"

	// dockerHubAuthKey is the key `docker login` stores Docker Hub
	// credentials under, in config.json and in credential helpers.
	dockerHubAuthKey = "https://index.docker.io/v1/"
)

// Credentials is a Docker Hub sign-in: a Docker ID (or an organization name
// for an organization access token) and a password or access token.
type Credentials struct {
	Username string
	Secret   string
	// Source names where the credentials came from, for logs.
	Source string
}

// credentialSources is where the credentials are looked up. Tests replace it.
type credentialSources struct {
	getenv func(string) string
	// dockerLogin returns the Docker Hub sign-in saved by `docker login`.
	dockerLogin func() (Credentials, error)
}

// EnvCredentials returns the credentials set in the environment, without
// looking at the `docker login` sign-in.
func EnvCredentials(username, secret string) Credentials {
	return credentialSources{getenv: os.Getenv}.env(username, secret)
}

// ResolveCredentials finds the Docker Hub credentials. The secret comes from
// the first source that has one: the explicit secret (the --token flag),
// DOCKERHUB_TOKEN, DOCKER_PASSWORD, then the Docker Hub sign-in of
// `docker login`. The username is the explicit one, else the username
// variable that belongs with the secret's variable, else the other one. With
// the `docker login` sign-in, the username is the one docker saved; a
// different username set by flag or variable is an error.
func ResolveCredentials(username, secret string) (Credentials, error) {
	return credentialSources{getenv: os.Getenv, dockerLogin: dockerLoginCredentials}.resolve(username, secret)
}

func (s credentialSources) env(username, secret string) Credentials {
	username = strings.TrimSpace(username)
	hubUser := strings.TrimSpace(s.getenv(EnvUsername))
	dockerUser := strings.TrimSpace(s.getenv(EnvDockerUsername))

	pick := func(users ...string) string {
		for _, u := range append([]string{username}, users...) {
			if u != "" {
				return u
			}
		}
		return ""
	}

	if t := strings.TrimSpace(secret); t != "" {
		return Credentials{Username: pick(hubUser, dockerUser), Secret: t, Source: "flag"}
	}
	if t := strings.TrimSpace(s.getenv(EnvToken)); t != "" {
		return Credentials{Username: pick(hubUser, dockerUser), Secret: t, Source: EnvToken}
	}
	if t := strings.TrimSpace(s.getenv(EnvDockerPassword)); t != "" {
		return Credentials{Username: pick(dockerUser, hubUser), Secret: t, Source: EnvDockerPassword}
	}
	return Credentials{Username: pick(hubUser, dockerUser)}
}

func (s credentialSources) resolve(username, secret string) (Credentials, error) {
	creds := s.env(username, secret)
	if creds.Secret != "" || s.dockerLogin == nil {
		return creds, nil
	}

	login, err := s.dockerLogin()
	if err != nil {
		return Credentials{}, err
	}
	if login.Secret == "" {
		return creds, nil
	}
	if creds.Username != "" && !strings.EqualFold(creds.Username, login.Username) {
		return Credentials{}, fmt.Errorf("user %q was requested, but `docker login` is signed in to Docker Hub as %q (pass --token for %q, or run `docker login` as that user)", creds.Username, login.Username, creds.Username)
	}
	return login, nil
}

// dockerLoginCredentials reads the Docker Hub sign-in from docker's config
// directory ($DOCKER_CONFIG, else ~/.docker).
func dockerLoginCredentials() (Credentials, error) {
	return readDockerLogin(config.Dir(), dockercredentials.DetectDefaultStore)
}

// readDockerLogin reads the Docker Hub entry of config.json in dir through
// docker's own credential store: the credential helper configured for
// Docker Hub (credHelpers, else credsStore) or the file's auths, the same
// way docker does. Only the Docker Hub entry is read, so a sign-in for
// another registry is never sent to Docker Hub. detectStore picks the
// platform's default helper when the file has no credentials, as docker
// does; tests replace it.
func readDockerLogin(dir string, detectStore func(string) string) (Credentials, error) {
	cfg, err := config.Load(dir)
	if err != nil {
		return Credentials{}, fmt.Errorf("cannot read the docker config: %w", err)
	}
	if !cfg.ContainsAuth() {
		cfg.CredentialsStore = detectStore(cfg.CredentialsStore)
	}

	auth, err := cfg.GetAuthConfig(dockerHubAuthKey)
	if err != nil {
		return Credentials{}, fmt.Errorf("cannot read the Docker Hub login of `docker login` from %s: %w", cfg.Filename, err)
	}
	if auth.Password == "" {
		if auth.IdentityToken != "" {
			return Credentials{}, errors.New("the Docker Hub login of `docker login` holds an identity token, which the Docker Hub API does not accept (use --user and --token, or set DOCKERHUB_USERNAME and DOCKERHUB_TOKEN)")
		}
		return Credentials{}, nil
	}
	if auth.Username == "" {
		return Credentials{}, errors.New("the Docker Hub login of `docker login` has no username (run `docker login` again)")
	}
	log.Debug().Str("config", cfg.Filename).Str("user", auth.Username).Msg("dockercloud> using the Docker Hub login of `docker login`")
	return Credentials{Username: auth.Username, Secret: auth.Password, Source: "docker login"}, nil
}
