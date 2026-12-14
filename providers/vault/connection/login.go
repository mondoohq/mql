// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"go.mondoo.com/mql/llx"
)

// The auth methods the provider can log in with instead of a token.
const (
	AuthMethodToken      = "token"
	AuthMethodAppRole    = "approle"
	AuthMethodKubernetes = "kubernetes"
	AuthMethodJWT        = "jwt"
)

// DefaultKubernetesJWTFile is where Kubernetes mounts the token of a pod's
// service account. The kubernetes method reads it when no JWT is given. A
// variable so tests run the same inside a pod.
var DefaultKubernetesJWTFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// Login is how to log in with an auth method.
type Login struct {
	Method string // approle, kubernetes or jwt
	Mount  string // path of the auth method, without auth/
	Role   string // role of a kubernetes or jwt method
	// AppRole credentials. A role without bind_secret_id needs no secret ID.
	RoleID   string
	SecretID string
	// JWT of a kubernetes or jwt method.
	JWT string
}

// Validate reports a login that cannot succeed before anything is sent.
func (l *Login) Validate() error {
	switch l.Method {
	case AuthMethodAppRole:
		if l.RoleID == "" {
			return errors.New("the approle auth method needs a role ID, pass --role-id")
		}
	case AuthMethodKubernetes:
		if l.Role == "" {
			return errors.New("the kubernetes auth method needs a role, pass --role")
		}
		if l.JWT == "" {
			return errors.New("the kubernetes auth method needs the JWT of a service account, pass --jwt-file")
		}
	case AuthMethodJWT:
		// The role may be left out when the method has a default_role.
		if l.JWT == "" {
			return errors.New("the jwt auth method needs a JWT, pass --jwt-file")
		}
	default:
		return fmt.Errorf("unsupported auth method %q, use one of %s, %s, %s or %s",
			l.Method, AuthMethodToken, AuthMethodAppRole, AuthMethodKubernetes, AuthMethodJWT)
	}
	return nil
}

// path is the login endpoint. The mount defaults to the method's name, which
// is where `vault auth enable <method>` puts it.
func (l *Login) path() string {
	mount := strings.Trim(strings.TrimSpace(l.Mount), "/")
	if mount == "" {
		mount = l.Method
	}
	return "auth/" + mount + "/login"
}

// payload is the body of the login request.
func (l *Login) payload() map[string]string {
	switch l.Method {
	case AuthMethodAppRole:
		res := map[string]string{"role_id": l.RoleID}
		if l.SecretID != "" {
			res["secret_id"] = l.SecretID
		}
		return res
	default:
		res := map[string]string{"jwt": l.JWT}
		if l.Role != "" {
			res["role"] = l.Role
		}
		return res
	}
}

// readJWTFile reads a JWT from a file. Files written by Kubernetes or a CI
// system often end with a newline, which Vault would reject.
func readJWTFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot read the JWT: %w", err)
	}
	jwt := strings.TrimSpace(string(data))
	if jwt == "" {
		return "", fmt.Errorf("the JWT file %s is empty", path)
	}
	return jwt, nil
}

// Login logs in with an auth method and uses the token it returns for every
// later request.
func (c *Client) Login(ctx context.Context, login *Login) error {
	path := login.path()
	body, err := c.do(ctx, http.MethodPost, path, nil, login.payload())
	if err != nil {
		var apiErr *APIError
		// The login endpoints answer refused credentials with 400 (approle,
		// jwt) or 403 (kubernetes): the credentials, not a policy, are what
		// is wrong, and nothing else on the connection can work.
		if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusForbidden) {
			return llx.Unauthenticated(apiErr, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
		}
		return err
	}
	var res struct {
		Auth *struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.Auth == nil || res.Auth.ClientToken == "" {
		return llx.MalformedData(fmt.Errorf("Vault %s: the answer carries no token", path))
	}
	c.token = res.Auth.ClientToken
	return nil
}

// RevokeSelf revokes the token of the client. It is called for a token the
// provider created by logging in, so no token outlives the scan.
func (c *Client) RevokeSelf(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPost, "auth/token/revoke-self", nil, nil)
	return err
}
