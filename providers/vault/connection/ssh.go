// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// SSHCAPublicKey reads the public key of the CA of an SSH mount, in OpenSSH
// format. ok is false when no CA key is configured on the mount.
func (c *Client) SSHCAPublicKey(ctx context.Context, mount string) (key string, ok bool, err error) {
	var res struct {
		PublicKey string `json:"public_key"`
	}
	if err := c.readMount(ctx, mount, "config/ca", &res); err != nil {
		if caNotConfigured(err) {
			return "", false, nil
		}
		return "", false, err
	}
	return strings.TrimSpace(res.PublicKey), true, nil
}

// caNotConfigured reports whether err is the answer of config/ca on an SSH
// mount without a CA key: a 400 that says the keys are not configured.
func caNotConfigured(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		return false
	}
	for _, msg := range apiErr.Messages {
		if strings.Contains(msg, "haven't been configured") {
			return true
		}
	}
	return false
}

// SSHRole is the answer of <mount>/roles/<name> of an SSH mount. Vault
// answers with the fields of the role's key type only: a ca role has no
// cidr_list, an otp role no algorithm_signer.
type SSHRole struct {
	Name                   string         `json:"-"`
	KeyType                string         `json:"key_type"`
	AlgorithmSigner        string         `json:"algorithm_signer"`
	AllowedUserKeyLengths  SSHKeyLengths  `json:"allowed_user_key_lengths"`
	AllowUserCertificates  bool           `json:"allow_user_certificates"`
	AllowHostCertificates  bool           `json:"allow_host_certificates"`
	AllowedUsers           CommaList      `json:"allowed_users"`
	DefaultUser            string         `json:"default_user"`
	AllowedDomains         CommaList      `json:"allowed_domains"`
	AllowSubdomains        bool           `json:"allow_subdomains"`
	AllowBareDomains       bool           `json:"allow_bare_domains"`
	AllowEmptyPrincipals   bool           `json:"allow_empty_principals"`
	AllowedExtensions      CommaList      `json:"allowed_extensions"`
	DefaultExtensions      StringValueMap `json:"default_extensions"`
	AllowedCriticalOptions CommaList      `json:"allowed_critical_options"`
	DefaultCriticalOptions StringValueMap `json:"default_critical_options"`
	TTL                    Seconds        `json:"ttl"`
	MaxTTL                 Seconds        `json:"max_ttl"`
	NotBeforeDuration      Seconds        `json:"not_before_duration"`
	CIDRList               CommaList      `json:"cidr_list"`
	ExcludeCIDRList        CommaList      `json:"exclude_cidr_list"`
	Port                   int64          `json:"port"`
}

// SSHRoleNames lists the roles of an SSH mount.
func (c *Client) SSHRoleNames(ctx context.Context, mount string) ([]string, error) {
	return c.listMount(ctx, mount, "roles")
}

// SSHRole reads one role of an SSH mount.
func (c *Client) SSHRole(ctx context.Context, mount, name string) (*SSHRole, error) {
	var res SSHRole
	if err := c.readMount(ctx, mount, "roles/"+url.PathEscape(name), &res); err != nil {
		return nil, err
	}
	res.Name = name
	return &res, nil
}

// SSHKeyLengths is the allowed_user_key_lengths of an SSH role: the key
// lengths in bits a role signs, by key type. Current servers send a list of
// lengths for every type; older servers sent one number.
type SSHKeyLengths map[string][]int64

func (l *SSHKeyLengths) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		*l = nil
		return nil
	}
	res := make(SSHKeyLengths, len(raw))
	for typ, value := range raw {
		value = bytes.TrimSpace(value)
		if len(value) > 0 && value[0] == '[' {
			var lengths []int64
			if err := json.Unmarshal(value, &lengths); err != nil {
				return fmt.Errorf("allowed_user_key_lengths of %s: %w", typ, err)
			}
			res[typ] = lengths
			continue
		}
		var length int64
		if err := json.Unmarshal(value, &length); err != nil {
			return fmt.Errorf("allowed_user_key_lengths of %s: %w", typ, err)
		}
		res[typ] = []int64{length}
	}
	*l = res
	return nil
}

// CommaList is a list Vault sends as one comma-separated string, such as the
// allowed_users of an SSH role. An empty string is an empty list.
type CommaList []string

func (l *CommaList) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	res := CommaList{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			res = append(res, part)
		}
	}
	*l = res
	return nil
}

// StringValueMap is a map whose values Vault stores as written, such as the
// default_extensions of an SSH role. Values that are not strings are kept
// as their JSON text, so one odd value does not lose the role.
type StringValueMap map[string]string

func (m *StringValueMap) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		*m = nil
		return nil
	}
	res := make(StringValueMap, len(raw))
	for k, v := range raw {
		var s string
		if err := json.Unmarshal(v, &s); err == nil {
			res[k] = s
			continue
		}
		res[k] = string(bytes.TrimSpace(v))
	}
	*m = res
	return nil
}
