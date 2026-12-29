// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: which connections may share clients.
func TestShareAuth(t *testing.T) {
	key := func(secret string) *vault.Credential {
		return &vault.Credential{Type: vault.CredentialType_json, Secret: []byte(secret)}
	}
	for _, tc := range []struct {
		name          string
		parent, child gcpConnectionOptions
		shared        bool
	}{
		{"both use the default credentials", gcpConnectionOptions{}, gcpConnectionOptions{}, true},
		{"equal keys in separate messages", gcpConnectionOptions{cred: key("a")}, gcpConnectionOptions{cred: key("a")}, true},
		{"another project", gcpConnectionOptions{resourceID: "p1"}, gcpConnectionOptions{resourceID: "p2"}, true},
		{"different keys", gcpConnectionOptions{cred: key("a")}, gcpConnectionOptions{cred: key("b")}, false},
		{"only the parent has a key", gcpConnectionOptions{cred: key("a")}, gcpConnectionOptions{}, false},
		{"only the child has a key", gcpConnectionOptions{}, gcpConnectionOptions{cred: key("a")}, false},
		{"different subjects", gcpConnectionOptions{serviceAccountSubject: "a"}, gcpConnectionOptions{serviceAccountSubject: "b"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent, child := &GcpConnection{opts: tc.parent}, &GcpConnection{opts: tc.child}
			child.ShareAuth(parent)

			parentClient, childClient := &http.Client{}, &http.Client{}
			child.UseHTTPClient(childClient, "scope")
			parent.UseHTTPClient(parentClient, "scope")
			got, err := child.Client("scope")
			require.NoError(t, err)
			if tc.shared {
				assert.Same(t, parentClient, got)
			} else {
				assert.Same(t, childClient, got)
			}
		})
	}
}

func TestShareAuthAcrossGenerations(t *testing.T) {
	org, project, asset := &GcpConnection{}, &GcpConnection{}, &GcpConnection{}
	project.ShareAuth(org)
	asset.ShareAuth(project)
	asset.ShareAuth(nil)

	client := &http.Client{}
	org.UseHTTPClient(client, "scope")
	got, err := asset.Client("scope")
	require.NoError(t, err)
	assert.Same(t, client, got)
}
