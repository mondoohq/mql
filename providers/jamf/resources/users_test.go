// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"encoding/xml"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserRecord(t *testing.T) {
	// Synthetic: the documented record, with the nullable position absent.
	var r userRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id": "9", "username": "jdoe", "realname": "Jane Doe",
		"email": "jdoe@example.com", "position": null, "managedAppleId": "jdoe@apple.example.com"}`), &r))
	assert.Equal(t, userRecord{ID: "9", Realname: "Jane Doe", Email: "jdoe@example.com", ManagedAppleID: "jdoe@apple.example.com"}, r)
}

func TestUserDetail(t *testing.T) {
	// Synthetic: a directory user in two sites.
	var d userDetail
	require.NoError(t, xml.Unmarshal([]byte(`<user><id>9</id>
		<ldap_server><id>2</id><name>Corp</name></ldap_server>
		<sites><site><id>4</id><name>East</name></site><site><id>5</id><name>West</name></site></sites></user>`), &d))
	assert.Equal(t, int64(2), d.LdapServer.ID)
	assert.Equal(t, "Corp", d.LdapServer.Name)
	assert.Equal(t, []siteRecord{{4, "East"}, {5, "West"}}, d.Sites)
}
