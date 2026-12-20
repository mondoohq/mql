// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/onepassword/connection"
)

// Synthetic: an item editor and an event actor named by 1Password UUID,
// provisioning ID or email address; no target showed these.
func TestLookupUser(t *testing.T) {
	api := connection.NewUserIndex([]connection.User{
		{ID: "IR7VJHJ36JHINBFAD7V2T5MP3E", Email: "wendy@example.com"},
	})
	assert.Equal(t, "wendy@example.com", lookupUser(api, "IR7VJHJ36JHINBFAD7V2T5MP3E", "").Email)
	assert.Equal(t, "wendy@example.com", lookupUser(api, "4HCGRGYCTRQFBMGVEGTABYDU2V", "Wendy@example.com").Email,
		"an unknown UUID falls back to the email address")
	assert.Nil(t, lookupUser(api, "4HCGRGYCTRQFBMGVEGTABYDU2V", ""))
	assert.Nil(t, lookupUser(api, "", ""))

	// Provisioning that serves the 1Password UUID as its ID still resolves
	// an editor named by UUID.
	scim := connection.NewUserIndex([]connection.User{
		{ScimID: "IR7VJHJ36JHINBFAD7V2T5MP3E", Email: "wendy@example.com"},
	})
	assert.Equal(t, "wendy@example.com", lookupUser(scim, "IR7VJHJ36JHINBFAD7V2T5MP3E", "").Email)
}

// Synthetic: the user states of the Users API and of provisioning (an
// absent SCIM active attribute leaves the state empty).
func TestSuspendedData(t *testing.T) {
	assert.Equal(t, true, suspendedData("SUSPENDED").Value)
	assert.Equal(t, false, suspendedData("ACTIVE").Value)
	assert.Nil(t, suspendedData("").Value, "an unknown state is null, not false")
}
