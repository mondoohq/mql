// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from https://www.twilio.com/docs/iam/api/account
const accountsListPayload = `{
	"accounts": [
		{
			"auth_token": "auth_token",
			"date_created": "Thu, 30 Jul 2015 20:00:00 +0000",
			"date_updated": "Thu, 30 Jul 2015 20:00:00 +0000",
			"friendly_name": "Main account",
			"owner_account_sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"status": "active",
			"type": "Full"
		},
		{
			"auth_token": "auth_token",
			"date_created": "Fri, 31 Jul 2015 20:00:00 +0000",
			"date_updated": "Sat, 01 Aug 2015 20:00:00 +0000",
			"friendly_name": "Staging",
			"owner_account_sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"sid": "ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"status": "suspended",
			"type": "Trial"
		}
	],
	"next_page_uri": null
}`

func TestAccountRecordDecodes(t *testing.T) {
	list := decode[struct {
		Accounts []accountRecord `json:"accounts"`
	}](t, accountsListPayload).Accounts
	assert.Len(t, list, 2)

	sub := list[1]
	assert.Equal(t, "ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", sub.Sid)
	assert.Equal(t, "Staging", sub.FriendlyName)
	assert.Equal(t, "suspended", sub.Status)
	assert.Equal(t, "Trial", sub.Type)
	assert.Equal(t, "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", sub.OwnerAccountSid)
	assert.Equal(t, "Fri, 31 Jul 2015 20:00:00 +0000", sub.DateCreated)
	assert.True(t, sub.isSubaccount())
	assert.False(t, list[0].isSubaccount(), "an account that owns itself is top-level")
	// Synthetic: no owner at all; no target showed this.
	assert.False(t, accountRecord{Sid: "AC1"}.isSubaccount())
}

func TestSubaccountsOfExcludesTheScannedAccount(t *testing.T) {
	list := decode[struct {
		Accounts []accountRecord `json:"accounts"`
	}](t, accountsListPayload).Accounts

	subs := subaccountsOf(list, "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	assert.Len(t, subs, 1)
	assert.Equal(t, "ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", subs[0].Sid)

	// Synthetic: scanning as the subaccount, the list holds only itself.
	assert.Empty(t, subaccountsOf(list[1:], "ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))
	assert.NotNil(t, subaccountsOf(nil, "AC1"))
}

func TestAPIKeyRecordDecodes(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/iam/api-keys/key-resource-v2010
	k := decode[apiKeyRecord](t, `{
		"sid": "SKaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"friendly_name": "CI deploy",
		"date_created": "Mon, 13 Jun 2016 22:50:08 +0000",
		"date_updated": "Mon, 13 Jun 2016 22:50:09 +0000"
	}`)
	assert.Equal(t, "SKaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", k.Sid)
	assert.Equal(t, "CI deploy", k.FriendlyName)
	assert.Equal(t, "Mon, 13 Jun 2016 22:50:08 +0000", k.DateCreated)
	assert.Equal(t, "Mon, 13 Jun 2016 22:50:09 +0000", k.DateUpdated)
}

func TestPublicKeyRecordDecodes(t *testing.T) {
	// Synthetic: from https://www.twilio.com/docs/iam/credentialpublickey-resource
	list := decode[struct {
		Credentials []publicKeyRecord `json:"credentials"`
	}](t, `{"credentials":[{
		"sid": "CRaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"account_sid": "ACaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"friendly_name": "pkcv signer",
		"date_created": "2015-07-31T04:00:00Z",
		"date_updated": "2015-07-31T05:00:00Z"
	}],"meta":{"key":"credentials","next_page_url":null}}`).Credentials
	assert.Len(t, list, 1)
	assert.Equal(t, "CRaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", list[0].Sid)
	assert.Equal(t, "pkcv signer", list[0].FriendlyName)
	assert.Equal(t, "2015-07-31T04:00:00Z", list[0].DateCreated)
	assert.Equal(t, "2015-07-31T05:00:00Z", list[0].DateUpdated)
}

func TestRuntimeAccounts(t *testing.T) {
	root := testRoot(t)

	current := root.GetCurrentAccount()
	require.NoError(t, current.Error)
	assert.Equal(t, "Main", current.Data.FriendlyName.Data)
	assert.False(t, current.Data.IsSubaccount.Data)
	owner := current.Data.GetParentAccount()
	require.NoError(t, owner.Error)
	assert.Nil(t, owner.Data, "a top-level account has no owner")

	subs := root.GetSubaccounts()
	require.NoError(t, subs.Error)
	assert.Equal(t, []string{"ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, sids(t, subs.Data))
	sub := subs.Data[0].(*mqlTwilioAccount)
	assert.True(t, sub.IsSubaccount.Data)
	assert.Equal(t, "suspended", sub.Status.Data)
	parent := sub.GetParentAccount()
	require.NoError(t, parent.Error)
	require.NotNil(t, parent.Data)
	assert.Equal(t, testAccountSid, parent.Data.Sid.Data)
}

func TestRuntimeParentAccountResolvesFromTheScan(t *testing.T) {
	// Synthetic: fakeTwilio's account and subaccount. The parent of a
	// subaccount is the scanned account, already read for currentAccount,
	// so resolving it makes no further account call.
	srv, hits := fakeTwilioWithHits(t)
	defer srv.Close()
	root, err := twilioRoot(testRuntime(t, srv.URL))
	require.NoError(t, err)

	current := root.GetCurrentAccount()
	require.NoError(t, current.Error)
	subs := root.GetSubaccounts()
	require.NoError(t, subs.Error)
	parent := subs.Data[0].(*mqlTwilioAccount).GetParentAccount()
	require.NoError(t, parent.Error)
	assert.Same(t, current.Data, parent.Data)
	assert.Equal(t, 1, hits("/2010-04-01/Accounts/"+testAccountSid+".json"), "the scanned account is read once")

	// Synthetic: a subaccount looked up by sid resolves from the list.
	sub, err := NewResource(root.MqlRuntime, "twilio.account", map[string]*llx.RawData{"sid": llx.StringData("ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")})
	require.NoError(t, err)
	assert.Same(t, subs.Data[0], sub)
	assert.Equal(t, 0, hits("/2010-04-01/Accounts/ACbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json"))

	// Synthetic: an account outside the scan is read on its own; the fake
	// does not serve it, so the lookup is a not-found error.
	_, err = NewResource(root.MqlRuntime, "twilio.account", map[string]*llx.RawData{"sid": llx.StringData("ACcccccccccccccccccccccccccccccccc")})
	assert.ErrorContains(t, err, "not found")
}
