// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/inwx/connection"
)

// fakeCaller answers DomRobot methods with canned resData. A method may
// answer per page; the call log records the params of every call.
type fakeCaller struct {
	answers map[string][]string
	calls   []fakeCall
	errs    map[string]error
}

type fakeCall struct {
	method string
	params map[string]any
}

func (f *fakeCaller) Call(_ context.Context, method string, params map[string]any, out any) error {
	f.calls = append(f.calls, fakeCall{method: method, params: params})
	if err := f.errs[method]; err != nil {
		return err
	}
	answers := f.answers[method]
	if len(answers) == 0 {
		return &connection.RPCError{Method: method, Code: 2000, Msg: "Unknown command"}
	}
	answer := answers[0]
	if len(answers) > 1 {
		f.answers[method] = answers[1:]
	}
	return json.Unmarshal([]byte(answer), out)
}

func TestListPaged(t *testing.T) {
	type item struct {
		ID connection.Int `json:"id"`
	}

	t.Run("walks pages until it holds count items", func(t *testing.T) {
		f := &fakeCaller{answers: map[string][]string{"x.list": {
			`{"count": 3, "items": [{"id": 1}, {"id": 2}]}`,
			`{"count": 3, "items": [{"id": 3}]}`,
		}}}
		got, err := listPaged[item](context.Background(), f, "x.list", map[string]any{"wide": 1}, "items")
		require.NoError(t, err)
		assert.Equal(t, []item{{1}, {2}, {3}}, got)
		require.Len(t, f.calls, 2)
		assert.Equal(t, 1, f.calls[0].params["page"])
		assert.Equal(t, 2, f.calls[1].params["page"])
		assert.Equal(t, listPageLimit, f.calls[1].params["pagelimit"])
		assert.Equal(t, 1, f.calls[1].params["wide"])
	})

	t.Run("stops on an empty page even if count is higher", func(t *testing.T) {
		f := &fakeCaller{answers: map[string][]string{"x.list": {
			`{"count": 5, "items": [{"id": 1}]}`,
			`{"count": 5, "items": []}`,
		}}}
		got, err := listPaged[item](context.Background(), f, "x.list", nil, "items")
		require.NoError(t, err)
		assert.Len(t, got, 1)
	})

	t.Run("an empty account encodes the list as an object", func(t *testing.T) {
		f := &fakeCaller{answers: map[string][]string{"x.list": {`{"count": 0, "items": {}}`}}}
		got, err := listPaged[item](context.Background(), f, "x.list", nil, "items")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("a server that ignores the page parameter is an error, not copies", func(t *testing.T) {
		f := &fakeCaller{answers: map[string][]string{"x.list": {`{"count": 10, "items": [{"id": 1}]}`}}}
		_, err := listPaged[item](context.Background(), f, "x.list", nil, "items")
		require.Error(t, err)
		assert.Len(t, f.calls, 2)
	})
}

// Synthetic: shaped after the account.info output table of
// https://account.inwx.de/en/help/apidoc/f/ch02.html (2.1.7); no target
// showed this. Personal fields are in the payload to prove they are not read.
const accountInfoFixture = `{
	"accountId": 61140,
	"customerId": 10069,
	"customerNo": 110069,
	"username": "example-admin",
	"firstname": "Ada",
	"email": "dev@example.com",
	"servicePin": 1234,
	"bankAccHolderNo": "DE00 0000",
	"crDate": "2015-06-01T10:00:00Z",
	"secureMode": true,
	"notificationEmail": false,
	"renewalReport": true,
	"defaultRegistrant": 4711,
	"defaultAdmin": 4712,
	"defaultTech": 0,
	"defaultRenewalMode": "AUTORENEW",
	"lastLogin": "2026-12-01T08:15:00Z",
	"loginCount": 312,
	"tfa": "GOOGLE-AUTH",
	"lastIP": "192.0.2.10",
	"verification": 0,
	"required2fa": 1
}`

func TestAccountInfoDecode(t *testing.T) {
	var a accountInfo
	require.NoError(t, json.Unmarshal([]byte(accountInfoFixture), &a))
	assert.Equal(t, connection.Int(61140), a.AccountID)
	assert.Equal(t, connection.Int(110069), a.CustomerNo)
	assert.Equal(t, connection.String("example-admin"), a.Username)
	assert.Equal(t, true, *a.SecureMode.Ptr())
	assert.Equal(t, false, *a.NotificationEmail.Ptr())
	assert.Equal(t, true, *a.RenewalReport.Ptr())
	assert.Equal(t, false, *a.Verification.Ptr())
	assert.Equal(t, true, *a.Required2FA.Ptr())
	assert.Equal(t, int64(4711), *intPtr(a.DefaultRegistrant))
	assert.Equal(t, int64(0), *intPtr(a.DefaultTech))
	assert.Nil(t, a.DefaultBilling, "absent default contact is nil")
	assert.Equal(t, int64(312), *intPtr(a.LoginCount))
	assert.Equal(t, connection.String("192.0.2.10"), a.LastIP)
	require.NotNil(t, connection.ParseTime(string(a.CrDate)))

	raw, err := json.Marshal(a)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "dev@example.com")
	assert.NotContains(t, string(raw), "1234")
	assert.NotContains(t, string(raw), "Ada")
}

func TestAccountTwoFactor(t *testing.T) {
	str := func(s string) *connection.String { v := connection.String(s); return &v }

	m, on := (&accountInfo{TFA: str("GOOGLE-AUTH")}).twoFactor(nil)
	assert.Equal(t, "GOOGLE-AUTH", m)
	assert.True(t, *on)

	// tfaMethod is "the string 0 if none is used".
	m, on = (&accountInfo{TFA: str("0")}).twoFactor(nil)
	assert.Equal(t, "", m)
	assert.False(t, *on)

	// account.info without tfa falls back to the login answer.
	m, on = (&accountInfo{}).twoFactor(&connection.LoginResult{TFA: "GOOGLE-AUTH"})
	assert.Equal(t, "GOOGLE-AUTH", m)
	assert.True(t, *on)

	m, on = (&accountInfo{}).twoFactor(nil)
	assert.Equal(t, "", m)
	assert.Nil(t, on, "unknown is null, not false")
}

func TestListSubaccounts(t *testing.T) {
	// Synthetic: shaped after the account.list output table of
	// https://account.inwx.de/en/help/apidoc/f/ch02.html (2.1.8); no target showed this.
	f := &fakeCaller{answers: map[string][]string{"account.list": {`{
		"adminId": 61140,
		"accounts": [
			{"id": 61141, "username": "ops", "email": "ops@example.com", "tfaEnabled": true},
			{"id": 61142, "username": "ci", "tfaEnabled": false},
			{"id": 61143, "username": "legacy"}
		]
	}`}}}
	got, err := listSubaccounts(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, connection.Int(61141), got[0].ID)
	assert.Equal(t, connection.String("ops"), got[0].Username)
	assert.Equal(t, true, *got[0].TfaEnabled.Ptr())
	assert.Equal(t, false, *got[1].TfaEnabled.Ptr())
	assert.Nil(t, got[2].TfaEnabled.Ptr(), "absent tfaEnabled is null")

	f = &fakeCaller{answers: map[string][]string{"account.list": {`{"adminId": 61140, "accounts": []}`}}}
	got, err = listSubaccounts(context.Background(), f)
	require.NoError(t, err)
	assert.Empty(t, got)

	f = &fakeCaller{errs: map[string]error{"account.list": connection.ClassifyError(&connection.RPCError{Method: "account.list", Code: 2201})}}
	_, err = listSubaccounts(context.Background(), f)
	assert.True(t, connection.IsAuthorizationError(err))
}

func TestListContacts(t *testing.T) {
	// Synthetic: shaped after the contact.list output table of
	// https://account.inwx.de/en/help/apidoc/f/ch02s06.html (2.6.4); no target showed this.
	f := &fakeCaller{answers: map[string][]string{"contact.list": {`{
		"count": 2,
		"contact": [
			{"roId": 4711, "id": 4711, "type": "ORG", "name": "Ada Lovelace", "org": "Example GmbH", "cc": "DE", "email": "dev@example.com", "voice": "+49.301234", "readOnly": false, "usedCount": 12, "verificationStatus": "VERIFIED"},
			{"roId": 4712, "id": 9001, "type": "ROLE", "cc": "AT", "readOnly": 1}
		]
	}`}}}
	got, err := listContacts(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, int64(4711), got[0].handleID())
	assert.Equal(t, connection.String("ORG"), got[0].Type)
	assert.Equal(t, connection.String("Example GmbH"), got[0].Org)
	assert.Equal(t, connection.String("DE"), got[0].CC)
	assert.Equal(t, false, *got[0].ReadOnly.Ptr())
	assert.Equal(t, int64(12), *intPtr(got[0].UsedCount))
	assert.Equal(t, connection.String("VERIFIED"), got[0].VerificationStatus)
	assert.Equal(t, true, *got[1].ReadOnly.Ptr())
	assert.Nil(t, got[1].UsedCount)
	assert.Equal(t, "contact.list", f.calls[0].method)

	raw, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "dev@example.com")
	assert.NotContains(t, string(raw), "Lovelace")

	// A list that leaves roId out is keyed by id.
	assert.Equal(t, int64(9), (&contactRecord{ID: 9}).handleID())
}

func TestFindContact(t *testing.T) {
	a := &mqlInwxContact{Id: plugin.TValue[int64]{Data: 4711}}
	b := &mqlInwxContact{Id: plugin.TValue[int64]{Data: 4712}}
	b.altID = 9001
	list := []any{a, b}

	assert.Same(t, a, findContact(list, 4711))
	assert.Same(t, b, findContact(list, 4712))
	assert.Same(t, b, findContact(list, 9001), "a reference by the contact's id resolves too")
	assert.Nil(t, findContact(list, 1))
	assert.Nil(t, findContact(list, 0))
}
