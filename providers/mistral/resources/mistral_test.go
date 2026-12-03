// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
	"go.mondoo.com/mql/types"
)

func TestFamilyFromNames(t *testing.T) {
	tests := []struct {
		name string
		id   string
		root string
		want string
	}{
		{"base mistral", "mistral-large-latest", "", "Mistral"},
		{"open mistral nemo prefers Nemo over Mistral", "open-mistral-nemo", "", "Nemo"},
		{"codestral before mistral", "codestral-2405", "", "Codestral"},
		{"mixtral not mistral", "open-mixtral-8x22b", "", "Mixtral"},
		{"pixtral", "pixtral-12b-2409", "", "Pixtral"},
		{"ministral", "ministral-8b-latest", "", "Ministral"},
		{"magistral", "magistral-medium-latest", "", "Magistral"},
		{"mathstral", "mathstral-7b", "", "Mathstral"},
		{"devstral", "devstral-small-2505", "", "Devstral"},
		{"embed", "mistral-embed", "", "Embed"},
		{"moderation", "mistral-moderation-latest", "", "Moderation"},
		{"case-insensitive", "MISTRAL-LARGE", "", "Mistral"},
		{"unknown returns empty", "gpt-4o", "", ""},
		{"fine-tuned falls back to root", "ft:abc123", "codestral-2405", "Codestral"},
		{"id wins over root", "mixtral-8x7b", "mistral-large", "Mixtral"},
		{"empty root not consulted", "unknown-model", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, familyFromNames(tc.id, tc.root))
		})
	}
}

func TestParseParameterSize(t *testing.T) {
	tests := []struct {
		name string
		id   string
		root string
		want string
	}{
		{"simple b suffix", "ministral-8b-latest", "", "8B"},
		{"mixture of experts", "open-mixtral-8x22b", "", "8x22B"},
		{"small moe", "open-mixtral-8x7b", "", "8x7B"},
		{"7b", "open-mistral-7b", "", "7B"},
		{"decimal size", "some-model-3.8b-instruct", "", "3.8B"},
		{"already uppercase unit", "some-model-7B", "", "7B"},
		{"m suffix", "tiny-500m-model", "", "500M"},
		{"no size token", "mistral-large-latest", "", ""},
		{"date is not a size", "codestral-2405", "", ""},
		{"fine-tuned falls back to root", "ft:custom", "open-mistral-7b", "7B"},
		{"id size wins over root", "my-13b-tune", "open-mistral-7b", "13B"},
		{"empty when neither matches", "custom", "base", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseParameterSize(tc.id, tc.root))
		})
	}
}

func TestTimeFromUnix(t *testing.T) {
	assert.Nil(t, timeFromUnix(0), "zero timestamp maps to null")

	got := timeFromUnix(1700000000)
	if assert.NotNil(t, got) {
		assert.True(t, got.Equal(time.Unix(1700000000, 0)))
	}
}

func TestTimeFromUnixPtr(t *testing.T) {
	assert.Nil(t, timeFromUnixPtr(nil), "nil maps to null")

	zero := int64(0)
	assert.Nil(t, timeFromUnixPtr(&zero), "zero maps to null")

	ts := int64(1700000000)
	got := timeFromUnixPtr(&ts)
	if assert.NotNil(t, got) {
		assert.True(t, got.Equal(time.Unix(ts, 0)))
	}
}

func TestIntegrationID_SeparatesIntegrationsOnOneJob(t *testing.T) {
	runA, runB := "run-a", "run-b"

	// Two integrations of the same type on one job differ only by project and
	// run. Keyed on the job and type alone they would share an __id, and
	// CreateResource would serve the first one's values for both.
	first := mistralai.WandbIntegration{Type: "wandb", Project: "alpha", RunName: &runA}
	second := mistralai.WandbIntegration{Type: "wandb", Project: "beta", RunName: &runA}
	third := mistralai.WandbIntegration{Type: "wandb", Project: "alpha", RunName: &runB}

	ids := map[string]bool{
		integrationID("ft-1", first):  true,
		integrationID("ft-1", second): true,
		integrationID("ft-1", third):  true,
	}
	assert.Len(t, ids, 3, "project and run name must both be part of the key")

	assert.NotEqual(t, integrationID("ft-1", first), integrationID("ft-2", first),
		"the same integration on two jobs must not share an id")

	noRun := mistralai.WandbIntegration{Type: "wandb", Project: "alpha"}
	assert.Equal(t, "ft-1/wandb/alpha/", integrationID("ft-1", noRun),
		"an absent run name must not panic or drop the trailing segment")
}

func TestLibraryAccessID_SeparatesSharesWithNoEntityID(t *testing.T) {
	uuid := "11111111-1111-1111-1111-111111111111"

	user := mistralai.LibraryAccess{ShareWithType: "User", ShareWithUUID: &uuid}
	workspace := mistralai.LibraryAccess{ShareWithType: "Workspace", ShareWithUUID: &uuid}
	assert.NotEqual(t, libraryAccessID("lib-1", user), libraryAccessID("lib-1", workspace),
		"a user and a workspace sharing one id are separate entries")

	// An org-wide share reports no entity id. Keyed on the id alone every such
	// entry on a library would collide, so only one share would be reported.
	org := mistralai.LibraryAccess{ShareWithType: "Org", Role: "Viewer"}
	orgless := mistralai.LibraryAccess{ShareWithType: "Workspace", Role: "Editor"}
	assert.NotEqual(t, libraryAccessID("lib-1", org), libraryAccessID("lib-1", orgless))
	assert.Equal(t, "lib-1/Org/", libraryAccessID("lib-1", org))

	assert.NotEqual(t, libraryAccessID("lib-1", user), libraryAccessID("lib-2", user),
		"the same entity on two libraries must not share an id")
}

func TestFloatDataPtr(t *testing.T) {
	assert.Same(t, llx.NilData, floatDataPtr(nil), "nil float maps to MQL null")

	v := 0.0
	got := floatDataPtr(&v)
	assert.Equal(t, types.Float, got.Type)
	assert.Equal(t, 0.0, got.Value, "a real zero is preserved, not treated as null")

	v = 0.7
	got = floatDataPtr(&v)
	assert.Equal(t, 0.7, got.Value)
}

func testModel(id string, aliases ...string) *mqlMistralModel {
	a := make([]any, 0, len(aliases))
	for _, s := range aliases {
		a = append(a, s)
	}
	return &mqlMistralModel{
		Id:      plugin.TValue[string]{Data: id, State: plugin.StateIsSet},
		Aliases: plugin.TValue[[]any]{Data: a, State: plugin.StateIsSet},
	}
}

// Synthetic: model list where one name is both an id and another model's alias; no live account was checked.
func TestFindModel(t *testing.T) {
	latest := testModel("mistral-large-latest", "mistral-large-2411")
	dated := testModel("mistral-large-2411", "mistral-large-latest")
	small := testModel("mistral-small-2503", "mistral-small-latest")
	list := []any{latest, dated, small}

	assert.Same(t, dated, findModel(list, "mistral-large-2411"),
		"an exact id wins over an earlier model listing the name as an alias")
	assert.Same(t, small, findModel(list, "mistral-small-latest"), "an alias resolves when no id matches")
	assert.Nil(t, findModel(list, "open-mistral-7b"), "a retired model the list no longer carries is null")
	assert.Nil(t, findModel(list, ""), "an empty name is null, not the first model")
}

// Synthetic: id list with a missing id and a list holding a foreign type; no live account was checked.
func TestPickByID(t *testing.T) {
	a := &mqlMistralFile{Id: plugin.TValue[string]{Data: "f-a"}}
	b := &mqlMistralFile{Id: plugin.TValue[string]{Data: "f-b"}}
	list := []any{a, b, "not a file"}
	idOf := func(f *mqlMistralFile) string { return f.Id.Data }

	got := pickByID(list, []string{"f-b", "f-gone", "f-a"}, idOf)
	assert.Equal(t, []any{b, a}, got, "ids keep their order and a deleted file is skipped")
	assert.Empty(t, pickByID(list, nil, idOf))
}

// Synthetic: raw id lists as the runtime stores them; no live account was checked.
func TestAnyToStrings(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, anyToStrings([]any{"a", "", 3, "b"}))
	assert.Empty(t, anyToStrings(nil))
}

func setStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	if on {
		plugin.ReadFeatures(mql.Features{byte(mql.StructuredErrors)})
	} else {
		// a non-empty feature set without the flag turns it off
		plugin.ReadFeatures(mql.Features{byte(mql.MassQueries)})
	}
	t.Cleanup(func() { plugin.ReadFeatures(mql.Features{byte(mql.MassQueries)}) })
}

// Synthetic: status codes as the in-repo client reports them; no live account was checked.
var (
	errKeyRejected = &mistralai.APIError{Message: "Unauthorized", StatusCode: 401}
	errNotAllowed  = &mistralai.APIError{Message: "Forbidden", StatusCode: 403}
	errServer      = &mistralai.APIError{Message: "Internal Server Error", StatusCode: 500}
)

func TestRefusedList_V13KeepsEmptyList(t *testing.T) {
	setStructuredErrors(t, false)
	for _, refused := range []error{errKeyRejected, errNotAllowed} {
		list, err := refusedList(refused)
		assert.NoError(t, err)
		assert.NotNil(t, list)
		assert.Empty(t, list)
	}
}

func TestRefusedList_Classifies(t *testing.T) {
	setStructuredErrors(t, true)

	list, err := refusedList(errNotAllowed)
	assert.Nil(t, list)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.True(t, mistralai.IsAccessDenied(err), "the wrapped APIError is lost")

	list, err = refusedList(errKeyRejected)
	assert.Nil(t, list)
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
}

func TestRefusedList_PassesOtherErrorsThrough(t *testing.T) {
	for _, on := range []bool{false, true} {
		setStructuredErrors(t, on)
		list, err := refusedList(errServer)
		assert.Nil(t, list)
		assert.Same(t, errServer, err)

		transport := errors.New("request failed: dial tcp: connection refused")
		_, err = refusedList(transport)
		assert.Same(t, transport, err)
	}
}
