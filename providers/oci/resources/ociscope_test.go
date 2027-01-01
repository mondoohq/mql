// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/oci/connection"
)

func scopeCompartment(id, name string) identity.Compartment {
	return identity.Compartment{Id: new(id), Name: new(name)}
}

// compartmentItem stands in for a listed resource that records its
// compartment.
type compartmentItem struct {
	ociCompartmentRef
	name string
}

func itemIn(name, compartmentID string) *compartmentItem {
	i := &compartmentItem{name: name}
	i.setCompartmentID(compartmentID)
	return i
}

func TestOciAdmitted(t *testing.T) {
	compartments := []identity.Compartment{
		scopeCompartment("ocid1.tenancy..root", "root"),
		scopeCompartment("ocid1.compartment..testbeds", "cep-testbeds"),
		scopeCompartment("ocid1.compartment..other", "other"),
	}

	byName := ociAdmitted(connection.DiscoveryFilters{Compartments: []string{"cep-testbeds"}}, compartments)
	assert.True(t, byName("ocid1.compartment..testbeds"), "a filter by name admits the compartment's OCID")
	assert.False(t, byName("ocid1.tenancy..root"), "the root is a compartment like any other")
	assert.False(t, byName("ocid1.compartment..other"))
	assert.False(t, byName("ocid1.compartment..unknown"), "a compartment outside the tree is not admitted")

	excluded := ociAdmitted(connection.DiscoveryFilters{ExcludeCompartments: []string{"other"}}, compartments)
	assert.True(t, excluded("ocid1.tenancy..root"))
	assert.False(t, excluded("ocid1.compartment..other"))
}

func TestOciFilterAdmitted(t *testing.T) {
	admit := func(id string) bool { return id == "keep" }
	kept := itemIn("kept", "keep")
	dropped := itemIn("dropped", "drop")

	got := ociFilterAdmitted([]any{kept, dropped, "no compartment"}, admit)
	assert.Equal(t, []any{kept, "no compartment"}, got, "an item that records no compartment is kept, not hidden")
	assert.Empty(t, ociFilterAdmitted(nil, admit))
}

// Synthetic: the service errors are built by hand; none was recorded.
//
// Each case runs the way the Vulnerability Scanning and Data Safe listers do:
// one job lists an item, the other fails, and the pool joins them.
func TestOciListFailure(t *testing.T) {
	useFeature := func(f mql.Feature) { plugin.ReadFeatures([]byte(mql.Features{byte(f)})) }
	t.Cleanup(func() { useFeature(mql.ResourceContext) })
	useFeature(mql.ResourceContext)

	pools := map[string]func([]*jobpool.Job) ([]any, error){
		"region pool": ociRunRegionPool,
		"compartment pool": func(jobs []*jobpool.Job) ([]any, error) {
			return ociJoinCompartmentJobs(jobs, 2)
		},
	}
	listed := func() *jobpool.Job {
		return jobpool.NewJob(func() (jobpool.JobResult, error) { return jobpool.JobResult([]any{"a"}), nil })
	}
	failed := func(err error) *jobpool.Job {
		return jobpool.NewJob(func() (jobpool.JobResult, error) { return ociListFailure(err, "eu-frankfurt-1", "things") })
	}

	denied := fakeServiceError{status: 403, code: "NotAllowed"}
	hidden := fakeServiceError{status: 404, code: "NotAuthorizedOrNotFound"}

	for name, pool := range pools {
		t.Run(name, func(t *testing.T) {
			for _, err := range []error{
				fakeServiceError{status: 429, code: "TooManyRequests"},
				fakeServiceError{status: 500, code: "InternalServerError"},
				fakeServiceError{status: 401, code: "NotAuthenticated"},
				errors.New("connection reset by peer"),
			} {
				res, got := pool([]*jobpool.Job{listed(), failed(err)})
				require.ErrorIs(t, got, err)
				assert.Nil(t, res)
			}

			for _, err := range []error{
				denied,
				hidden,
				fakeServiceError{status: 404, code: "NotFound"},
				errors.New("dial tcp: lookup svc: no such host"),
			} {
				res, got := pool([]*jobpool.Job{listed(), failed(err)})
				require.NoError(t, got, err.Error())
				assert.Equal(t, []any{"a"}, res, err.Error())
			}

			// Refused everywhere stays an empty list without structured errors.
			res, err := pool([]*jobpool.Job{failed(denied), failed(hidden)})
			require.NoError(t, err)
			assert.Empty(t, res)
		})
	}

	t.Run("structured errors leave refusals to the pool", func(t *testing.T) {
		useFeature(mql.StructuredErrors)
		_, err := pools["compartment pool"]([]*jobpool.Job{failed(hidden), failed(hidden)})
		require.ErrorIs(t, err, hidden)
	})
}
