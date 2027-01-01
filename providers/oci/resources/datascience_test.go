// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/oracle/oci-go-sdk/v65/datascience"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// decodeModelDeploymentSummary runs a list-API record through the SDK's own
// polymorphic decoder, so the tests see the concrete configuration types the
// provider receives at runtime.
func decodeModelDeploymentSummary(t *testing.T, raw string) datascience.ModelDeploymentSummary {
	t.Helper()
	var md datascience.ModelDeploymentSummary
	require.NoError(t, json.Unmarshal([]byte(raw), &md))
	return md
}

func TestOciModelDeploymentNetwork(t *testing.T) {
	t.Run("single model with custom networking", func(t *testing.T) {
		// Synthetic: shape follows the Data Science API reference for a
		// SINGLE_MODEL deployment; no deployment exists in the test tenancy.
		md := decodeModelDeploymentSummary(t, `{
			"id": "ocid1.datasciencemodeldeployment.oc1.iad.md1",
			"modelDeploymentConfigurationDetails": {
				"deploymentType": "SINGLE_MODEL",
				"modelConfigurationDetails": {
					"modelId": "ocid1.datasciencemodel.oc1.iad.m1",
					"instanceConfiguration": {
						"instanceShapeName": "VM.Standard.E4.Flex",
						"subnetId": "ocid1.subnet.oc1.iad.s1",
						"privateEndpointId": "ocid1.datascienceprivateendpoint.oc1.iad.pe1",
						"networkAccessType": "CUSTOM_NETWORKING"
					}
				}
			}
		}`)
		got := ociModelDeploymentNetwork(md.ModelDeploymentConfigurationDetails)
		assert.Equal(t, ociModelDeploymentNetworkConfig{
			modelID:           "ocid1.datasciencemodel.oc1.iad.m1",
			subnetID:          "ocid1.subnet.oc1.iad.s1",
			privateEndpointID: "ocid1.datascienceprivateendpoint.oc1.iad.pe1",
			networkAccessType: "CUSTOM_NETWORKING",
		}, got)
	})

	t.Run("single model with managed internet egress", func(t *testing.T) {
		// Synthetic: managed networking carries no subnet or private endpoint.
		md := decodeModelDeploymentSummary(t, `{
			"modelDeploymentConfigurationDetails": {
				"deploymentType": "SINGLE_MODEL",
				"modelConfigurationDetails": {
					"modelId": "ocid1.datasciencemodel.oc1.iad.m1",
					"instanceConfiguration": {
						"instanceShapeName": "VM.Standard.E4.Flex",
						"networkAccessType": "MANAGED_NETWORKING_INTERNET_ACCESS"
					}
				}
			}
		}`)
		got := ociModelDeploymentNetwork(md.ModelDeploymentConfigurationDetails)
		assert.Equal(t, "ocid1.datasciencemodel.oc1.iad.m1", got.modelID)
		assert.Equal(t, "MANAGED_NETWORKING_INTERNET_ACCESS", got.networkAccessType)
		assert.Empty(t, got.subnetID)
		assert.Empty(t, got.privateEndpointID)
	})

	t.Run("model group on an instance pool", func(t *testing.T) {
		// Synthetic: a MODEL_GROUP deployment serves a model group, so no
		// catalog model is named; the network sits on the infrastructure.
		md := decodeModelDeploymentSummary(t, `{
			"modelDeploymentConfigurationDetails": {
				"deploymentType": "MODEL_GROUP",
				"modelGroupConfigurationDetails": {"modelGroupId": "ocid1.datasciencemodelgroup.oc1.iad.g1"},
				"infrastructureConfigurationDetails": {
					"infrastructureType": "INSTANCE_POOL",
					"instanceConfiguration": {
						"instanceShapeName": "VM.Standard.E4.Flex",
						"subnetId": "ocid1.subnet.oc1.iad.s2",
						"networkAccessType": "MANAGED_NETWORKING_NO_INTERNET_ACCESS"
					}
				}
			}
		}`)
		got := ociModelDeploymentNetwork(md.ModelDeploymentConfigurationDetails)
		assert.Empty(t, got.modelID)
		assert.Equal(t, "ocid1.subnet.oc1.iad.s2", got.subnetID)
		assert.Equal(t, "MANAGED_NETWORKING_NO_INTERNET_ACCESS", got.networkAccessType)
	})

	t.Run("flex deployment on a managed compute cluster", func(t *testing.T) {
		// Synthetic: the flex shape names its model but reports no instance network.
		md := decodeModelDeploymentSummary(t, `{
			"modelDeploymentConfigurationDetails": {
				"deploymentType": "SINGLE_MODEL_FLEX",
				"modelConfigurationDetails": {"modelId": "ocid1.datasciencemodel.oc1.iad.m3"},
				"infrastructureConfigurationDetails": {
					"infrastructureType": "MANAGED_COMPUTE_CLUSTER",
					"computeTargetId": "ocid1.computecluster.oc1.iad.c1",
					"modelDeploymentResourceConfiguration": {}
				}
			}
		}`)
		got := ociModelDeploymentNetwork(md.ModelDeploymentConfigurationDetails)
		assert.Equal(t, ociModelDeploymentNetworkConfig{modelID: "ocid1.datasciencemodel.oc1.iad.m3"}, got)
	})

	t.Run("pointer configuration", func(t *testing.T) {
		// Synthetic: a caller may hold the configuration by pointer.
		got := ociModelDeploymentNetwork(&datascience.SingleModelDeploymentConfigurationDetails{
			ModelConfigurationDetails: &datascience.ModelConfigurationDetails{
				ModelId: strPtr("ocid1.datasciencemodel.oc1.iad.m4"),
				InstanceConfiguration: &datascience.InstanceConfiguration{
					SubnetId: strPtr("ocid1.subnet.oc1.iad.s4"),
				},
			},
		})
		assert.Equal(t, "ocid1.datasciencemodel.oc1.iad.m4", got.modelID)
		assert.Equal(t, "ocid1.subnet.oc1.iad.s4", got.subnetID)
	})

	t.Run("absent configuration", func(t *testing.T) {
		// Synthetic: the summary omits the configuration entirely.
		md := decodeModelDeploymentSummary(t, `{"id": "ocid1.datasciencemodeldeployment.oc1.iad.md2"}`)
		assert.Equal(t, ociModelDeploymentNetworkConfig{}, ociModelDeploymentNetwork(md.ModelDeploymentConfigurationDetails))
		var nilPtr *datascience.SingleModelDeploymentConfigurationDetails
		assert.Equal(t, ociModelDeploymentNetworkConfig{}, ociModelDeploymentNetwork(nilPtr))
	})
}

func TestOciModelDeploymentLogs(t *testing.T) {
	t.Run("access and predict", func(t *testing.T) {
		// Synthetic: both log categories enabled, in different groups.
		md := decodeModelDeploymentSummary(t, `{
			"categoryLogDetails": {
				"access":  {"logId": "ocid1.log.oc1.iad.a", "logGroupId": "ocid1.loggroup.oc1.iad.ga"},
				"predict": {"logId": "ocid1.log.oc1.iad.p", "logGroupId": "ocid1.loggroup.oc1.iad.gp"}
			}
		}`)
		access, predict := ociModelDeploymentLogs(md.CategoryLogDetails)
		assert.Equal(t, ociLogRef{logGroupID: "ocid1.loggroup.oc1.iad.ga", logID: "ocid1.log.oc1.iad.a"}, access)
		assert.Equal(t, ociLogRef{logGroupID: "ocid1.loggroup.oc1.iad.gp", logID: "ocid1.log.oc1.iad.p"}, predict)
	})

	t.Run("predict only", func(t *testing.T) {
		// Synthetic: access logging off leaves its reference empty.
		md := decodeModelDeploymentSummary(t, `{
			"categoryLogDetails": {"predict": {"logId": "ocid1.log.oc1.iad.p", "logGroupId": "ocid1.loggroup.oc1.iad.gp"}}
		}`)
		access, predict := ociModelDeploymentLogs(md.CategoryLogDetails)
		assert.Equal(t, ociLogRef{}, access)
		assert.Equal(t, "ocid1.log.oc1.iad.p", predict.logID)
	})

	t.Run("no logging", func(t *testing.T) {
		// Synthetic: the summary carries no log details.
		access, predict := ociModelDeploymentLogs(nil)
		assert.Equal(t, ociLogRef{}, access)
		assert.Equal(t, ociLogRef{}, predict)
	})
}

func TestOciKeyVersionByID(t *testing.T) {
	// Synthetic: key versions as keyVersions() lists them.
	v1 := &mqlOciKmsKeyVersion{Id: plugin.TValue[string]{Data: "ocid1.keyversion.oc1.iad.v1"}}
	v2 := &mqlOciKmsKeyVersion{Id: plugin.TValue[string]{Data: "ocid1.keyversion.oc1.iad.v2"}}
	items := []any{v1, v2}

	assert.Same(t, v2, ociKeyVersionByID(items, "ocid1.keyversion.oc1.iad.v2"))
	assert.Nil(t, ociKeyVersionByID(items, "ocid1.keyversion.oc1.iad.v3"))
	assert.Nil(t, ociKeyVersionByID(nil, "ocid1.keyversion.oc1.iad.v1"))
}

// Synthetic: list records built from the SDK's documented shape, one per
// trigger kind plus a kind the SDK does not know. No live tenancy was read.
func TestOciScheduleTriggerArgs(t *testing.T) {
	decode := func(trigger string) map[string]*llx.RawData {
		var s datascience.ScheduleSummary
		require.NoError(t, json.Unmarshal([]byte(`{"id":"ocid1.datascienceschedule.oc1.iad.s1","trigger":`+trigger+`}`), &s))
		return ociScheduleTriggerArgs(s.Trigger)
	}

	cron := decode(`{"triggerType":"CRON","cronExpression":"0 3 * * *","timeStart":"2026-01-02T03:04:05Z"}`)
	assert.Equal(t, "CRON", cron["triggerType"].Value)
	assert.Equal(t, "0 3 * * *", cron["cronExpression"].Value)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), cron["triggerStartsAt"].Value.(*time.Time).UTC())
	assert.Nil(t, cron["triggerEndsAt"].Value, "no end means the schedule never expires, not year 1")
	assert.Nil(t, cron["interval"].Value, "a cron trigger has no interval, not an interval of 0")

	interval := decode(`{"triggerType":"INTERVAL","interval":6,"frequency":"HOURLY","timeEnd":"2027-01-01T00:00:00Z"}`)
	assert.Equal(t, "INTERVAL", interval["triggerType"].Value)
	assert.Equal(t, int64(6), interval["interval"].Value)
	assert.Equal(t, "HOURLY", interval["intervalFrequency"].Value)
	assert.Equal(t, 2027, interval["triggerEndsAt"].Value.(*time.Time).UTC().Year())
	assert.Nil(t, interval["cronExpression"].Value)

	ical := decode(`{"triggerType":"ICAL","recurrence":"FREQ=WEEKLY;BYDAY=MO"}`)
	assert.Equal(t, "ICAL", ical["triggerType"].Value)
	assert.Equal(t, "FREQ=WEEKLY;BYDAY=MO", ical["icalRecurrence"].Value)

	unknown := decode(`{"triggerType":"EVENT","timeStart":"2026-01-02T03:04:05Z"}`)
	assert.Equal(t, "EVENT", unknown["triggerType"].Value)
	assert.Equal(t, 2026, unknown["triggerStartsAt"].Value.(*time.Time).UTC().Year())

	assert.Nil(t, decode(`null`)["triggerType"].Value)
}

// Synthetic: detail records built from the SDK's documented shape, with a
// marker in every place a secret can sit.
func TestNewOciScheduleDetails(t *testing.T) {
	decode := func(action string) ociScheduleDetails {
		var s datascience.Schedule
		require.NoError(t, json.Unmarshal([]byte(`{"id":"ocid1.datascienceschedule.oc1.iad.s1",
			"timeNextScheduledRun":"2026-01-02T03:04:05Z","lastScheduleRunDetails":"started a job run",
			"action":`+action+`}`), &s))
		return newOciScheduleDetails(s)
	}

	for _, tc := range []struct{ name, action, wantType, wantTarget string }{
		{
			"job run",
			`{"actionType":"HTTP","actionDetails":{"httpActionType":"CREATE_JOB_RUN","createJobRunDetails":{
				"jobId":"ocid1.datasciencejob.oc1.iad.j1",
				"jobConfigurationOverrideDetails":{"jobType":"DEFAULT","commandLineArguments":"--key do-not-expose",
					"environmentVariables":{"TOKEN":"do-not-expose"}}}}}`,
			"CREATE_JOB_RUN", "ocid1.datasciencejob.oc1.iad.j1",
		},
		{
			"pipeline run",
			`{"actionType":"HTTP","actionDetails":{"httpActionType":"CREATE_PIPELINE_RUN","createPipelineRunDetails":{
				"pipelineId":"ocid1.datasciencepipeline.oc1.iad.p1","parametersOverride":{"token":"do-not-expose"}}}}`,
			"CREATE_PIPELINE_RUN", "ocid1.datasciencepipeline.oc1.iad.p1",
		},
		{
			"ml application trigger",
			`{"actionType":"HTTP","actionDetails":{"httpActionType":"INVOKE_ML_APPLICATION_PROVIDER_TRIGGER",
				"mlApplicationInstanceViewId":"ocid1.datasciencemlappinstanceview.oc1.iad.v1",
				"triggerMlApplicationInstanceViewFlowDetails":{"triggerName":"t","parameters":[{"name":"k","value":"do-not-expose"}]}}}`,
			"INVOKE_ML_APPLICATION_PROVIDER_TRIGGER", "ocid1.datasciencemlappinstanceview.oc1.iad.v1",
		},
		{
			"unknown http action",
			`{"actionType":"HTTP","actionDetails":{"httpActionType":"CALL_ENDPOINT","body":"do-not-expose"}}`,
			"CALL_ENDPOINT", "",
		},
		{"unknown action", `{"actionType":"FUNCTION","payload":"do-not-expose"}`, "FUNCTION", ""},
		{"no action", `null`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := decode(tc.action)
			assert.Equal(t, tc.wantType, got.actionType)
			assert.Equal(t, tc.wantTarget, got.targetID)
			assert.Equal(t, "started a job run", got.lastRunDetails)
			assert.Nil(t, got.lastRunAt, "a schedule that never ran has no last run")
			require.NotNil(t, got.nextRunAt)
			assert.Equal(t, 2026, got.nextRunAt.UTC().Year())
			assert.NotContains(t, fmt.Sprintf("%+v", got), "do-not-expose")
		})
	}
}

// Synthetic: a Data Science service whose collections are already listed.
func TestScheduleTargetResolution(t *testing.T) {
	runtime := testRuntime()
	obj, err := CreateResource(runtime, "oci.ai.dataScience", nil)
	require.NoError(t, err)
	svc := obj.(*mqlOciAiDataScience)
	job := &mqlOciAiDataScienceJob{MqlRuntime: runtime}
	job.Id.Data = "ocid1.datasciencejob.oc1.iad.j1"
	svc.Jobs = plugin.TValue[[]any]{Data: []any{job}, State: plugin.StateIsSet}
	svc.Pipelines = plugin.TValue[[]any]{Error: errors.New("listing failed"), State: plugin.StateIsSet}

	schedule := func(actionType, target string) *mqlOciAiDataScienceSchedule {
		s := &mqlOciAiDataScienceSchedule{MqlRuntime: runtime}
		_, err := s.details.get(func() (ociScheduleDetails, error) {
			return ociScheduleDetails{actionType: actionType, targetID: target}, nil
		})
		require.NoError(t, err)
		return s
	}

	s := schedule("CREATE_JOB_RUN", "ocid1.datasciencejob.oc1.iad.j1")
	got, err := s.job()
	require.NoError(t, err)
	assert.Same(t, job, got)
	// The pipeline list is broken, so this passes only when it is not read.
	pipeline, err := s.pipeline()
	require.NoError(t, err)
	assert.Nil(t, pipeline)
	assert.True(t, s.Pipeline.IsNull())

	s = schedule("CREATE_JOB_RUN", "ocid1.datasciencejob.oc1.iad.deleted")
	got, err = s.job()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, s.Job.IsNull())
	target, err := s.targetId()
	require.NoError(t, err)
	assert.Equal(t, "ocid1.datasciencejob.oc1.iad.deleted", target)

	s = schedule("CREATE_PIPELINE_RUN", "ocid1.datasciencepipeline.oc1.iad.p1")
	_, err = s.pipeline()
	assert.ErrorContains(t, err, "listing failed")
	assert.False(t, s.Pipeline.IsNull(), "a failed listing is not a deleted pipeline")
}

// Synthetic: a tenancy with one IAM user.
func TestListedOciIdentityUser(t *testing.T) {
	runtime := testRuntime()
	obj, err := CreateResource(runtime, "oci.identity", nil)
	require.NoError(t, err)
	identity := obj.(*mqlOciIdentity)
	ada := &mqlOciIdentityUser{MqlRuntime: runtime}
	ada.Id.Data = "ocid1.user.oc1..ada"
	identity.Users = plugin.TValue[[]any]{Data: []any{ada}, State: plugin.StateIsSet}

	var field plugin.TValue[*mqlOciIdentityUser]
	user, err := listedOciIdentityUser(runtime, "ocid1.user.oc1..ada", &field)
	require.NoError(t, err)
	assert.Same(t, ada, user)

	user, err = listedOciIdentityUser(runtime, "ocid1.user.oc1..gone", &field)
	require.NoError(t, err)
	assert.Nil(t, user)
	assert.True(t, field.IsNull())

	identity.Users = plugin.TValue[[]any]{Error: errors.New("listing failed"), State: plugin.StateIsSet}
	field = plugin.TValue[*mqlOciIdentityUser]{}
	_, err = listedOciIdentityUser(runtime, "ocid1.user.oc1..ada", &field)
	assert.ErrorContains(t, err, "listing failed")
	assert.False(t, field.IsNull())

	// A resource principal is no IAM user, so the users are not read.
	_, err = listedOciIdentityUser(runtime, "ocid1.datascienceschedule.oc1.iad.s1", &field)
	require.NoError(t, err)
	assert.True(t, field.IsNull())
}

// ociStatusError is a service answer with the given HTTP status.
type ociStatusError int

func (e ociStatusError) Error() string          { return "service error" }
func (e ociStatusError) GetHTTPStatusCode() int { return int(e) }
func (e ociStatusError) GetMessage() string     { return "" }
func (e ociStatusError) GetCode() string        { return "" }
func (e ociStatusError) GetOpcRequestID() string {
	return ""
}

func TestClassifyOciRefusal(t *testing.T) {
	// Synthetic: one status per kind.
	assert.ErrorIs(t, classifyOciRefusal(ociStatusError(401)), llx.ErrUnauthenticated)
	assert.ErrorIs(t, classifyOciRefusal(ociStatusError(403)), llx.ErrForbidden)
	assert.ErrorIs(t, classifyOciRefusal(ociStatusError(429)), llx.ErrTooManyRequests)
	// OCI answers 404 for a refusal as well, so it proves neither.
	assert.Equal(t, ociStatusError(404), classifyOciRefusal(ociStatusError(404)))
	transport := errors.New("connection reset")
	assert.Equal(t, transport, classifyOciRefusal(transport))

	// Measured: us-sanjose-1, 2026-12-30. ListUrlFilteringProfiles in a tenancy
	// that may not use the feature. Same status and code as a bad credential.
	notEntitled := ociTestServiceError{
		status: http.StatusUnauthorized, code: "NotAuthenticated",
		msg: "Tenancy not authorised to use Advanced URL filtering profile",
	}
	assert.ErrorIs(t, classifyOciRefusal(notEntitled), llx.ErrNotApplicable)
	assert.NotErrorIs(t, classifyOciRefusal(notEntitled), llx.ErrUnauthenticated)
	// Synthetic: a bad credential keeps its kind.
	badKey := ociTestServiceError{status: http.StatusUnauthorized, code: "NotAuthenticated", msg: "The required information to complete authentication was not provided or was incorrect."}
	assert.ErrorIs(t, classifyOciRefusal(badKey), llx.ErrUnauthenticated)
	assert.False(t, ociFeatureNotEntitled(badKey))
	// Synthetic: the same words on another status are not this refusal.
	assert.False(t, ociFeatureNotEntitled(ociTestServiceError{status: http.StatusForbidden, msg: "Tenancy not authorised to use X"}))
}

func TestNotebookIngress(t *testing.T) {
	// Synthetic: two SSH keys and an exposed port; no target showed this.
	ingress := &datascience.NotebookSessionIngressConfigDetails{
		SshUsers:     []datascience.SshUser{{PubKey: new("ssh-ed25519 AAAA a")}, {}, {PubKey: new("ssh-rsa AAAB b")}},
		PortMappings: []datascience.PortMapping{{Route: new("/app"), Port: new(9999)}, {Route: new("/broken")}},
	}
	assert.Equal(t, []any{"ssh-ed25519 AAAA a", "ssh-rsa AAAB b"}, notebookSshPublicKeys(ingress))
	assert.Equal(t, map[string]any{"/app": int64(9999)}, notebookPortMappings(ingress))

	// Synthetic: a session without ingress settings has nothing exposed; no target showed this.
	assert.Equal(t, []any{}, notebookSshPublicKeys(nil))
	assert.Equal(t, map[string]any{}, notebookPortMappings(nil))
}
