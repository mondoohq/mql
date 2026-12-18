// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ccai "google.golang.org/api/contactcenterinsights/v1"
	"google.golang.org/api/googleapi"
)

func TestContactCenterInsightsEndpoint(t *testing.T) {
	// Synthetic: us-central1 is served by the global endpoint, every other
	// documented location by its regional endpoint.
	for loc, want := range map[string]string{
		"us-central1":  "https://contactcenterinsights.googleapis.com/",
		"europe-west3": "https://europe-west3-contactcenterinsights.googleapis.com/",
		"eu":           "https://eu-contactcenterinsights.googleapis.com/",
	} {
		got, err := contactCenterInsightsEndpoint(loc)
		require.NoError(t, err, loc)
		assert.Equal(t, want, got)
	}
}

func TestContactCenterInsightsEndpointRejectsUnknownLocations(t *testing.T) {
	// Synthetic: the location is parsed from API data, so anything that is
	// not a documented location must not become part of a host name.
	for _, loc := range []string{"evil.com/x", "", "US-CENTRAL1", "global", "attacker.example.com#", "us-east1.evil.com"} {
		_, err := contactCenterInsightsEndpoint(loc)
		assert.Error(t, err, loc)
	}
}

func TestContactCenterInsightsSettingsDecode(t *testing.T) {
	// Synthetic: settings shaped after the v1 discovery document; no target
	// showed this.
	body := `{
		"name": "projects/p/locations/us-central1/settings",
		"conversationTtl": "2592000s",
		"pubsubNotificationSettings": {
			"create-conversation": "projects/p/topics/insights",
			"create-analysis": "projects/p/topics/insights",
			"export-insights-data": "projects/p/topics/exports"
		},
		"redactionConfig": {
			"inspectTemplate": "projects/p/locations/global/inspectTemplates/pii",
			"deidentifyTemplate": "projects/p/locations/global/deidentifyTemplates/mask"
		},
		"speechConfig": {"speechRecognizer": "projects/p/locations/us-central1/recognizers/r1"},
		"analysisConfig": {
			"runtimeIntegrationAnalysisPercentage": 50,
			"annotatorSelector": {
				"runSentimentAnnotator": true,
				"runSummarizationAnnotator": true,
				"runIssueModelAnnotator": true,
				"issueModels": ["projects/123/locations/us-central1/issueModels/m1"]
			}
		}
	}`
	var s ccai.GoogleCloudContactcenterinsightsV1Settings
	require.NoError(t, json.Unmarshal([]byte(body), &s))

	ttl := googleDurationSeconds(s.ConversationTtl)
	require.NotNil(t, ttl)
	assert.Equal(t, int64(2592000), *ttl)
	assert.Equal(t, []string{"projects/p/topics/exports", "projects/p/topics/insights"},
		contactCenterInsightsPubsubTopics(s.PubsubNotificationSettings))
	assert.Equal(t, "projects/p/locations/global/inspectTemplates/pii", s.RedactionConfig.InspectTemplate)
	assert.Equal(t, "projects/p/locations/us-central1/recognizers/r1", s.SpeechConfig.SpeechRecognizer)
	assert.Equal(t, float64(50), s.AnalysisConfig.RuntimeIntegrationAnalysisPercentage)
	assert.Equal(t, []string{"ISSUE_MODEL", "SENTIMENT", "SUMMARIZATION"},
		contactCenterInsightsAnnotators(s.AnalysisConfig.AnnotatorSelector))
}

func TestGoogleDurationSecondsAbsent(t *testing.T) {
	// Synthetic: no TTL means conversations are kept until deleted, which
	// must read as null rather than zero.
	assert.Nil(t, googleDurationSeconds(""))
	assert.Nil(t, googleDurationSeconds("forever"))
	got := googleDurationSeconds("1.5s")
	require.NotNil(t, got)
	assert.Equal(t, int64(1), *got)
}

func TestContactCenterInsightsAnnotatorsEmpty(t *testing.T) {
	// Synthetic: no selector and a selector with nothing turned on.
	assert.Equal(t, []string{}, contactCenterInsightsAnnotators(nil))
	assert.Equal(t, []string{}, contactCenterInsightsAnnotators(&ccai.GoogleCloudContactcenterinsightsV1AnnotatorSelector{}))
	assert.Equal(t, []string{"AUTO_LABELING", "QA"}, contactCenterInsightsAnnotators(&ccai.GoogleCloudContactcenterinsightsV1AnnotatorSelector{
		RunQaAnnotator: true, RunAutoLabelingAnnotator: true,
	}))
}

func TestContactCenterInsightsPubsubTopicsEmpty(t *testing.T) {
	// Synthetic: no notification settings, and a trigger without a topic.
	assert.Equal(t, []string{}, contactCenterInsightsPubsubTopics(nil))
	assert.Equal(t, []string{}, contactCenterInsightsPubsubTopics(map[string]string{"create-conversation": ""}))
}

func TestContactCenterInsightsIssueModelDecode(t *testing.T) {
	// Synthetic: counts are int64 encoded as JSON strings.
	body := `{
		"name": "projects/p/locations/us-central1/issueModels/m1",
		"state": "DEPLOYED",
		"issueCount": "12",
		"inputDataConfig": {"filter": "agent_id=\"a1\"", "trainingConversationsCount": "1500"},
		"trainingStats": {"analyzedConversationsCount": "1400", "unclassifiedConversationsCount": "100"}
	}`
	var m ccai.GoogleCloudContactcenterinsightsV1IssueModel
	require.NoError(t, json.Unmarshal([]byte(body), &m))
	assert.Equal(t, int64(12), m.IssueCount)
	assert.Equal(t, int64(1500), m.InputDataConfig.TrainingConversationsCount)
	assert.Equal(t, int64(100), m.TrainingStats.UnclassifiedConversationsCount)
}

func TestContactCenterInsightsBindingsToIampb(t *testing.T) {
	// Synthetic: a conditional binding keeps its condition, a nil one is dropped.
	got := contactCenterInsightsBindingsToIampb([]*ccai.GoogleIamV1Binding{
		nil,
		{Role: "roles/contactcenterinsights.viewer", Members: []string{"allUsers"},
			Condition: &ccai.GoogleTypeExpr{Title: "t", Expression: "request.time < timestamp(\"2027-01-01T00:00:00Z\")"}},
	})
	require.Len(t, got, 1)
	assert.Equal(t, "roles/contactcenterinsights.viewer", got[0].Role)
	assert.Equal(t, []string{"allUsers"}, got[0].Members)
	assert.Equal(t, "t", got[0].GetCondition().GetTitle())
}

func TestContactCenterInsightsLocationResult(t *testing.T) {
	// Synthetic: a location Insights is not set up in answers 400 or 404 and
	// holds nothing; a refusal and any other error pass through.
	items, err := contactCenterInsightsLocationResult([]any{"x"}, &googleapi.Error{Code: 400, Message: "location not supported"})
	assert.NoError(t, err)
	assert.Nil(t, items)

	items, err = contactCenterInsightsLocationResult(nil, &googleapi.Error{Code: 404})
	assert.NoError(t, err)
	assert.Nil(t, items)

	denied := &googleapi.Error{Code: 403, Message: "Permission 'contactcenterinsights.views.list' denied"}
	_, err = contactCenterInsightsLocationResult(nil, denied)
	assert.ErrorIs(t, err, denied)

	boom := errors.New("connection reset")
	_, err = contactCenterInsightsLocationResult(nil, boom)
	assert.ErrorIs(t, err, boom)
}

func TestContactCenterInsightsInProject(t *testing.T) {
	// Synthetic: references into the scanned project are followed, references
	// into another project or with no project segment are not.
	assert.True(t, contactCenterInsightsInProject(nil, "projects/p/topics/t", "p"))
	assert.False(t, contactCenterInsightsInProject(nil, "projects/other/topics/t", "p"))
	assert.False(t, contactCenterInsightsInProject(nil, "topics/t", "p"))
	assert.False(t, contactCenterInsightsInProject(nil, "", "p"))
	assert.False(t, contactCenterInsightsInProject(nil, "projects/p/topics/t", ""))
}
