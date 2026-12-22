// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/discoveryengine/apiv1/discoveryenginepb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/genproto/googleapis/type/date"
	"google.golang.org/genproto/googleapis/type/datetime"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestDiscoveryEngineNameKey(t *testing.T) {
	// Synthetic: the API names the same license configuration by project
	// number in one answer and by project ID in another.
	assert.Equal(t,
		discoveryEngineNameKey("projects/123456/locations/global/licenseConfigs/lc1"),
		discoveryEngineNameKey("projects/my-project/locations/global/licenseConfigs/lc1"))
	assert.NotEqual(t,
		discoveryEngineNameKey("projects/p/locations/us/licenseConfigs/lc1"),
		discoveryEngineNameKey("projects/p/locations/eu/licenseConfigs/lc1"))
	// Synthetic: a name without a location is kept whole.
	assert.Equal(t, "licenseConfigs/lc1", discoveryEngineNameKey("licenseConfigs/lc1"))
}

func TestDiscoveryEngineCollectionOf(t *testing.T) {
	// Synthetic: a data store and a connector in a connector collection.
	assert.Equal(t, "projects/p/locations/global/collections/jira_1",
		discoveryEngineCollectionOf("projects/p/locations/global/collections/jira_1/dataStores/jira_1_issue"))
	assert.Equal(t, "projects/p/locations/global/collections/jira_1",
		discoveryEngineCollectionOf("projects/p/locations/global/collections/jira_1/dataConnector"))
	assert.Equal(t, "projects/p/locations/global/collections/c",
		discoveryEngineCollectionOf("projects/p/locations/global/collections/c"))
	// Synthetic: no collection segment, or an empty one.
	assert.Empty(t, discoveryEngineCollectionOf("projects/p/locations/global/dataStores/ds"))
	assert.Empty(t, discoveryEngineCollectionOf("projects/p/locations/global/collections/"))
}

func TestDiscoveryEngineCollectionName(t *testing.T) {
	engine := "projects/p/locations/eu/collections/default_collection/engines/app"

	// Synthetic: a component carrying its full collection name.
	assert.Equal(t, "projects/p/locations/eu/collections/confluence_1",
		discoveryEngineCollectionName(engine, &discoveryenginepb.WidgetConfig_CollectionComponent{
			Name: "projects/p/locations/eu/collections/confluence_1",
			Id:   "confluence_1",
		}))
	// Synthetic: a component whose name has the project and location erased
	// resolves its ID against the app's location.
	assert.Equal(t, "projects/p/locations/eu/collections/jira_1",
		discoveryEngineCollectionName(engine, &discoveryenginepb.WidgetConfig_CollectionComponent{
			Name: "collections/jira_1",
			Id:   "jira_1",
		}))
	// Synthetic: nothing usable, or an ID that is a path.
	assert.Empty(t, discoveryEngineCollectionName(engine, &discoveryenginepb.WidgetConfig_CollectionComponent{}))
	assert.Empty(t, discoveryEngineCollectionName(engine, &discoveryenginepb.WidgetConfig_CollectionComponent{Id: "a/b"}))
	assert.Empty(t, discoveryEngineCollectionName("engines/app", &discoveryenginepb.WidgetConfig_CollectionComponent{Id: "jira_1"}))
}

func TestDiscoveryEngineConnectorCollections(t *testing.T) {
	// Synthetic: default collections first, engine collections after, and a
	// collection listed by two apps or empty only once or not at all.
	got := discoveryEngineConnectorCollections("p", []string{"global", "us"}, []string{
		"projects/p/locations/global/collections/jira_1",
		"",
		"projects/p/locations/global/collections/jira_1",
		"projects/p/locations/global/collections/default_collection",
	})
	assert.Equal(t, []string{
		"projects/p/locations/global/collections/default_collection",
		"projects/p/locations/us/collections/default_collection",
		"projects/p/locations/global/collections/jira_1",
	}, got)
}

func TestGoogleDateAsTimePtr(t *testing.T) {
	// Synthetic: a full date reads as UTC midnight.
	got := googleDateAsTimePtr(&date.Date{Year: 2026, Month: 3, Day: 31})
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC), *got)
	// Synthetic: an absent date, and a partial one, read as null.
	var absent *date.Date
	assert.Nil(t, googleDateAsTimePtr(absent))
	assert.Nil(t, googleDateAsTimePtr(&date.Date{Year: 2026}))
}

func TestEnumString(t *testing.T) {
	// Synthetic: the unspecified value reads as empty, any other as its name.
	assert.Empty(t, enumString(discoveryenginepb.CmekConfig_STATE_UNSPECIFIED))
	assert.Equal(t, "KEY_ISSUE", enumString(discoveryenginepb.CmekConfig_KEY_ISSUE))
}

func TestUsedLicenseCountFor(t *testing.T) {
	stats := []*discoveryenginepb.LicenseConfigUsageStats{
		{LicenseConfig: "projects/123/locations/global/licenseConfigs/a", UsedLicenseCount: 7},
		{LicenseConfig: "projects/123/locations/global/licenseConfigs/b", UsedLicenseCount: 0},
	}
	// Synthetic: matched across project number and project ID.
	n, ok := usedLicenseCountFor(stats, "projects/my-project/locations/global/licenseConfigs/a")
	assert.True(t, ok)
	assert.Equal(t, int64(7), n)
	// Synthetic: a configuration listed with no seats used is 0, not missing.
	n, ok = usedLicenseCountFor(stats, "projects/123/locations/global/licenseConfigs/b")
	assert.True(t, ok)
	assert.Equal(t, int64(0), n)
	// Synthetic: a configuration the statistics do not list.
	_, ok = usedLicenseCountFor(stats, "projects/123/locations/global/licenseConfigs/c")
	assert.False(t, ok)
}

func TestIsSecretManagerVersionRef(t *testing.T) {
	// Synthetic: the global and regional secret version forms.
	assert.True(t, isSecretManagerVersionRef("projects/p/secrets/jira-token/versions/latest"))
	assert.True(t, isSecretManagerVersionRef("projects/p/locations/us-central1/secrets/jira-token/versions/3"))
	// Synthetic: a secret without a version, an empty segment, and a token.
	assert.False(t, isSecretManagerVersionRef("projects/p/secrets/jira-token"))
	assert.False(t, isSecretManagerVersionRef("projects//secrets/jira-token/versions/1"))
	assert.False(t, isSecretManagerVersionRef("ATATT3xFfGF0abc"))
}

func TestSanitizeInstanceUri(t *testing.T) {
	// Synthetic: a plain instance URL is kept.
	assert.Equal(t, "https://example.atlassian.net", sanitizeInstanceUri("https://example.atlassian.net"))
	// Synthetic: user info, query and fragment can carry credentials and are dropped.
	assert.Equal(t, "https://example.service-now.com/api",
		sanitizeInstanceUri("https://admin:"+"hunter2"+"@example.service-now.com/api?token=abc#frag"))
	// Synthetic: anything that is not an http(s) URL with a host is not reported.
	assert.Empty(t, sanitizeInstanceUri("example.atlassian.net"))
	assert.Empty(t, sanitizeInstanceUri("ftp://example.com"))
	assert.Empty(t, sanitizeInstanceUri("hunter2"))
}

func TestDiscoveryEngineConnectorParamsOf(t *testing.T) {
	const secret = "ATATT3xFfGF0-super-secret-token"

	t.Run("struct params report names only", func(t *testing.T) {
		// Synthetic: a Jira connector with an inline API token and a client
		// secret read from Secret Manager.
		params, err := structpb.NewStruct(map[string]any{
			"instance_uri":  "https://bot:" + secret + "@example.atlassian.net/?k=" + secret,
			"user_account":  "bot@example.com",
			"api_token":     secret,
			"client_secret": "projects/p/secrets/jira/versions/1",
			"auth_type":     "API_TOKEN",
			"max_qps":       5,
		})
		require.NoError(t, err)
		p := discoveryEngineConnectorParamsOf(params, "")
		assert.Equal(t, []string{"api_token", "auth_type", "client_secret", "instance_uri", "max_qps", "user_account"}, p.keys)
		assert.Equal(t, []string{"client_secret"}, p.secretManagerKeys)
		assert.Equal(t, "https://example.atlassian.net/", p.instanceUri)
		assert.Equal(t, "API_TOKEN", p.authType)
		assert.NotContains(t, p.instanceUri, secret)
	})

	t.Run("live jira connector params", func(t *testing.T) {
		// Measured: Discovery Engine v1 GetDataConnector, 2026-12-15, a jira
		// connector (FEDERATED) created with client_id, client_secret and
		// refresh_token, the last two as Secret Manager version names. The
		// response carried only these two params.
		params, err := structpb.NewStruct(map[string]any{
			"instance_id":  "00000000-0000-0000-0000-000000000000",
			"instance_uri": "https://mqlv-test.atlassian.net",
		})
		require.NoError(t, err)
		p := discoveryEngineConnectorParamsOf(params, "")
		assert.Equal(t, []string{"instance_id", "instance_uri"}, p.keys)
		assert.Equal(t, "https://mqlv-test.atlassian.net", p.instanceUri)
		assert.Empty(t, p.secretManagerKeys)
		assert.Empty(t, p.authType)
	})

	t.Run("json params", func(t *testing.T) {
		// Synthetic: the JSON form of the same parameters, with an auth type
		// outside the documented set.
		p := discoveryEngineConnectorParamsOf(nil, `{"instance_uri":"https://example.my.salesforce.com","client_secret":"`+secret+`","auth_type":"`+secret+`"}`)
		assert.Equal(t, []string{"auth_type", "client_secret", "instance_uri"}, p.keys)
		assert.Equal(t, "https://example.my.salesforce.com", p.instanceUri)
		assert.Empty(t, p.authType)
		assert.Empty(t, p.secretManagerKeys)
	})

	t.Run("unparseable json yields nothing", func(t *testing.T) {
		// Synthetic: a JSON array, and garbage.
		assert.Empty(t, discoveryEngineConnectorParamsOf(nil, `["api_token"]`).keys)
		assert.Empty(t, discoveryEngineConnectorParamsOf(nil, `{"api_token":`).keys)
	})

	t.Run("no params", func(t *testing.T) {
		// Synthetic: a connector without parameters reads as empty, not null.
		p := discoveryEngineConnectorParamsOf(nil, "")
		assert.NotNil(t, p.keys)
		assert.Empty(t, p.keys)
		assert.NotNil(t, p.secretManagerKeys)
	})
}

func TestDiscoveryEngineConnectorPostureOf(t *testing.T) {
	const secret = "realtime-shared-secret"
	actionParams, err := structpb.NewStruct(map[string]any{"client_id": "id", "client_secret": secret})
	require.NoError(t, err)

	// Synthetic: a Confluence connector syncing two entities over a private
	// destination, with errors and blocking reasons.
	dc := &discoveryenginepb.DataConnector{
		DataConnectorParams: &discoveryenginepb.DataConnector_JsonParams{JsonParams: `{"instance_uri":"https://example.atlassian.net/wiki","api_token":"` + secret + `"}`},
		ActionConfig:        &discoveryenginepb.ActionConfig{ActionConfigParams: &discoveryenginepb.ActionConfig_ActionParams{ActionParams: actionParams}},
		ConnectorModes:      []discoveryenginepb.DataConnector_ConnectorMode{discoveryenginepb.DataConnector_DATA_INGESTION, discoveryenginepb.DataConnector_CONNECTOR_MODE_UNSPECIFIED},
		BlockingReasons:     []discoveryenginepb.DataConnector_BlockingReason{discoveryenginepb.DataConnector_ALLOWLIST_STATIC_IP},
		Errors:              []*status.Status{{Code: 7, Message: "permission denied by source"}, {Code: 2}},
		DestinationConfigs: []*discoveryenginepb.DestinationConfig{{
			Key: "url",
			Destinations: []*discoveryenginepb.DestinationConfig_Destination{
				{Destination: &discoveryenginepb.DestinationConfig_Destination_Host{Host: "wiki.internal.example.com"}, Port: 8443},
				{Destination: &discoveryenginepb.DestinationConfig_Destination_Host{Host: "wiki2.internal.example.com"}},
				{Port: 443},
			},
		}},
		Entities: []*discoveryenginepb.DataConnector_SourceEntity{
			{EntityName: "page", DataStore: "projects/p/locations/global/collections/c/dataStores/c_page"},
			{EntityName: "attachment"},
		},
		RefreshInterval:        durationpb.New(24 * time.Hour),
		IdentityScheduleConfig: &discoveryenginepb.IdentityScheduleConfig{RefreshInterval: durationpb.New(30 * time.Minute)},
		RealtimeSyncConfig:     &discoveryenginepb.DataConnector_RealtimeSyncConfig{RealtimeSyncSecret: secret},
	}
	p := discoveryEngineConnectorPostureOf(dc)
	assert.Equal(t, []string{"api_token", "instance_uri"}, p.params.keys)
	assert.Equal(t, "https://example.atlassian.net/wiki", p.params.instanceUri)
	assert.Equal(t, []string{"client_id", "client_secret"}, p.actionParamKeys)
	assert.Equal(t, []string{"DATA_INGESTION"}, p.connectorModes)
	assert.Equal(t, []string{"ALLOWLIST_STATIC_IP"}, p.blockingReasons)
	assert.Equal(t, []string{"permission denied by source"}, p.errors)
	assert.Equal(t, []string{"wiki.internal.example.com:8443", "wiki2.internal.example.com"}, p.destinationHosts)
	assert.Equal(t, []string{"page", "attachment"}, p.entityNames)
	assert.Equal(t, []string{"projects/p/locations/global/collections/c/dataStores/c_page"}, p.dataStores)
	require.NotNil(t, p.refreshInterval)
	assert.Equal(t, int64(86400), *p.refreshInterval)
	assert.Nil(t, p.incrementalRefreshInterval)
	require.NotNil(t, p.identityRefreshInterval)
	assert.Equal(t, int64(1800), *p.identityRefreshInterval)
	reported := strings.Join(append(append(append(append([]string{p.params.instanceUri, p.params.authType},
		p.params.keys...), p.actionParamKeys...), p.errors...), p.destinationHosts...), "\n")
	assert.NotContains(t, reported, secret)
}

func TestDiscoveryEngineSyncTime(t *testing.T) {
	// Synthetic: schedules in the shapes the API documents; no target showed these.
	cases := []struct {
		name               string
		in                 *datetime.DateTime
		wantTime, wantZone *string
	}{
		{name: "not set"},
		{
			name:     "named zone",
			in:       &datetime.DateTime{Hours: 2, Minutes: 5, TimeOffset: &datetime.DateTime_TimeZone{TimeZone: &datetime.TimeZone{Id: "America/New_York"}}},
			wantTime: new("02:05"), wantZone: new("America/New_York"),
		},
		{
			name:     "negative half-hour offset",
			in:       &datetime.DateTime{Hours: 23, Minutes: 30, TimeOffset: &datetime.DateTime_UtcOffset{UtcOffset: durationpb.New(-(3*time.Hour + 30*time.Minute))}},
			wantTime: new("23:30"), wantZone: new("UTC-03:30"),
		},
		{name: "midnight without a zone", in: &datetime.DateTime{}, wantTime: new("00:00")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			timeOfDay, zone := discoveryEngineSyncTime(tc.in)
			assert.Equal(t, tc.wantTime, timeOfDay)
			assert.Equal(t, tc.wantZone, zone)
		})
	}
}

func TestDiscoveryEngineConnectorSyncSchedules(t *testing.T) {
	// Synthetic: content and identity syncs at different times, the identity
	// one without a zone, which the API documents as UTC.
	p := discoveryEngineConnectorPostureOf(&discoveryenginepb.DataConnector{
		NextSyncTime:           &datetime.DateTime{Hours: 1, TimeOffset: &datetime.DateTime_TimeZone{TimeZone: &datetime.TimeZone{Id: "Europe/Berlin"}}},
		IdentityScheduleConfig: &discoveryenginepb.IdentityScheduleConfig{NextSyncTime: &datetime.DateTime{Hours: 4}},
	})
	assert.Equal(t, new("01:00"), p.syncTimeOfDay)
	assert.Equal(t, new("Europe/Berlin"), p.syncTimeZone)
	assert.Equal(t, new("04:00"), p.identitySyncTimeOfDay)
	assert.Equal(t, new("UTC"), p.identitySyncTimeZone)

	// Synthetic: no schedule leaves the zone unset too.
	p = discoveryEngineConnectorPostureOf(&discoveryenginepb.DataConnector{})
	assert.Nil(t, p.identitySyncTimeOfDay)
	assert.Nil(t, p.identitySyncTimeZone)
}

func TestDiscoveryEngineServingConfigPostureOf(t *testing.T) {
	// Synthetic: a search serving configuration that ignores adversarial
	// queries and attaches the same control under two kinds.
	sc := &discoveryenginepb.ServingConfig{
		BoostControlIds:    []string{"boost-docs", "shared"},
		RedirectControlIds: []string{"shared", "to-portal"},
		AnswerGenerationSpec: &discoveryenginepb.AnswerGenerationSpec{
			UserDefinedClassifierSpec: &discoveryenginepb.AnswerGenerationSpec_UserDefinedClassifierSpec{EnableUserDefinedClassifier: true, ModelId: "gemini-2.0-flash"},
		},
		VerticalConfig: &discoveryenginepb.ServingConfig_GenericConfig_{GenericConfig: &discoveryenginepb.ServingConfig_GenericConfig{
			ContentSearchSpec: &discoveryenginepb.SearchRequest_ContentSearchSpec{SummarySpec: &discoveryenginepb.SearchRequest_ContentSearchSpec_SummarySpec{
				IgnoreAdversarialQuery: true,
				IncludeCitations:       true,
				ModelSpec:              &discoveryenginepb.SearchRequest_ContentSearchSpec_SummarySpec_ModelSpec{Version: "stable"},
			}},
		}},
	}
	p := discoveryEngineServingConfigPostureOf(sc)
	assert.Equal(t, []string{"boost-docs", "shared", "to-portal"}, p.controlIds)
	assert.True(t, p.classifierEnabled)
	assert.Equal(t, "gemini-2.0-flash", p.classifierModelId)
	assert.True(t, p.ignoreAdversarialQuery)
	assert.False(t, p.ignoreJailBreakingQuery)
	assert.True(t, p.includeCitations)
	assert.Equal(t, "stable", p.summaryModelVersion)

	// Synthetic: an empty serving configuration has no safeguards and no controls.
	empty := discoveryEngineServingConfigPostureOf(&discoveryenginepb.ServingConfig{})
	assert.Empty(t, empty.controlIds)
	assert.False(t, empty.ignoreAdversarialQuery)
	assert.False(t, empty.classifierEnabled)
}

func TestDiscoveryEngineControlPostureOf(t *testing.T) {
	t.Run("redirect", func(t *testing.T) {
		// Synthetic: a redirect triggered by a term and a regex.
		p := discoveryEngineControlPostureOf(&discoveryenginepb.Control{
			Action: &discoveryenginepb.Control_RedirectAction_{RedirectAction: &discoveryenginepb.Control_RedirectAction{RedirectUri: "https://evil.example.com"}},
			Conditions: []*discoveryenginepb.Condition{{
				QueryTerms: []*discoveryenginepb.Condition_QueryTerm{{Value: "password reset"}, {}},
				QueryRegex: "^reset.*",
			}},
		})
		assert.Equal(t, "REDIRECT", p.actionType)
		assert.Equal(t, "https://evil.example.com", p.redirectUri)
		assert.Equal(t, []string{"password reset"}, p.queryTerms)
		assert.Equal(t, []string{"^reset.*"}, p.queryRegexes)
		assert.Nil(t, p.boost)
	})

	t.Run("fixed boost", func(t *testing.T) {
		// Synthetic: a fixed boost scoped to one data store.
		p := discoveryEngineControlPostureOf(&discoveryenginepb.Control{
			Action: &discoveryenginepb.Control_BoostAction_{BoostAction: &discoveryenginepb.Control_BoostAction{
				BoostSpec: &discoveryenginepb.Control_BoostAction_FixedBoost{FixedBoost: 0.5},
				Filter:    `category: ANY("hr")`,
				DataStore: "projects/p/locations/global/collections/default_collection/dataStores/ds",
			}},
		})
		assert.Equal(t, "BOOST", p.actionType)
		require.NotNil(t, p.boost)
		assert.InDelta(t, 0.5, *p.boost, 1e-9)
		assert.Equal(t, `category: ANY("hr")`, p.filter)
		assert.Equal(t, "projects/p/locations/global/collections/default_collection/dataStores/ds", p.dataStore)
	})

	t.Run("interpolation boost has no single strength", func(t *testing.T) {
		// Synthetic: an interpolation boost.
		p := discoveryEngineControlPostureOf(&discoveryenginepb.Control{
			Action: &discoveryenginepb.Control_BoostAction_{BoostAction: &discoveryenginepb.Control_BoostAction{
				BoostSpec: &discoveryenginepb.Control_BoostAction_InterpolationBoostSpec_{InterpolationBoostSpec: &discoveryenginepb.Control_BoostAction_InterpolationBoostSpec{}},
			}},
		})
		assert.Equal(t, "BOOST", p.actionType)
		assert.Nil(t, p.boost)
	})

	t.Run("promote and synonyms", func(t *testing.T) {
		// Synthetic: a promotion and a synonyms rule.
		p := discoveryEngineControlPostureOf(&discoveryenginepb.Control{
			Action: &discoveryenginepb.Control_PromoteAction_{PromoteAction: &discoveryenginepb.Control_PromoteAction{
				SearchLinkPromotion: &discoveryenginepb.SearchLinkPromotion{Uri: "https://intranet.example.com/benefits", Enabled: true},
			}},
		})
		assert.Equal(t, "PROMOTE", p.actionType)
		assert.Equal(t, "https://intranet.example.com/benefits", p.promotedUri)
		assert.True(t, p.promotionEnabled)

		s := discoveryEngineControlPostureOf(&discoveryenginepb.Control{
			Action: &discoveryenginepb.Control_SynonymsAction_{SynonymsAction: &discoveryenginepb.Control_SynonymsAction{Synonyms: []string{"pto", "vacation"}}},
		})
		assert.Equal(t, "SYNONYMS", s.actionType)
		assert.Equal(t, []string{"pto", "vacation"}, s.synonyms)
	})

	t.Run("no action", func(t *testing.T) {
		// Synthetic: a control without an action reads as empty.
		p := discoveryEngineControlPostureOf(&discoveryenginepb.Control{})
		assert.Empty(t, p.actionType)
		assert.NotNil(t, p.synonyms)
	})
}

func TestFilterByLastNameSegment(t *testing.T) {
	// Synthetic: resources are matched by the ID at the end of their name.
	list := []any{"a/controls/x", "a/controls/y", "a/controls/xy"}
	got := filterByLastNameSegment(list, []string{"x", "z"}, func(v any) string { return v.(string) })
	assert.Equal(t, []any{"a/controls/x"}, got)
	assert.Empty(t, filterByLastNameSegment(list, nil, func(v any) string { return v.(string) }))
}

func TestTargetSiteFailureRequiredQuota(t *testing.T) {
	// Synthetic: a quota failure reports the quota it needs.
	got := targetSiteFailureRequiredQuota(&discoveryenginepb.TargetSite{FailureReason: &discoveryenginepb.TargetSite_FailureReason{
		Failure: &discoveryenginepb.TargetSite_FailureReason_QuotaFailure_{QuotaFailure: &discoveryenginepb.TargetSite_FailureReason_QuotaFailure{TotalRequiredQuota: 1200}},
	}})
	require.NotNil(t, got)
	assert.Equal(t, int64(1200), *got)
	// Synthetic: no failure reads as null.
	assert.Nil(t, targetSiteFailureRequiredQuota(&discoveryenginepb.TargetSite{}))
}

func TestDiscoveryEngineDataStoreSettingsOf(t *testing.T) {
	disabled := true
	// Synthetic: an advanced website data store with the layout parser and
	// chunking on, and natural language query understanding enabled.
	s := discoveryEngineDataStoreSettingsOf(&discoveryenginepb.DataStore{
		NaturalLanguageQueryUnderstandingConfig: &discoveryenginepb.NaturalLanguageQueryUnderstandingConfig{Mode: discoveryenginepb.NaturalLanguageQueryUnderstandingConfig_ENABLED},
		AdvancedSiteSearchConfig:                &discoveryenginepb.AdvancedSiteSearchConfig{DisableAutomaticRefresh: &disabled},
		DocumentProcessingConfig: &discoveryenginepb.DocumentProcessingConfig{
			DefaultParsingConfig: &discoveryenginepb.DocumentProcessingConfig_ParsingConfig{
				TypeDedicatedConfig: &discoveryenginepb.DocumentProcessingConfig_ParsingConfig_LayoutParsingConfig_{LayoutParsingConfig: &discoveryenginepb.DocumentProcessingConfig_ParsingConfig_LayoutParsingConfig{}},
			},
			ChunkingConfig: &discoveryenginepb.DocumentProcessingConfig_ChunkingConfig{},
		},
	})
	assert.Equal(t, "ENABLED", s.nlquMode)
	assert.Nil(t, s.initialIndexDisabled)
	require.NotNil(t, s.automaticRefreshDisabled)
	assert.True(t, *s.automaticRefreshDisabled)
	assert.Equal(t, "layout", s.defaultParser)
	assert.True(t, s.chunkingEnabled)

	// Synthetic: a data store without any of these settings.
	empty := discoveryEngineDataStoreSettingsOf(&discoveryenginepb.DataStore{})
	assert.Empty(t, empty.nlquMode)
	assert.Nil(t, empty.automaticRefreshDisabled)
	assert.Empty(t, empty.defaultParser)
	assert.False(t, empty.chunkingEnabled)
}

func TestDiscoveryEngineEnginePostureOfSearchConfig(t *testing.T) {
	// Synthetic: an enterprise search app with the LLM add-on.
	p := discoveryEngineEnginePostureOf(&discoveryenginepb.Engine{
		EngineConfig: &discoveryenginepb.Engine_SearchEngineConfig_{SearchEngineConfig: &discoveryenginepb.Engine_SearchEngineConfig{
			SearchTier:               discoveryenginepb.SearchTier_SEARCH_TIER_ENTERPRISE,
			SearchAddOns:             []discoveryenginepb.SearchAddOn{discoveryenginepb.SearchAddOn_SEARCH_ADD_ON_LLM, discoveryenginepb.SearchAddOn_SEARCH_ADD_ON_UNSPECIFIED},
			RequiredSubscriptionTier: discoveryenginepb.SubscriptionTier_SUBSCRIPTION_TIER_ENTERPRISE,
		}},
	})
	assert.Equal(t, "SEARCH_TIER_ENTERPRISE", p.searchTier)
	assert.Equal(t, []string{"SEARCH_ADD_ON_LLM"}, p.searchAddOns)
	assert.Equal(t, "SUBSCRIPTION_TIER_ENTERPRISE", p.requiredSubscriptionTier)

	// Synthetic: a chat app has no search configuration.
	chat := discoveryEngineEnginePostureOf(&discoveryenginepb.Engine{})
	assert.Empty(t, chat.searchTier)
	assert.Empty(t, chat.searchAddOns)
}

func TestDiscoveryEngineEndpoint(t *testing.T) {
	// Synthetic: the three scanned locations map to their endpoints.
	ep, err := discoveryEngineEndpoint("global")
	require.NoError(t, err)
	assert.Equal(t, "discoveryengine.googleapis.com:443", ep)
	ep, err = discoveryEngineEndpoint("eu")
	require.NoError(t, err)
	assert.Equal(t, "eu-discoveryengine.googleapis.com:443", ep)
	// Synthetic: a location read from API data that is not scanned, or that
	// would steer the host, is refused.
	for _, l := range []string{"", "us-central1", "GLOBAL", "Eu", "evil.com/x", "evil.example.com/x", "attacker.example.com#"} {
		_, err := discoveryEngineEndpoint(l)
		assert.Error(t, err, l)
	}
}

func TestDiscoveryEngineNameInScope(t *testing.T) {
	calls := 0
	number := func() string { calls++; return "123456" }

	// Synthetic: the scanned project by ID and by number, in every scanned location.
	assert.True(t, discoveryEngineNameInScope("projects/my-project/locations/global/collections/jira_1", "my-project", number))
	assert.True(t, discoveryEngineNameInScope("projects/123456/locations/eu/collections/c/dataStores/ds", "my-project", number))
	assert.True(t, discoveryEngineNameInScope("projects/my-project/locations/us/identityMappingStores/ims", "my-project", number))

	// Synthetic: another project, by ID or by number.
	assert.False(t, discoveryEngineNameInScope("projects/other-project/locations/global/collections/jira_1", "my-project", number))
	assert.False(t, discoveryEngineNameInScope("projects/999999/locations/global/collections/jira_1", "my-project", number))

	// Synthetic: a location outside the scanned ones.
	assert.False(t, discoveryEngineNameInScope("projects/my-project/locations/us-central1/collections/c", "my-project", number))
	assert.False(t, discoveryEngineNameInScope("projects/my-project/locations/evil.example.com/collections/c", "my-project", number))
	assert.False(t, discoveryEngineNameInScope("projects/my-project/locations/evil.com/x/collections/c", "my-project", number))
	assert.False(t, discoveryEngineNameInScope("projects/my-project/locations/GLOBAL/collections/c", "my-project", number))

	// Synthetic: project IDs are lower case; another casing names another project.
	assert.False(t, discoveryEngineNameInScope("projects/My-Project/locations/global/collections/c", "my-project", number))

	// Synthetic: malformed names.
	for _, name := range []string{
		"",
		"collections/jira_1",
		"projects/my-project",
		"projects/my-project/locations/global",
		"projects//locations/global/collections/c",
		"projects/my-project/zones/global/collections/c",
		"projects/my-project/locations/global/collections/../../../projects/other/locations/global/collections/c",
		"projects/my-project/locations/global/collections/c?alt=json",
		"projects/my-project/locations/global/collections/c#x",
		"projects/my-project/locations/global/collections/c%2F..",
		"projects/my-project/locations/global/collections//dataConnector",
	} {
		assert.False(t, discoveryEngineNameInScope(name, "my-project", number), name)
	}

	// Synthetic: no scanned project, or an unreadable project number, admits nothing by number.
	assert.False(t, discoveryEngineNameInScope("projects/my-project/locations/global/collections/c", "", number))
	assert.False(t, discoveryEngineNameInScope("projects/123456/locations/global/collections/c", "my-project", func() string { return "" }))
	assert.False(t, discoveryEngineNameInScope("projects/123456/locations/global/collections/c", "my-project", nil))

	// Synthetic: a name carrying the project ID does not read the project number.
	calls = 0
	assert.True(t, discoveryEngineNameInScope("projects/my-project/locations/global/collections/c", "my-project", number))
	assert.Equal(t, 0, calls)
}

func TestCommonKmsKeyName(t *testing.T) {
	a := "projects/p/locations/us/keyRings/r/cryptoKeys/a"
	b := "projects/p/locations/us/keyRings/r/cryptoKeys/b"
	assert.Equal(t, a, commonKmsKeyName([]string{a, a}))
	assert.Equal(t, "", commonKmsKeyName(nil))
	assert.Equal(t, "", commonKmsKeyName([]string{a, ""}))
	assert.Equal(t, "", commonKmsKeyName([]string{"", a}))
	assert.Equal(t, "", commonKmsKeyName([]string{a, b}))
}
