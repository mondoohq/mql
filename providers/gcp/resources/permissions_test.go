// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// validatedGCPPermissions is the authoritative set of GCP IAM permissions that
// our manifest (gcp.permissions.json) must contain — no more, no less.
//
// IMPORTANT: Do NOT edit this list just to make the test pass after a provider
// code change. Every entry here has been validated as a REAL GCP IAM permission
// against the live IAM API (`gcloud iam list-testable-permissions` on a project
// and an organization, cross-checked against predefined roles) or against the
// predefined-role catalog that `go run ./providers-sdk/v1/util/permissions/validate`
// checks the manifest with. The permission scanner derives permission strings
// heuristically from SDK method names and regularly emits names that are NOT
// real permissions (wrong casing, singular vs. plural, abbreviated resource
// segments such as certificatemanager.certs, or an entirely different
// resource). When the scanner produces a new permission, run the validator,
// confirm the real permission name, add a gcpPermissionOverrides entry in
// providers-sdk/v1/util/permissions/permissions.go if the derived name is
// wrong, regenerate the manifest, and only then add the validated name here.
// This list has been wrong before (five entries, caught by the validator in
// 2026-10), so "it is in the list" is not evidence on its own.
//
// Note: when verifying against list-testable-permissions, remember that the API
// omits permissions whose customRolesSupportLevel is NOT_SUPPORTED, so absence
// from the testable list is not by itself proof that a permission is unreal —
// cross-check the IAM permissions reference and the method's REST docs. (For
// example, the Cloud Identity Groups API is governed by directory/OAuth scopes
// rather than Cloud IAM, so no cloudidentity.* permission exists; and
// dlp.discoveryConfigs.list is not real — discoveryConfigs.list requires
// dlp.jobTriggers.list per Google's REST reference.)
var validatedGCPPermissions = []string{
	"accessapproval.settings.get",
	"agentidentity.authProviders.getIamPolicy",
	"agentidentity.authProviders.list",
	"agentidentity.locations.list",
	"agentregistry.agents.list",
	"agentregistry.bindings.list",
	"agentregistry.endpoints.list",
	"agentregistry.locations.list",
	"agentregistry.mcpServers.list",
	"aiplatform.batchPredictionJobs.list",
	"aiplatform.cachedContents.list",
	"aiplatform.customJobs.get",
	"aiplatform.customJobs.list",
	"aiplatform.datasets.list",
	"aiplatform.deploymentResourcePools.list",
	"aiplatform.endpoints.get",
	"aiplatform.endpoints.getIamPolicy",
	"aiplatform.endpoints.list",
	"aiplatform.featureGroups.getIamPolicy",
	"aiplatform.featureGroups.list",
	"aiplatform.featureOnlineStores.getIamPolicy",
	"aiplatform.featureOnlineStores.list",
	"aiplatform.featureViewSyncs.list",
	"aiplatform.featureViews.getIamPolicy",
	"aiplatform.featureViews.list",
	"aiplatform.hyperparameterTuningJobs.list",
	"aiplatform.indexEndpoints.get",
	"aiplatform.indexEndpoints.list",
	"aiplatform.indexes.list",
	"aiplatform.locations.list",
	"aiplatform.metadataStores.list",
	"aiplatform.modelDeploymentMonitoringJobs.list",
	"aiplatform.models.get",
	"aiplatform.models.list",
	"aiplatform.notebookExecutionJobs.list",
	"aiplatform.notebookRuntimeTemplates.get",
	"aiplatform.notebookRuntimeTemplates.getIamPolicy",
	"aiplatform.notebookRuntimeTemplates.list",
	"aiplatform.notebookRuntimes.get",
	"aiplatform.notebookRuntimes.list",
	"aiplatform.persistentResources.list",
	"aiplatform.pipelineJobs.get",
	"aiplatform.pipelineJobs.list",
	"aiplatform.ragCorpora.list",
	"aiplatform.ragEngineConfigs.get",
	"aiplatform.ragFiles.list",
	"aiplatform.reasoningEngines.get",
	"aiplatform.reasoningEngines.getIamPolicy",
	"aiplatform.reasoningEngines.list",
	"aiplatform.schedules.get",
	"aiplatform.schedules.list",
	"aiplatform.sessions.list",
	"aiplatform.specialistPools.list",
	"aiplatform.tensorboards.list",
	"aiplatform.trainingPipelines.list",
	"aiplatform.tuningJobs.list",
	"alloydb.backups.get",
	"alloydb.backups.list",
	"alloydb.clusters.list",
	"alloydb.databases.list",
	"alloydb.instances.list",
	"alloydb.users.list",
	"apikeys.keys.list",
	"artifactregistry.packages.list",
	"artifactregistry.repositories.get",
	"artifactregistry.repositories.getIamPolicy",
	"artifactregistry.repositories.list",
	"artifactregistry.versions.list",
	"backupdr.backupPlans.list",
	"backupdr.backupVaults.list",
	"backupdr.bvdataSources.list",
	"backupdr.managementServers.list",
	"backupdr.restoreTemplates.list",
	"backupdr.restoreVerificationPlanAssociations.list",
	"backupdr.restoreVerificationPlans.list",
	"batch.jobs.list",
	"bigquery.bireservations.get",
	"bigquery.capacityCommitments.list",
	"bigquery.connections.get",
	"bigquery.connections.getIamPolicy",
	"bigquery.connections.list",
	"bigquery.datasets.listEffectiveTags",
	"bigquery.reservationAssignments.list",
	"bigquery.reservations.list",
	"bigquery.tables.listEffectiveTags",
	"bigtable.appProfiles.list",
	"bigtable.instances.list",
	"binaryauthorization.attestors.list",
	"binaryauthorization.policy.get",
	"certificatemanager.certissuanceconfigs.get",
	"certificatemanager.certissuanceconfigs.list",
	"certificatemanager.certmapentries.list",
	"certificatemanager.certmaps.list",
	"certificatemanager.certs.get",
	"certificatemanager.certs.list",
	"certificatemanager.dnsauthorizations.get",
	"certificatemanager.dnsauthorizations.list",
	"certificatemanager.trustconfigs.list",
	"ces.agents.list",
	"ces.appVersions.list",
	"ces.apps.list",
	"ces.deployments.list",
	"ces.guardrails.list",
	"ces.locations.list",
	"ces.tools.list",
	"ces.toolsets.list",
	"cloudasset.assets.analyzeIamPolicy",
	"cloudasset.assets.searchAllIamPolicies",
	"cloudasset.assets.searchAllResources",
	"cloudbuild.builds.list",
	"cloudbuild.integrations.list",
	"cloudbuild.locations.list",
	"cloudbuild.workerpools.list",
	"clouddeploy.deliveryPipelines.list",
	"clouddeploy.releases.list",
	"clouddeploy.targets.list",
	"cloudfunctions.functions.getIamPolicy",
	"cloudfunctions.functions.list",
	"cloudkms.cryptoKeyVersions.list",
	"cloudkms.cryptoKeys.get",
	"cloudkms.cryptoKeys.getIamPolicy",
	"cloudkms.cryptoKeys.list",
	"cloudkms.ekmConnections.list",
	"cloudkms.importJobs.list",
	"cloudkms.keyRings.getIamPolicy",
	"cloudkms.keyRings.list",
	"cloudkms.locations.list",
	// The KMS Inventory API publishes no permissions of its own; reading a key's
	// protected-resources summary is governed by this one, the single permission
	// in roles/cloudkms.protectedResourcesViewer (verified against the live role
	// definition and present in queryTestablePermissions at project scope).
	"cloudkms.protectedResources.search",
	"cloudkms.retiredResources.list",
	"cloudscheduler.jobs.list",
	"cloudsql.backupRuns.list",
	"cloudsql.databases.list",
	"cloudsql.instances.list",
	"cloudsql.instances.listEffectiveTags",
	"cloudsql.instances.listServerCas",
	"cloudsql.instances.listServerCertificates",
	"cloudsql.sslCerts.list",
	"cloudsql.users.list",
	"cloudtasks.cmekConfig.get",
	"cloudtasks.queues.getIamPolicy",
	"cloudtasks.queues.list",
	"cloudtranslate.adaptiveMtDatasets.list",
	"cloudtranslate.adaptiveMtFiles.list",
	"cloudtranslate.customModels.list",
	"cloudtranslate.datasets.list",
	"cloudtranslate.glossaries.list",
	"cloudtranslate.locations.list",
	"composer.environments.list",
	"compute.addresses.list",
	"compute.backendBuckets.list",
	"compute.backendServices.list",
	"compute.disks.list",
	"compute.disks.listEffectiveTags",
	"compute.externalVpnGateways.list",
	"compute.firewallPolicies.get",
	"compute.firewallPolicies.list",
	"compute.firewalls.list",
	"compute.firewalls.listEffectiveTags",
	"compute.healthChecks.list",
	"compute.images.get",
	"compute.images.getFromFamily",
	"compute.images.getIamPolicy",
	"compute.images.list",
	"compute.instanceGroupManagers.list",
	"compute.instanceGroups.list",
	"compute.instanceTemplates.get",
	"compute.instanceTemplates.list",
	"compute.instances.getEffectiveFirewalls",
	"compute.instances.getIamPolicy",
	"compute.instances.list",
	"compute.instances.listEffectiveTags",
	"compute.interconnectAttachments.list",
	"compute.interconnects.list",
	"compute.machineImages.getIamPolicy",
	"compute.machineImages.list",
	"compute.machineTypes.get",
	"compute.machineTypes.list",
	"compute.networkEndpointGroups.list",
	"compute.networks.get",
	"compute.networks.list",
	"compute.networks.listEffectiveTags",
	"compute.packetMirrorings.list",
	"compute.projects.get",
	"compute.publicAdvertisedPrefixes.list",
	"compute.regionFirewallPolicies.get",
	"compute.regionFirewallPolicies.list",
	"compute.regionSecurityPolicies.get",
	"compute.regions.get",
	"compute.regions.list",
	"compute.routers.list",
	"compute.routes.list",
	"compute.securityPolicies.get",
	"compute.securityPolicies.list",
	"compute.serviceAttachments.list",
	"compute.snapshots.getIamPolicy",
	"compute.snapshots.list",
	"compute.sslCertificates.list",
	"compute.sslPolicies.list",
	"compute.storagePools.list",
	"compute.subnetworks.getIamPolicy",
	"compute.subnetworks.listEffectiveTags",
	"compute.targetHttpProxies.list",
	"compute.targetHttpsProxies.list",
	"compute.targetPools.list",
	"compute.targetSslProxies.list",
	"compute.targetTcpProxies.list",
	"compute.urlMaps.list",
	"compute.vpnGateways.list",
	"compute.vpnGateways.listEffectiveTags",
	"compute.vpnTunnels.list",
	"compute.vpnTunnels.listEffectiveTags",
	"compute.zones.get",
	"compute.zones.list",
	"contactcenterinsights.analysisRules.list",
	"contactcenterinsights.assessmentRules.list",
	"contactcenterinsights.authorizedViewSets.list",
	"contactcenterinsights.authorizedViews.getIamPolicy",
	"contactcenterinsights.authorizedViews.list",
	"contactcenterinsights.datasets.list",
	"contactcenterinsights.encryptionSpecs.get",
	"contactcenterinsights.issueModels.list",
	"contactcenterinsights.issues.list",
	"contactcenterinsights.phraseMatchers.list",
	"contactcenterinsights.qaQuestionTags.list",
	"contactcenterinsights.qaScorecardRevisions.list",
	"contactcenterinsights.qaScorecards.list",
	"contactcenterinsights.settings.get",
	"contactcenterinsights.views.list",
	"container.clusters.get",
	"container.clusters.list",
	"container.clusters.listEffectiveTags",
	"containeranalysis.occurrences.list",
	"dataflow.jobs.get",
	"dataflow.jobs.list",
	"dataplex.assets.list",
	"dataplex.lakes.list",
	"dataplex.zones.list",
	"dataproc.autoscalingPolicies.list",
	"dataproc.clusters.get",
	"dataproc.clusters.getIamPolicy",
	"dataproc.clusters.list",
	"dataproc.jobs.list",
	"datastore.backupSchedules.list",
	"datastore.databases.list",
	// Renamed from datastore.indexes.list; only the schemas spelling is in a
	// predefined role or in the Firestore IAM documentation now.
	"datastore.schemas.list",
	"datastream.connectionProfiles.get",
	"datastream.connectionProfiles.list",
	"datastream.privateConnections.get",
	"datastream.privateConnections.list",
	"datastream.routes.list",
	"datastream.streams.list",
	"dialogflow.agents.get",
	"dialogflow.agents.list",
	"dialogflow.deployments.list",
	"dialogflow.environments.list",
	"dialogflow.experiments.list",
	"dialogflow.flows.list",
	"dialogflow.generators.list",
	"dialogflow.playbooks.list",
	"dialogflow.securitySettings.list",
	"dialogflow.tools.list",
	"dialogflow.versions.list",
	"dialogflow.webhooks.list",
	"discoveryengine.aclConfigs.get",
	"discoveryengine.assistants.list",
	"discoveryengine.cmekConfigs.list",
	"discoveryengine.collections.getIamPolicy",
	"discoveryengine.controls.list",
	"discoveryengine.dataConnectors.get",
	"discoveryengine.dataStores.get",
	"discoveryengine.dataStores.getIamPolicy",
	"discoveryengine.dataStores.list",
	"discoveryengine.dataStores.listCustomModels",
	"discoveryengine.engines.get",
	"discoveryengine.engines.getIamPolicy",
	"discoveryengine.engines.list",
	"discoveryengine.identityMappingStores.get",
	"discoveryengine.identityMappingStores.list",
	"discoveryengine.licenseConfigs.list",
	"discoveryengine.servingConfigs.list",
	"discoveryengine.sitemaps.fetch",
	"discoveryengine.targetSites.list",
	"discoveryengine.userStores.get",
	"discoveryengine.userStores.listUserLicenses",
	"discoveryengine.widgetConfigs.get",
	"dlp.columnDataProfiles.list",
	"dlp.connections.list",
	// Validated against Google's own documentation for
	// projects.locations.contentPolicies.list rather than against the live IAM
	// API, which no one has run this against yet. The generic derivation happens
	// to produce the documented name, so no override is needed.
	"dlp.contentPolicies.get",
	"dlp.contentPolicies.list",
	"dlp.deidentifyTemplates.get",
	"dlp.deidentifyTemplates.list",
	"dlp.fileStoreProfiles.list",
	"dlp.inspectTemplates.get",
	"dlp.inspectTemplates.list",
	"dlp.jobTriggers.list",
	"dlp.jobs.list",
	"dlp.projectDataProfiles.list",
	"dlp.storedInfoTypes.list",
	"dlp.tableDataProfiles.list",
	"dns.dnsKeys.list",
	"dns.managedZones.get",
	"dns.managedZones.getIamPolicy",
	"dns.managedZones.list",
	"dns.policies.list",
	"dns.resourceRecordSets.list",
	"dns.responsePolicies.list",
	"documentai.processorVersions.get",
	"documentai.processorVersions.list",
	"documentai.processors.list",
	// Real and required (Cloud Domains), but customRolesSupportLevel is
	// NOT_SUPPORTED: GCP grants it only via a predefined role (roles/domains.viewer),
	// never a custom role. It is therefore absent from list-testable-permissions and
	// rejected by `gcloud iam roles create` — that is expected, not a bug. Keep it.
	"domains.registrations.list",
	"essentialcontacts.contacts.list",
	"eventarc.channels.list",
	"eventarc.triggers.list",
	"file.instances.list",
	"firebaserules.releases.list",
	"firebaserules.rulesets.get",
	"firebaserules.rulesets.list",
	"gkebackup.backupPlans.list",
	"gkebackup.restorePlans.list",
	"iam.denypolicies.list",
	"iam.policybindings.list",
	"iam.principalaccessboundarypolicies.list",
	"iam.roles.list",
	"iam.serviceAccountKeys.list",
	"iam.serviceAccounts.getIamPolicy",
	"iam.serviceAccounts.list",
	// Google's primary names; the dotted spellings are aliases.
	"iam.googleapis.com/workloadIdentityPoolProviders.list",
	"iam.googleapis.com/workloadIdentityPools.list",
	"iap.projects.getSettings",
	"iap.tunnelDestGroups.list",
	"iap.web.getIamPolicy",
	"iap.web.getSettings",
	"iap.webServices.getIamPolicy",
	"iap.webTypes.getIamPolicy",
	"ids.endpoints.list",
	"logging.buckets.list",
	"logging.exclusions.list",
	"logging.logMetrics.list",
	"logging.settings.get",
	"logging.sinks.list",
	"logging.views.list",
	"memcache.instances.get",
	"memcache.instances.list",
	"memorystore.backupCollections.get",
	"memorystore.backupCollections.list",
	"memorystore.backups.list",
	"memorystore.instances.get",
	"memorystore.instances.list",
	"memorystore.locations.get",
	"modelarmor.floorSettings.get",
	"modelarmor.locations.list",
	"modelarmor.templates.get",
	"modelarmor.templates.list",
	"monitoring.alertPolicies.list",
	"monitoring.dashboards.list",
	"monitoring.groups.list",
	"monitoring.notificationChannels.list",
	"monitoring.services.list",
	"monitoring.slos.list",
	"monitoring.uptimeCheckConfigs.list",
	"networkconnectivity.hubs.list",
	"networkconnectivity.spokes.list",
	"networkmanagement.connectivitytests.list",
	"networksecurity.addressGroups.list",
	"networksecurity.authorizationPolicies.list",
	"networksecurity.clientTlsPolicies.list",
	"networksecurity.firewallEndpointAssociations.list",
	"networksecurity.firewallEndpoints.get",
	"networksecurity.firewallEndpoints.list",
	"networksecurity.gatewaySecurityPolicies.list",
	"networksecurity.gatewaySecurityPolicyRules.list",
	"networksecurity.locations.list",
	"networksecurity.securityProfileGroups.list",
	"networksecurity.securityProfiles.list",
	"networksecurity.serverTlsPolicies.list",
	"networksecurity.tlsInspectionPolicies.list",
	"networksecurity.urlLists.list",
	"notebooks.instances.get",
	"notebooks.instances.getIamPolicy",
	"notebooks.instances.list",
	"orgpolicy.constraints.list",
	"orgpolicy.policies.list",
	"orgpolicy.policy.get",
	"osconfig.inventories.get",
	"osconfig.osPolicyAssignments.list",
	"osconfig.patchDeployments.list",
	"osconfig.vulnerabilityReports.get",
	"policyanalyzer.serviceAccountLastAuthenticationActivities.query",
	"privateca.caPools.getIamPolicy",
	"privateca.caPools.list",
	"privateca.certificateAuthorities.list",
	"privateca.certificateRevocationLists.list",
	"privateca.certificateTemplates.list",
	"privateca.certificates.list",
	"pubsub.schemas.get",
	"privilegedaccessmanager.entitlements.list",
	"privilegedaccessmanager.grants.list",
	"pubsub.schemas.list",
	"pubsub.snapshots.list",
	"pubsub.subscriptions.get",
	"pubsub.subscriptions.getIamPolicy",
	"pubsub.subscriptions.list",
	"pubsub.topics.get",
	"pubsub.topics.getIamPolicy",
	"pubsub.topics.list",
	"redis.backups.list",
	"redis.clusters.get",
	"redis.clusters.list",
	"redis.instances.list",
	"redis.locations.get",
	"resourcemanager.projects.get",
	"resourcemanager.projects.getIamPolicy",
	"resourcemanager.hierarchyNodes.listTagBindings",
	"resourcemanager.tagKeys.get",
	"resourcemanager.tagKeys.getIamPolicy",
	"resourcemanager.tagKeys.list",
	"resourcemanager.tagValues.get",
	"resourcemanager.tagValues.getIamPolicy",
	"resourcemanager.tagValues.list",
	"run.jobs.getIamPolicy",
	"run.jobs.list",
	"run.operations.list",
	"run.services.getIamPolicy",
	"run.services.list",
	"run.services.listEffectiveTags",
	"secretmanager.backups.list",
	"secretmanager.locations.list",
	"secretmanager.secrets.getIamPolicy",
	"secretmanager.secrets.list",
	"secretmanager.secrets.listEffectiveTags",
	"secretmanager.versions.list",
	"securitycenter.effectivesecurityhealthanalyticscustommodules.list",
	"securitycentermanagement.effectiveEventThreatDetectionCustomModules.list",
	"serviceusage.services.get",
	"serviceusage.services.list",
	"source.repos.list",
	"spanner.backupSchedules.list",
	"spanner.backups.list",
	"spanner.databaseRoles.list",
	"spanner.databases.getDdl",
	"spanner.databases.getIamPolicy",
	"spanner.databases.list",
	"spanner.instanceConfigs.list",
	"spanner.instancePartitions.list",
	"spanner.instances.getIamPolicy",
	"spanner.instances.list",
	"speech.config.get",
	"speech.customClasses.list",
	"speech.locations.list",
	"speech.phraseSets.list",
	"speech.recognizers.list",
	"storage.buckets.get",
	"storage.buckets.getIamPolicy",
	"storage.buckets.list",
	"storage.buckets.listEffectiveTags",
	"storage.hmacKeys.list",
	"tpu.acceleratortypes.list",
	"tpu.locations.list",
	"tpu.nodes.list",
	"tpu.runtimeversions.list",
	"workflows.workflows.list",
}

// validatedGCPOrgLevelPermissions is the same for the manifest's
// org_level_permissions: permissions that are granted on an organization, not
// a project, because the resource they read lives there (folders, the
// organization itself, custom org-policy constraints, workforce identity
// pools, Assured Workloads). Every entry was confirmed present at organization
// scope and absent or not applicable at project scope with
// queryTestablePermissions (2026-10-07; assuredworkloads on 2026-10-27).
var validatedGCPOrgLevelPermissions = []string{
	"assuredworkloads.violations.list",
	"assuredworkloads.workload.list",
	"iam.googleapis.com/workforcePoolProviders.list",
	"iam.googleapis.com/workforcePools.list",
	"orgpolicy.customConstraints.list",
	"resourcemanager.boundaries.list",
	"resourcemanager.folders.get",
	"resourcemanager.folders.getIamPolicy",
	"resourcemanager.folders.list",
	"resourcemanager.organizations.get",
	"resourcemanager.organizations.getIamPolicy",
	"resourcemanager.projects.list",
}

type permissionManifest struct {
	Permissions         []string `json:"permissions"`
	OrgLevelPermissions []string `json:"org_level_permissions"`
}

func readGCPManifest(t *testing.T) permissionManifest {
	t.Helper()
	data, err := os.ReadFile("gcp.permissions.json")
	require.NoError(t, err, "failed to read gcp.permissions.json")
	var manifest permissionManifest
	require.NoError(t, json.Unmarshal(data, &manifest), "failed to parse gcp.permissions.json")
	return manifest
}

// assertPermissionsMatch compares one manifest list with its validated list
// and names every entry on only one side.
func assertPermissionsMatch(t *testing.T, list string, manifestPerms, validated []string) {
	t.Helper()
	actual := make([]string, len(manifestPerms))
	copy(actual, manifestPerms)
	sort.Strings(actual)

	expected := make([]string, len(validated))
	copy(expected, validated)
	sort.Strings(expected)

	actualSet := map[string]bool{}
	for _, p := range actual {
		actualSet[p] = true
	}
	expectedSet := map[string]bool{}
	for _, p := range expected {
		expectedSet[p] = true
	}

	var unexpected, missing []string
	for _, p := range actual {
		if !expectedSet[p] {
			unexpected = append(unexpected, p)
		}
	}
	for _, p := range expected {
		if !actualSet[p] {
			missing = append(missing, p)
		}
	}

	if len(unexpected) > 0 {
		t.Errorf("unexpected %s in manifest (not in validated list):\n", list)
		for _, p := range unexpected {
			t.Errorf("  - %s", p)
		}
	}
	if len(missing) > 0 {
		t.Errorf("missing %s from manifest (expected but not found):\n", list)
		for _, p := range missing {
			t.Errorf("  - %s", p)
		}
	}

	assert.Equal(t, expected, actual, "%s in gcp.permissions.json must exactly match the validated list", list)
}

func TestGCPPermissionsMatchValidatedList(t *testing.T) {
	assertPermissionsMatch(t, "permissions", readGCPManifest(t).Permissions, validatedGCPPermissions)
}

func TestGCPOrgLevelPermissionsMatchValidatedList(t *testing.T) {
	assertPermissionsMatch(t, "org_level_permissions", readGCPManifest(t).OrgLevelPermissions, validatedGCPOrgLevelPermissions)
}
