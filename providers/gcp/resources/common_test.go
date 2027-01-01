// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"cloud.google.com/go/aiplatform/apiv1/aiplatformpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestBoolValueToPtr(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		result := boolValueToPtr(nil)
		assert.Nil(t, result)
	})

	t.Run("true value", func(t *testing.T) {
		result := boolValueToPtr(wrapperspb.Bool(true))
		require.NotNil(t, result)
		assert.True(t, *result)
	})

	t.Run("false value", func(t *testing.T) {
		result := boolValueToPtr(wrapperspb.Bool(false))
		require.NotNil(t, result)
		assert.False(t, *result)
	})
}

func TestRegionNameFromRegionUrl(t *testing.T) {
	assert.Equal(t, "us-central1", RegionNameFromRegionUrl("https://www.googleapis.com/compute/v1/projects/my-project/regions/us-central1"))
	assert.Equal(t, "europe-west1", RegionNameFromRegionUrl("europe-west1"))
	assert.Equal(t, "", RegionNameFromRegionUrl(""))
}

func TestParseSubnetworkURL(t *testing.T) {
	t.Run("www.googleapis.com host", func(t *testing.T) {
		project, region, name, ok := parseSubnetworkURL("https://www.googleapis.com/compute/v1/projects/my-project/regions/us-central1/subnetworks/subnet-1")
		require.True(t, ok)
		assert.Equal(t, "my-project", project)
		assert.Equal(t, "us-central1", region)
		assert.Equal(t, "subnet-1", name)
	})
	t.Run("compute.googleapis.com host", func(t *testing.T) {
		project, region, name, ok := parseSubnetworkURL("https://compute.googleapis.com/compute/v1/projects/my-project/regions/europe-west1/subnetworks/subnet-2")
		require.True(t, ok)
		assert.Equal(t, "my-project", project)
		assert.Equal(t, "europe-west1", region)
		assert.Equal(t, "subnet-2", name)
	})
	t.Run("empty url", func(t *testing.T) {
		_, _, _, ok := parseSubnetworkURL("")
		assert.False(t, ok)
	})
	t.Run("malformed / too short does not panic", func(t *testing.T) {
		_, _, _, ok := parseSubnetworkURL("https://www.googleapis.com/compute/v1/projects/my-project")
		assert.False(t, ok)
	})
	t.Run("wrong resource kind", func(t *testing.T) {
		_, _, _, ok := parseSubnetworkURL("https://www.googleapis.com/compute/v1/projects/my-project/regions/us-central1/disks/disk-1")
		assert.False(t, ok)
	})
}

func TestGetDiskIdByUrl(t *testing.T) {
	okCases := []struct {
		url                   string
		project, region, name string
	}{
		{
			"https://www.googleapis.com/compute/v1/projects/p1/zones/us-central1-a/disks/disk-1",
			"p1", "us-central1-a", "disk-1",
		},
		{
			"https://compute.googleapis.com/compute/v1/projects/p2/regions/us-east1/disks/rdisk",
			"p2", "us-east1", "rdisk",
		},
	}
	for _, c := range okCases {
		id, err := getDiskIdByUrl(c.url)
		require.NoError(t, err)
		assert.Equal(t, c.project, id.Project)
		assert.Equal(t, c.region, id.Region)
		assert.Equal(t, c.name, id.Name)
	}

	// Malformed URLs must return an error, not panic on an out-of-range index.
	for _, u := range []string{"", "not-a-url", "https://www.googleapis.com/compute/v1/projects/p1"} {
		_, err := getDiskIdByUrl(u)
		assert.Error(t, err, "getDiskIdByUrl(%q) should error", u)
	}
}

func TestProjectFromResourceName(t *testing.T) {
	cases := map[string]string{
		"projects/my-proj/topics/t1":              "my-proj",
		"projects/p2/locations/us/backupVaults/v": "p2",
		"projects/only-project":                   "only-project",
		"organizations/123/folders/456":           "",
		"no-projects-segment/here":                "",
		"":                                        "",
	}
	for in, want := range cases {
		assert.Equal(t, want, projectFromResourceName(in), "projectFromResourceName(%q)", in)
	}
}

// envNamesAndValues returns the name and (possibly absent) value of every
// entry in a dict's env list.
func envNamesAndValues(t *testing.T, env any) map[string]any {
	t.Helper()
	list, ok := env.([]any)
	require.True(t, ok, "env is not a list: %#v", env)
	res := map[string]any{}
	for _, e := range list {
		m := e.(map[string]any)
		res[m["name"].(string)] = m["value"]
	}
	return res
}

func secretEnv() []*aiplatformpb.EnvVar {
	return []*aiplatformpb.EnvVar{
		{Name: "API_TOKEN", Value: "s3cr3t"},
		{Name: "MODE", Value: "prod"},
	}
}

func TestProtoToDictRedactsReasoningEngineSpec(t *testing.T) {
	// Synthetic: a source-code deployment with an inline archive, plain env
	// vars, a secret-backed env var and image build args.
	spec := &aiplatformpb.ReasoningEngineSpec{
		DeploymentSpec: &aiplatformpb.ReasoningEngineSpec_DeploymentSpec{
			Env: secretEnv(),
			SecretEnv: []*aiplatformpb.SecretEnvVar{{
				Name:      "DB_PASSWORD",
				SecretRef: &aiplatformpb.SecretRef{Secret: "db-password", Version: "3"},
			}},
		},
		DeploymentSource: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_{
			SourceCodeSpec: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec{
				Source: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_InlineSource_{
					InlineSource: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_InlineSource{
						SourceArchive: []byte("PK\x03\x04 agent source with a hardcoded key"),
					},
				},
				LanguageSpec: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_ImageSpec_{
					ImageSpec: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_ImageSpec{
						BuildArgs: map[string]string{"PIP_INDEX_TOKEN": "tok"},
					},
				},
			},
		},
	}

	d, err := protoToDict(spec)
	require.NoError(t, err)

	dep := d["deploymentSpec"].(map[string]any)
	env := envNamesAndValues(t, dep["env"])
	assert.Contains(t, env, "API_TOKEN")
	assert.Contains(t, env, "MODE")
	assert.Nil(t, env["API_TOKEN"])
	assert.Nil(t, env["MODE"])

	// The secret reference names a Secret Manager secret, not its value.
	secretEnv := dep["secretEnv"].([]any)[0].(map[string]any)
	assert.Equal(t, "db-password", secretEnv["secretRef"].(map[string]any)["secret"])

	src := d["sourceCodeSpec"].(map[string]any)
	assert.NotContains(t, src["inlineSource"], "sourceArchive")
	assert.Equal(t, map[string]any{"PIP_INDEX_TOKEN": ""}, src["imageSpec"].(map[string]any)["buildArgs"])

	// The caller's message is untouched.
	assert.Equal(t, "s3cr3t", spec.DeploymentSpec.Env[0].Value)
	assert.NotEmpty(t, spec.GetSourceCodeSpec().GetInlineSource().GetSourceArchive())
	assert.Equal(t, "tok", spec.GetSourceCodeSpec().GetImageSpec().GetBuildArgs()["PIP_INDEX_TOKEN"])
}

func TestProtoToDictRedactsCustomJobEnv(t *testing.T) {
	// Synthetic: a custom job with a container worker pool and a Python
	// package worker pool, each with env vars.
	spec := &aiplatformpb.CustomJobSpec{
		WorkerPoolSpecs: []*aiplatformpb.WorkerPoolSpec{
			{Task: &aiplatformpb.WorkerPoolSpec_ContainerSpec{ContainerSpec: &aiplatformpb.ContainerSpec{
				ImageUri: "gcr.io/p/trainer", Env: secretEnv(),
			}}},
			{Task: &aiplatformpb.WorkerPoolSpec_PythonPackageSpec{PythonPackageSpec: &aiplatformpb.PythonPackageSpec{
				PythonModule: "trainer.task", Env: secretEnv(),
			}}},
		},
	}

	d, err := protoToDict(spec)
	require.NoError(t, err)
	pools := d["workerPoolSpecs"].([]any)

	container := pools[0].(map[string]any)["containerSpec"].(map[string]any)
	assert.Equal(t, "gcr.io/p/trainer", container["imageUri"])
	assert.Equal(t, map[string]any{"API_TOKEN": nil, "MODE": nil}, envNamesAndValues(t, container["env"]))

	python := pools[1].(map[string]any)["pythonPackageSpec"].(map[string]any)
	assert.Equal(t, map[string]any{"API_TOKEN": nil, "MODE": nil}, envNamesAndValues(t, python["env"]))
}

func TestProtoToDictRedactsHyperparameterTuningTrialJobEnv(t *testing.T) {
	// Synthetic: the trial job spec of a hyperparameter tuning job.
	job := &aiplatformpb.HyperparameterTuningJob{
		TrialJobSpec: &aiplatformpb.CustomJobSpec{
			WorkerPoolSpecs: []*aiplatformpb.WorkerPoolSpec{
				{Task: &aiplatformpb.WorkerPoolSpec_ContainerSpec{ContainerSpec: &aiplatformpb.ContainerSpec{Env: secretEnv()}}},
			},
		},
	}

	d, err := protoToDict(job.TrialJobSpec)
	require.NoError(t, err)
	container := d["workerPoolSpecs"].([]any)[0].(map[string]any)["containerSpec"].(map[string]any)
	assert.Equal(t, map[string]any{"API_TOKEN": nil, "MODE": nil}, envNamesAndValues(t, container["env"]))
}

func TestProtoToDictRedactsModelContainerEnv(t *testing.T) {
	// Synthetic: a model serving container with env vars.
	spec := &aiplatformpb.ModelContainerSpec{ImageUri: "gcr.io/p/serve", Env: secretEnv()}

	d, err := protoToDict(spec)
	require.NoError(t, err)
	assert.Equal(t, "gcr.io/p/serve", d["imageUri"])
	assert.Equal(t, map[string]any{"API_TOKEN": nil, "MODE": nil}, envNamesAndValues(t, d["env"]))
}

func TestProtoToDictRedactsNotebookSoftwareConfigEnv(t *testing.T) {
	// Synthetic: a Colab Enterprise runtime's software config.
	cfg := &aiplatformpb.NotebookSoftwareConfig{Env: secretEnv()}

	d, err := protoToDict(cfg)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"API_TOKEN": nil, "MODE": nil}, envNamesAndValues(t, d["env"]))
}

func TestRedactSecretFieldsLeavesCleanMessagesAlone(t *testing.T) {
	// Synthetic: nothing to redact, so no clone is made.
	msg := &aiplatformpb.EncryptionSpec{KmsKeyName: "projects/p/locations/l/keyRings/r/cryptoKeys/k"}
	assert.Same(t, msg, redactSecretFields(msg))

	// Synthetic: an env var without a value needs nothing removed either.
	empty := &aiplatformpb.ModelContainerSpec{Env: []*aiplatformpb.EnvVar{{Name: "ONLY_NAME"}}}
	assert.Same(t, empty, redactSecretFields(empty))
}

// numberOf returns a project number lookup that always answers number and
// counts how often it was asked.
func numberOf(number string, calls *int) func() string {
	return func() string {
		if calls != nil {
			*calls++
		}
		return number
	}
}

func TestProjectOfResourceName(t *testing.T) {
	tests := []struct {
		name, kind, def, number, want string
	}{
		// Synthetic: CA pool and worker pool names as the APIs return them.
		{"projects/p1/locations/us-central1/caPools/pool", "caPools", "p0", "123456789", "p1"},
		{"projects/p1/locations/us-central1/workerPools/wp", "workerPools", "", "", "p1"},
		// Synthetic: the referencing project's own number is listed under its ID.
		{"projects/123456789/locations/us-central1/workerPools/wp", "workerPools", "p0", "123456789", "p0"},
		// Synthetic: another project's number cannot be listed, and neither can
		// a number when the referencing project's number is unknown.
		{"projects/987654321/locations/us-central1/workerPools/wp", "workerPools", "p0", "123456789", ""},
		{"projects/123456789/locations/us-central1/workerPools/wp", "workerPools", "p0", "", ""},
		{"projects/123456789/locations/us-central1/workerPools/wp", "workerPools", "", "123456789", ""},
		// Synthetic: wrong kind, extra segments, empty value.
		{"projects/p1/locations/us-central1/caPools/pool", "workerPools", "p0", "123456789", ""},
		{"projects/p1/locations/us-central1/caPools/pool/certificateAuthorities/ca", "caPools", "p0", "123456789", ""},
		{"", "caPools", "p0", "123456789", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, projectOfResourceName(tt.name, tt.kind, tt.def, numberOf(tt.number, nil)), tt.name)
	}

	// Synthetic: a name carrying a project ID never asks for the number.
	calls := 0
	projectOfResourceName("projects/p1/locations/l/caPools/a", "caPools", "p0", numberOf("1", &calls))
	assert.Equal(t, 0, calls)
}

func TestSameLocationScopedName(t *testing.T) {
	num := numberOf("123456789012", nil)
	// Synthetic: identical names.
	assert.True(t, sameLocationScopedName("projects/p1/locations/l/caPools/a", "projects/p1/locations/l/caPools/a", "p1", num))
	// Measured: live Cloud Run function and Cloud Build worker pool, 2026-11-23
	// (identifiers replaced). The function's buildConfig names the pool under
	// the project ID, ListWorkerPools returns it under the project number.
	assert.True(t, sameLocationScopedName(
		"projects/123456789012/locations/us-central1/workerPools/wp",
		"projects/p1/locations/us-central1/workerPools/wp", "p1", num))
	// Synthetic: another project's number with the same location, kind and
	// name is a different resource.
	assert.False(t, sameLocationScopedName(
		"projects/987654321098/locations/us-central1/workerPools/wp",
		"projects/p1/locations/us-central1/workerPools/wp", "p1", num))
	// Synthetic: the scanned project's number does not stand for another
	// project's ID.
	assert.False(t, sameLocationScopedName(
		"projects/123456789012/locations/us-central1/workerPools/wp",
		"projects/p2/locations/us-central1/workerPools/wp", "p1", num))
	// Synthetic: an unknown number matches nothing but itself.
	assert.False(t, sameLocationScopedName(
		"projects/123456789012/locations/us-central1/workerPools/wp",
		"projects/p1/locations/us-central1/workerPools/wp", "p1", numberOf("", nil)))
	// Synthetic: two different project IDs never match.
	assert.False(t, sameLocationScopedName("projects/p2/locations/l/caPools/a", "projects/p1/locations/l/caPools/a", "p1", num))
	// Synthetic: location, kind, or name differ.
	assert.False(t, sameLocationScopedName("projects/123456789012/locations/l2/caPools/a", "projects/p1/locations/l/caPools/a", "p1", num))
	assert.False(t, sameLocationScopedName("projects/123456789012/locations/l/workerPools/a", "projects/p1/locations/l/caPools/a", "p1", num))
	assert.False(t, sameLocationScopedName("projects/123456789012/locations/l/caPools/b", "projects/p1/locations/l/caPools/a", "p1", num))
	// Synthetic: empty names never match.
	assert.False(t, sameLocationScopedName("", "", "p1", num))
}

func TestJoinPem(t *testing.T) {
	leaf := "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----"
	chain := "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n"
	// Synthetic: a leaf without a trailing newline followed by a chain entry;
	// the blocks must stay separated by a line break.
	assert.Equal(t, leaf+"\n"+chain, joinPem(leaf, "", "  \n", chain))
	// Synthetic: nothing to parse (a managed certificate not yet provisioned).
	assert.Equal(t, "", joinPem())
	assert.Equal(t, "", joinPem("", "\n"))
}

func TestLocationScopedRefName(t *testing.T) {
	// Measured: target HTTPS proxy references, 2026-12-03 (gcloud compute
	// target-https-proxies describe).
	assert.Equal(t, "projects/p/locations/global/certificateMaps/mqlv-map",
		locationScopedRefName("https://certificatemanager.googleapis.com/v1/projects/p/locations/global/certificateMaps/mqlv-map"))
	assert.Equal(t, "projects/p/locations/global/serverTlsPolicies/mqlv-stp",
		locationScopedRefName("//networksecurity.googleapis.com/projects/p/locations/global/serverTlsPolicies/mqlv-stp"))
	// Synthetic: a bare resource name passes through, anything else is empty.
	assert.Equal(t, "projects/p/locations/l/x/y", locationScopedRefName("projects/p/locations/l/x/y"))
	assert.Equal(t, "", locationScopedRefName(""))
	assert.Equal(t, "", locationScopedRefName("mqlv-map"))
}

func TestResolveLocationScopedRef(t *testing.T) {
	items := []any{
		"projects/p1/locations/global/serverTlsPolicies/a",
		"projects/p1/locations/global/serverTlsPolicies/b",
	}
	var listed []string
	list := func(projectId string) ([]any, error) {
		listed = append(listed, projectId)
		return items, nil
	}
	nameOf := func(item any) string { return item.(string) }
	num := numberOf("123", nil)

	// Measured shape: the URL form a target HTTPS proxy reports.
	got, err := resolveLocationScopedRef("//networksecurity.googleapis.com/projects/p1/locations/global/serverTlsPolicies/b", "serverTlsPolicies", "p1", num, list, nameOf)
	require.NoError(t, err)
	assert.Equal(t, items[1], got)
	assert.Equal(t, []string{"p1"}, listed)

	// Synthetic: a reference by the scanned project's own number lists that
	// project and matches the item named by project ID.
	listed = nil
	got, err = resolveLocationScopedRef("projects/123/locations/global/serverTlsPolicies/a", "serverTlsPolicies", "p1", num, list, nameOf)
	require.NoError(t, err)
	assert.Equal(t, items[0], got)
	assert.Equal(t, []string{"p1"}, listed)

	// Synthetic: another project's number naming the same location, kind and
	// name is not the scanned project's policy; nothing is listed.
	listed = nil
	got, err = resolveLocationScopedRef("projects/999/locations/global/serverTlsPolicies/a", "serverTlsPolicies", "p1", num, list, nameOf)
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Empty(t, listed)

	// Synthetic: another project's ID lists that project, and the scanned
	// project's same-named policy does not match it.
	got, err = resolveLocationScopedRef("projects/p2/locations/global/serverTlsPolicies/a", "serverTlsPolicies", "p1", num, list, nameOf)
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Equal(t, []string{"p2"}, listed)

	// Synthetic: a name the list does not hold, a different kind, and an empty
	// reference resolve to nil; the last two list nothing.
	listed = nil
	got, err = resolveLocationScopedRef("projects/p1/locations/global/serverTlsPolicies/c", "serverTlsPolicies", "p1", num, list, nameOf)
	require.NoError(t, err)
	assert.Nil(t, got)
	got, err = resolveLocationScopedRef("projects/p1/locations/global/clientTlsPolicies/a", "serverTlsPolicies", "p1", num, list, nameOf)
	require.NoError(t, err)
	assert.Nil(t, got)
	got, err = resolveLocationScopedRef("", "serverTlsPolicies", "p1", num, list, nameOf)
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Equal(t, []string{"p1"}, listed)

	// Synthetic: a list error is returned, not folded into nil.
	_, err = resolveLocationScopedRef("projects/p1/locations/global/serverTlsPolicies/a", "serverTlsPolicies", "p1", num,
		func(string) ([]any, error) { return nil, assert.AnError }, nameOf)
	assert.ErrorIs(t, err, assert.AnError)
}

func TestCheckEndpointLocation(t *testing.T) {
	// Synthetic: a region, multi-regions and a dual-region, as GCP names them.
	for _, l := range []string{"us-central1", "northamerica-northeast2", "us", "eu", "asia", "asia1"} {
		assert.NoError(t, checkEndpointLocation("test", l), l)
	}
	// Synthetic: values that would change the endpoint host, and malformed ones.
	for _, l := range []string{"", "evil.com/x", "evil.com", "us.attacker", "us-central1:8443", "us-central1@x", "us-central1/", "US-CENTRAL1", "Us", "-", "us-", "-us", "us--central1", "us central1", "us-central1\n"} {
		assert.Error(t, checkEndpointLocation("test", l), l)
	}
}

func TestResourceNameForInit(t *testing.T) {
	const resource = "gcp.project.vertexaiService.notebookRuntime"
	// The runtime has no GCP connection, so the asset-identifier path finds
	// no asset; every case that passes must take the "name" argument.
	runtime := &plugin.Runtime{}

	t.Run("name argument is used as is", func(t *testing.T) {
		// Synthetic: shape of a Vertex AI notebook runtime name.
		name := "projects/my-project/locations/us-central1/notebookRuntimes/1234567890"
		got, err := resourceNameForInit(runtime, map[string]*llx.RawData{"name": llx.StringData(name)}, resource, "notebookRuntimes")
		require.NoError(t, err)
		assert.Equal(t, name, got)
	})

	t.Run("empty name is refused", func(t *testing.T) {
		_, err := resourceNameForInit(runtime, map[string]*llx.RawData{"name": llx.StringData("")}, resource, "notebookRuntimes")
		assert.Error(t, err)
	})

	t.Run("non-string name is refused", func(t *testing.T) {
		_, err := resourceNameForInit(runtime, map[string]*llx.RawData{"name": llx.IntData(7)}, resource, "notebookRuntimes")
		assert.Error(t, err)
	})

	t.Run("other arguments without a name are refused", func(t *testing.T) {
		_, err := resourceNameForInit(runtime, map[string]*llx.RawData{"displayName": llx.StringData("rt")}, resource, "notebookRuntimes")
		assert.Error(t, err)
	})

	t.Run("no arguments and no discovered asset is refused", func(t *testing.T) {
		_, err := resourceNameForInit(runtime, map[string]*llx.RawData{}, resource, "notebookRuntimes")
		assert.Error(t, err)
	})
}

// testCertificateDER returns a freshly generated self-signed ECDSA P-256
// certificate with the given common name, DER-encoded.
func testCertificateDER(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func TestPemFromDer(t *testing.T) {
	// Synthetic: a generated certificate; no target showed this.
	der := testCertificateDER(t, "der")
	block, rest := pem.Decode([]byte(pemFromDer(der)))
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)
	assert.Equal(t, der, block.Bytes)
	assert.Empty(t, rest)

	assert.Equal(t, "", pemFromDer(nil))
}

func TestPemFromBase64Der(t *testing.T) {
	// Synthetic: XML signature KeyInfo wraps the base64 value over several
	// lines; no target showed this.
	der := testCertificateDER(t, "b64")
	enc := base64.StdEncoding.EncodeToString(der)
	wrapped := "\n  " + enc[:40] + "\n  " + enc[40:] + "\n"
	got, err := pemFromBase64Der(wrapped)
	require.NoError(t, err)
	assert.Equal(t, pemFromDer(der), got)

	got, err = pemFromBase64Der("  \n ")
	require.NoError(t, err)
	assert.Equal(t, "", got)

	_, err = pemFromBase64Der("not*base64")
	assert.Error(t, err)
}

func TestSamlSigningCertificatePems(t *testing.T) {
	b64 := func(cn string) string { return base64.StdEncoding.EncodeToString(testCertificateDER(t, cn)) }
	signing, both, encryption, sp := b64("signing"), b64("both"), b64("encryption"), b64("sp")

	// Synthetic: the SAML 2.0 metadata layout with prefixed namespaces, one key
	// descriptor per use, a repeated signing key, a value that is not base64,
	// and an SP descriptor whose key must not be read; no target showed this.
	metadata := `<?xml version="1.0"?>
<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
 <md:EntityDescriptor entityID="https://idp.example.com">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
   <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + signing + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
   <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + encryption + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
   <md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + both + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
   <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + signing + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
   <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%%%</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
   <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
  </md:IDPSSODescriptor>
 </md:EntityDescriptor>
 <md:EntityDescriptor entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
   <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + sp + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:SPSSODescriptor>
 </md:EntityDescriptor>
</md:EntitiesDescriptor>`

	pems, skipped, err := samlSigningCertificatePems(metadata)
	require.NoError(t, err)
	assert.Equal(t, 1, skipped)
	wantSigning, err := pemFromBase64Der(signing)
	require.NoError(t, err)
	wantBoth, err := pemFromBase64Der(both)
	require.NoError(t, err)
	assert.Equal(t, []string{wantSigning, wantBoth}, pems)

	// Synthetic: unprefixed default namespace.
	pems, skipped, err = samlSigningCertificatePems(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` + signing + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor></IDPSSODescriptor></EntityDescriptor>`)
	require.NoError(t, err)
	assert.Equal(t, 0, skipped)
	assert.Equal(t, []string{wantSigning}, pems)

	// Synthetic: absent metadata is an empty list, not an error.
	pems, skipped, err = samlSigningCertificatePems("")
	require.NoError(t, err)
	assert.Empty(t, pems)
	assert.Equal(t, 0, skipped)

	// Synthetic: truncated XML.
	_, _, err = samlSigningCertificatePems(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:IDPSSODescriptor>`)
	assert.Error(t, err)
}

func TestLocationFromResourceName(t *testing.T) {
	// Synthetic: resource name shapes from the API references; no target showed these.
	cases := map[string]string{
		"projects/p/locations/us-central1/instances/i":                            "us-central1",
		"projects/123/locations/us-central1-a/instances/nb":                       "us-central1-a",
		"projects/p/locations/global/collections/default_collection/dataStores/d": "global",
		"projects/p/global/networks/default":                                      "",
		"projects/p/locations":                                                    "",
		"":                                                                        "",
	}
	for in, want := range cases {
		assert.Equal(t, want, locationFromResourceName(in), "locationFromResourceName(%q)", in)
	}
}

func TestUrlHostScheme(t *testing.T) {
	// Synthetic: credentials, port, path and query are dropped, host and
	// scheme lower-cased.
	host, scheme := urlHostScheme("HTTPS://user:token@MCP.Example.com:8443/mcp?key=secret")
	assert.Equal(t, "mcp.example.com", host)
	assert.Equal(t, "https", scheme)
	// Synthetic: empty and unparsable URLs give empty parts.
	host, scheme = urlHostScheme("")
	assert.Empty(t, host)
	assert.Empty(t, scheme)
	host, scheme = urlHostScheme("https://exa mple.com/%zz")
	assert.Empty(t, host)
	assert.Empty(t, scheme)
}

func TestParentFolderFromId(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	folderScopes := []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope}
	folderEnv := func(t *testing.T, status int, body string) *testEnv {
		env := setupTestEnv(t, folderScopes)
		env.Mux.HandleFunc("/v3/folders/123", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
		return env
	}
	// Synthetic: shaped like folders.get answers; ids and names invented.
	readable := `{"name":"folders/123","displayName":"my-folder","parent":"organizations/456","state":"ACTIVE"}`
	// Synthetic: the status and permission match the live 403 for an identity
	// that can read a project but not its folder; the message is shortened.
	denied := `{"error":{"code":403,"message":"Permission 'resourcemanager.folders.get' denied","status":"PERMISSION_DENIED"}}`

	t.Run("readable folder", func(t *testing.T) {
		f, err := parentFolderFromId("folders/123", folderEnv(t, http.StatusOK, readable).Runtime)
		require.NoError(t, err)
		require.NotNil(t, f)
		assert.Equal(t, "123", f.Id.Data)
		assert.Equal(t, "my-folder", f.Name.Data)
	})

	// Without structured errors an unreadable folder is null, so it does not
	// fail every other field queried with it.
	t.Run("unreadable folder", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		f, err := parentFolderFromId("folders/123", folderEnv(t, http.StatusForbidden, denied).Runtime)
		require.NoError(t, err)
		assert.Nil(t, f)
	})

	t.Run("unreadable folder with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		_, err := parentFolderFromId("folders/123", folderEnv(t, http.StatusForbidden, denied).Runtime)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("parent is not a folder", func(t *testing.T) {
		f, err := parentFolderFromId("organizations/456", nil)
		require.NoError(t, err)
		assert.Nil(t, f)
	})
}

func TestCachedByResourceName(t *testing.T) {
	const kind = ResourceGcpProjectVertexaiServiceEndpoint
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Callback: &testCallbacks{}}
	add := func(kind, id string, res plugin.Resource) plugin.Resource {
		runtime.Resources.Set(kind+"\x00"+id, res)
		return res
	}

	// Measured: Vertex AI and Discovery Engine lists name resources by project
	// number, 2026-12-24. Model Armor uses the project id.
	byNumber := add(kind, "projects/123/locations/us-central1/endpoints/1", &mqlGcpProjectVertexaiServiceEndpoint{})
	byId := add(kind, "projects/my-project/locations/us-central1/endpoints/2", &mqlGcpProjectVertexaiServiceEndpoint{})

	const wantByNumber = "projects/my-project/locations/us-central1/endpoints/1"
	assert.Nil(t, cachedByResourceName(runtime, kind, wantByNumber), "the project number is not known yet")

	add(ResourceGcpProject, "my-project", &mqlGcpProject{
		Number: plugin.TValue[string]{Data: "123", State: plugin.StateIsSet},
	})
	assert.Same(t, byNumber, cachedByResourceName(runtime, kind, wantByNumber))
	assert.Same(t, byId, cachedByResourceName(runtime, kind, "projects/my-project/locations/us-central1/endpoints/2"))
	assert.Nil(t, cachedByResourceName(runtime, kind, "projects/my-project/locations/europe-west4/endpoints/1"))
	assert.Nil(t, cachedByResourceName(runtime, kind, "projects/other/locations/us-central1/endpoints/1"))
	assert.Nil(t, cachedByResourceName(runtime, kind, ""))
}
