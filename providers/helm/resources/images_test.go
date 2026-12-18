// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"gopkg.in/yaml.v3"
)

// decodeManifest decodes a rendered YAML document the way parseK8sResources
// does, so the extractor sees the same value types as in a scan.
func decodeManifest(t *testing.T, doc string) any {
	t.Helper()
	var obj map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(doc), &obj))
	m, err := convert.JsonToDict(obj)
	require.NoError(t, err)
	return m
}

// Measured: `helm create demo` then `helm template rel ./demo --set
// image.tag=1.27.3`, Helm v4.3.3, 2026-12-10. Trimmed to the fields the
// extractor reads plus their siblings.
const measuredHelmCreateDeployment = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: rel-demo
spec:
  replicas: 1
  template:
    metadata:
      labels:
        app.kubernetes.io/name: demo
    spec:
      serviceAccountName: rel-demo
      containers:
        - name: demo
          image: "nginx:1.27.3"
          imagePullPolicy: IfNotPresent
`

// Measured: the test hook Pod from the same `helm template` run.
const measuredHelmCreateTestPod = `
apiVersion: v1
kind: Pod
metadata:
  name: "rel-demo-test-connection"
  annotations:
    "helm.sh/hook": test
spec:
  containers:
    - name: wget
      image: busybox
      command: ['wget']
      args: ['rel-demo:80']
  restartPolicy: Never
`

func TestManifestImages(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want []string
	}{
		{
			name: "measured: helm create Deployment",
			doc:  measuredHelmCreateDeployment,
			want: []string{"nginx:1.27.3"},
		},
		{
			name: "measured: helm create test hook Pod",
			doc:  measuredHelmCreateTestPod,
			want: []string{"busybox"},
		},
		{
			// Synthetic: all three container lists, in init, regular,
			// ephemeral order; no target showed ephemeral containers.
			name: "synthetic: Pod with init and ephemeral containers",
			doc: `
apiVersion: v1
kind: Pod
spec:
  containers:
    - {name: app, image: "app:2"}
  initContainers:
    - {name: init, image: "init:1"}
  ephemeralContainers:
    - {name: debug, image: "busybox:1.36"}
`,
			want: []string{"init:1", "app:2", "busybox:1.36"},
		},
		{
			// Synthetic: a sidecar repeating the main image is listed once.
			name: "synthetic: duplicate images are listed once",
			doc: `
apiVersion: apps/v1
kind: StatefulSet
spec:
  template:
    spec:
      initContainers:
        - {name: migrate, image: "db:15"}
      containers:
        - {name: db, image: "db:15"}
        - {name: exporter, image: "exporter:0.15"}
`,
			want: []string{"db:15", "exporter:0.15"},
		},
		{
			name: "synthetic: DaemonSet",
			doc: `
apiVersion: apps/v1
kind: DaemonSet
spec: {template: {spec: {containers: [{name: agent, image: "agent:3"}]}}}
`,
			want: []string{"agent:3"},
		},
		{
			name: "synthetic: ReplicaSet",
			doc: `
apiVersion: apps/v1
kind: ReplicaSet
spec: {template: {spec: {containers: [{name: web, image: "web:1"}]}}}
`,
			want: []string{"web:1"},
		},
		{
			name: "synthetic: legacy extensions/v1beta1 Deployment",
			doc: `
apiVersion: extensions/v1beta1
kind: Deployment
spec: {template: {spec: {containers: [{name: web, image: "web:old"}]}}}
`,
			want: []string{"web:old"},
		},
		{
			name: "synthetic: ReplicationController",
			doc: `
apiVersion: v1
kind: ReplicationController
spec: {template: {spec: {containers: [{name: web, image: "web:rc"}]}}}
`,
			want: []string{"web:rc"},
		},
		{
			name: "synthetic: Job",
			doc: `
apiVersion: batch/v1
kind: Job
spec: {template: {spec: {containers: [{name: run, image: "job:1"}]}}}
`,
			want: []string{"job:1"},
		},
		{
			// Synthetic: CronJob nests the pod template one level deeper.
			name: "synthetic: CronJob reads jobTemplate",
			doc: `
apiVersion: batch/v1
kind: CronJob
spec:
  schedule: "0 * * * *"
  template: {spec: {containers: [{name: wrong, image: "not-read:1"}]}}
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - {name: backup, image: "backup@sha256:0123456789abcdef"}
`,
			want: []string{"backup@sha256:0123456789abcdef"},
		},
		{
			name: "synthetic: Service has no images",
			doc: `
apiVersion: v1
kind: Service
spec: {ports: [{port: 80}]}
`,
			want: []string{},
		},
		{
			// Synthetic: a custom resource reusing a built-in kind name is
			// not read as that kind.
			name: "synthetic: custom resource named Job is ignored",
			doc: `
apiVersion: example.com/v1
kind: Job
spec: {template: {spec: {containers: [{name: x, image: "custom:1"}]}}}
`,
			want: []string{},
		},
		{
			// Synthetic: values that left fields empty or mistyped.
			name: "synthetic: empty, missing and non-string images are skipped",
			doc: `
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - {name: a, image: ""}
        - {name: b}
        - {name: c, image: 42}
        - just-a-string
        - {name: d, image: "ok:1"}
`,
			want: []string{"ok:1"},
		},
		{
			name: "synthetic: Deployment without a pod spec",
			doc: `
apiVersion: apps/v1
kind: Deployment
spec: {replicas: 1}
`,
			want: []string{},
		},
		{
			name: "synthetic: template that is not a map",
			doc: `
apiVersion: apps/v1
kind: Deployment
spec: {template: "oops"}
`,
			want: []string{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, manifestImages(decodeManifest(t, tc.doc)))
		})
	}

	t.Run("synthetic: non-map manifest", func(t *testing.T) {
		assert.Equal(t, []string{}, manifestImages(nil))
		assert.Equal(t, []string{}, manifestImages("text"))
	})
}

func TestAppendUnique(t *testing.T) {
	got := appendUnique([]any{"a:1"}, []string{"b:1", "a:1", "c:1", "b:1"})
	assert.Equal(t, []any{"a:1", "b:1", "c:1"}, got)
}
