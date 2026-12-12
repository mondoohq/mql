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
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

func newTestRuntime() *plugin.Runtime {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	return runtime
}

func TestParseK8sResources(t *testing.T) {
	t.Run("single deployment", func(t *testing.T) {
		yaml := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-app
  namespace: production
  labels:
    app: my-app
    version: "1.0"
  annotations:
    description: "Test deployment"
spec:
  replicas: 3`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/deployment.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)

		res := resources[0].(*mqlHelmResource)
		assert.Equal(t, "apps/v1", res.ApiVersion.Data)
		assert.Equal(t, "Deployment", res.Kind.Data)
		assert.Equal(t, "my-app", res.Name.Data)
		assert.Equal(t, "production", res.Namespace.Data)
		assert.Equal(t, "mychart/templates/deployment.yaml", res.cacheTemplateKey)
	})

	t.Run("multi-document YAML", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: Service
metadata:
  name: svc-a
---
apiVersion: v1
kind: Service
metadata:
  name: svc-b
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: config-a`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/all.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 3)

		// Verify each has unique IDs (different docIndex)
		ids := map[string]bool{}
		for _, r := range resources {
			res := r.(*mqlHelmResource)
			ids[res.__id] = true
		}
		assert.Len(t, ids, 3, "all resources should have unique IDs")
	})

	t.Run("empty documents skipped", func(t *testing.T) {
		yaml := `---
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: test
---
---`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/sparse.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)
	})

	t.Run("non-k8s YAML skipped", func(t *testing.T) {
		yaml := `# This is a comment file
key: value
another: thing`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/notes.yaml", yaml, false)
		require.NoError(t, err)
		assert.Empty(t, resources)
	})

	t.Run("invalid YAML skipped", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: Service
metadata:
  name: valid-svc
---
this is not: valid: yaml: [[[
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: valid-cm`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/mixed.yaml", yaml, false)
		require.NoError(t, err)
		assert.Len(t, resources, 2, "should skip invalid YAML but parse valid docs")
	})

	t.Run("resource with no metadata", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: Namespace`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/ns.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)

		res := resources[0].(*mqlHelmResource)
		assert.Equal(t, "Namespace", res.Kind.Data)
		assert.Equal(t, "", res.Name.Data)
		assert.Equal(t, "", res.Namespace.Data)
	})

	t.Run("template key is the render key", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: ConfigMap
metadata:
  name: test`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "my-chart/templates/cm.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)

		res := resources[0].(*mqlHelmResource)
		assert.Equal(t, "my-chart/templates/cm.yaml", res.cacheTemplateKey)
	})

	t.Run("empty content", func(t *testing.T) {
		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/empty.yaml", "", false)
		require.NoError(t, err)
		assert.Empty(t, resources)
	})
}

func TestParseK8sResourcesEdgeCases(t *testing.T) {
	t.Run("resource with metadata but no labels or annotations", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: Service
metadata:
  name: no-labels-svc
  namespace: default`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/svc.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)

		res := resources[0].(*mqlHelmResource)
		assert.Equal(t, "Service", res.Kind.Data)
		assert.Equal(t, "no-labels-svc", res.Name.Data)
		assert.Equal(t, "default", res.Namespace.Data)
		// Labels and annotations should be empty maps, not nil
		assert.NotNil(t, res.Labels.Data)
		assert.Empty(t, res.Labels.Data)
		assert.NotNil(t, res.Annotations.Data)
		assert.Empty(t, res.Annotations.Data)
	})

	t.Run("resource with empty metadata block", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: Namespace
metadata: {}`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/ns.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)

		res := resources[0].(*mqlHelmResource)
		assert.Equal(t, "Namespace", res.Kind.Data)
		assert.Equal(t, "", res.Name.Data)
	})

	t.Run("YAML with only comments between separators", func(t *testing.T) {
		yaml := `---
# This is just a comment
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: after-comments
---
# Another comment block
# with multiple lines
---`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/comments.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)

		res := resources[0].(*mqlHelmResource)
		assert.Equal(t, "after-comments", res.Name.Data)
	})

	t.Run("YAML with only whitespace between separators", func(t *testing.T) {
		yaml := `---


---
apiVersion: v1
kind: Service
metadata:
  name: after-whitespace
---

---`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/ws.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)

		res := resources[0].(*mqlHelmResource)
		assert.Equal(t, "after-whitespace", res.Name.Data)
	})

	t.Run("large multi-document with mixed valid and invalid", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: ConfigMap
metadata:
  name: cm-1
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cm-2
---
not: valid: yaml: [[[
---
apiVersion: v1
kind: Service
metadata:
  name: svc-1
---
key: value
no_kind: here
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: deploy-1
  namespace: staging
  labels:
    app: test
    tier: backend
  annotations:
    commit: abc123`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/large.yaml", yaml, false)
		require.NoError(t, err)
		assert.Len(t, resources, 4, "should parse 4 valid K8s resources, skipping invalid YAML and non-K8s docs")

		// Verify the Deployment has labels and annotations
		var deploy *mqlHelmResource
		for _, r := range resources {
			res := r.(*mqlHelmResource)
			if res.Kind.Data == "Deployment" {
				deploy = res
				break
			}
		}
		require.NotNil(t, deploy)
		assert.Equal(t, "deploy-1", deploy.Name.Data)
		assert.Equal(t, "staging", deploy.Namespace.Data)
		assert.Equal(t, "test", deploy.Labels.Data["app"])
		assert.Equal(t, "backend", deploy.Labels.Data["tier"])
		assert.Equal(t, "abc123", deploy.Annotations.Data["commit"])
	})

	t.Run("resource with non-string label values", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: ConfigMap
metadata:
  name: non-string-labels
  labels:
    app: myapp
    numeric: 123
    bool_val: true`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/labels.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)

		res := resources[0].(*mqlHelmResource)
		// Only string labels should be preserved (numeric/bool are kept as strings by YAML parser)
		assert.Equal(t, "myapp", res.Labels.Data["app"])
	})

	t.Run("resource with only apiVersion no kind", func(t *testing.T) {
		yaml := `apiVersion: v1
metadata:
  name: no-kind`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/nokind.yaml", yaml, false)
		require.NoError(t, err)
		assert.Empty(t, resources, "should skip docs without a kind field")
	})

	t.Run("multiple templates produce unique IDs across different template keys", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: ConfigMap
metadata:
  name: shared-name`

		runtime := newTestRuntime()
		res1, err := parseK8sResources(runtime, "", "chartA/templates/cm.yaml", yaml, false)
		require.NoError(t, err)
		res2, err := parseK8sResources(runtime, "", "chartB/templates/cm.yaml", yaml, false)
		require.NoError(t, err)

		id1 := res1[0].(*mqlHelmResource).__id
		id2 := res2[0].(*mqlHelmResource).__id
		assert.NotEqual(t, id1, id2, "same resource from different charts should have different IDs")
	})
}

func TestResourceIDUniqueness(t *testing.T) {
	t.Run("same kind and name in different namespaces", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: ConfigMap
metadata:
  name: shared-config
  namespace: staging
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: shared-config
  namespace: production`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/cm.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 2)

		id0 := resources[0].(*mqlHelmResource).__id
		id1 := resources[1].(*mqlHelmResource).__id
		assert.NotEqual(t, id0, id1, "resources in different namespaces should have different IDs")
	})

	t.Run("same kind name and namespace get different docIndex", func(t *testing.T) {
		yaml := `apiVersion: v1
kind: ConfigMap
metadata:
  name: duplicate
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: duplicate`

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/dup.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 2)

		id0 := resources[0].(*mqlHelmResource).__id
		id1 := resources[1].(*mqlHelmResource).__id
		assert.NotEqual(t, id0, id1, "duplicate resources should have different IDs due to docIndex")
	})
}

func TestParseK8sResourcesDocumentSeparatorInValue(t *testing.T) {
	t.Run("--- inside a quoted scalar must not split the document", func(t *testing.T) {
		// The previous strings.Split(content, "---") split this into an
		// unterminated-quote chunk that failed to unmarshal, dropping the whole
		// resource (0 results). Splitting only on real separators keeps it whole.
		yaml := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: inline-sep\ndata:\n  note: \"a --- b\"\n"

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/cm.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1, "a `---` inside a quoted value must not split (or drop) the document")
		assert.Equal(t, "inline-sep", resources[0].(*mqlHelmResource).Name.Data)
	})

	t.Run("--- inside an indented block scalar must not split the document", func(t *testing.T) {
		// strings.Split would cut the block scalar at the indented `---`,
		// truncating the resource. Real separators are column-0 only.
		yaml := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: block-sep\ndata:\n  readme: |\n    intro\n    ---\n    outro\n"

		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/cm.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 1)
		assert.Equal(t, "block-sep", resources[0].(*mqlHelmResource).Name.Data)
	})

	t.Run("genuine separators still split", func(t *testing.T) {
		yaml := "kind: ConfigMap\nmetadata:\n  name: a\n---\nkind: ConfigMap\nmetadata:\n  name: b\n"
		runtime := newTestRuntime()
		resources, err := parseK8sResources(runtime, "", "mychart/templates/cm.yaml", yaml, false)
		require.NoError(t, err)
		require.Len(t, resources, 2)
	})
}

// TestParseK8sResourcesSkipsMalformed ensures a rendered document that fails to
// parse is skipped (and surfaced via a log) without dropping the valid
// resources around it.
func TestParseK8sResourcesSkipsMalformed(t *testing.T) {
	yaml := `apiVersion: v1
kind: ConfigMap
metadata:
  name: good
---
- this is a yaml sequence, not a kubernetes object
---
apiVersion: v1
kind: Service
metadata:
  name: also-good`

	resources, err := parseK8sResources(newTestRuntime(), "", "mychart/templates/mixed.yaml", yaml, false)
	require.NoError(t, err)
	require.Len(t, resources, 2, "the malformed document is skipped; the two valid resources remain")

	names := map[string]bool{}
	for _, r := range resources {
		names[r.(*mqlHelmResource).Name.Data] = true
	}
	assert.True(t, names["good"] && names["also-good"])
}

// testCertificate builds a self-signed certificate for the certificate
// extraction tests.
func testCertificate(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func testPEM(certs ...*x509.Certificate) string {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return string(out)
}

func commonNames(certs []*x509.Certificate) []string {
	out := []string{}
	for _, c := range certs {
		out = append(out, c.Subject.CommonName)
	}
	return out
}

func TestManifestCertificates(t *testing.T) {
	ca := testCertificate(t, "ca")
	leaf := testCertificate(t, "leaf")
	other := testCertificate(t, "other")
	b64 := base64.StdEncoding.EncodeToString

	t.Run("TLS secret data, base64 PEM", func(t *testing.T) {
		// Synthetic: the shape genCA/genSignedCert output takes once piped through b64enc.
		manifest := map[string]any{
			"kind": "Secret",
			"type": "kubernetes.io/tls",
			"data": map[string]any{
				"tls.crt": b64([]byte(testPEM(leaf))),
				"tls.key": b64([]byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")),
				"ca.crt":  b64([]byte(testPEM(ca))),
			},
		}
		// Keys are walked in order: ca.crt before tls.crt.
		assert.Equal(t, []string{"ca", "leaf"}, commonNames(manifestCertificates(manifest)))
	})

	t.Run("webhook caBundle in a list", func(t *testing.T) {
		// Synthetic: two webhooks share one CA bundle, listed once.
		bundle := b64([]byte(testPEM(ca)))
		manifest := map[string]any{
			"kind": "ValidatingWebhookConfiguration",
			"webhooks": []any{
				map[string]any{"clientConfig": map[string]any{"caBundle": bundle}},
				map[string]any{"clientConfig": map[string]any{"caBundle": bundle}},
			},
		}
		assert.Equal(t, []string{"ca"}, commonNames(manifestCertificates(manifest)))
	})

	t.Run("plain PEM chain in ConfigMap data", func(t *testing.T) {
		// Synthetic: a bundle with a private key block between two certificates.
		content := testPEM(leaf) + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + testPEM(ca)
		manifest := map[string]any{"data": map[string]any{"bundle.pem": content}}
		assert.Equal(t, []string{"leaf", "ca"}, commonNames(manifestCertificates(manifest)))
	})

	t.Run("base64 DER, single and concatenated", func(t *testing.T) {
		// Synthetic: DER in a Secret's data, wrapped across lines.
		wrapped := b64(append(append([]byte{}, leaf.Raw...), other.Raw...))
		wrapped = wrapped[:40] + "\n" + wrapped[40:]
		manifest := map[string]any{"data": map[string]any{
			"a.der": b64(ca.Raw),
			"b.der": wrapped,
		}}
		assert.Equal(t, []string{"ca", "leaf", "other"}, commonNames(manifestCertificates(manifest)))
	})

	t.Run("bad block does not hide the good one", func(t *testing.T) {
		// Synthetic: a truncated certificate block before a valid one.
		bad := "-----BEGIN CERTIFICATE-----\nMIIBAAAA\n-----END CERTIFICATE-----\n"
		manifest := map[string]any{"data": map[string]any{"ca.crt": bad + testPEM(ca)}}
		assert.Equal(t, []string{"ca"}, commonNames(manifestCertificates(manifest)))
	})

	t.Run("no certificates", func(t *testing.T) {
		// Synthetic: base64 values that are not certificates, numbers, booleans.
		manifest := map[string]any{
			"kind": "Deployment",
			"spec": map[string]any{"replicas": float64(3), "paused": false},
			"data": map[string]any{
				"password": b64([]byte("hunter2")),
				"seq":      b64([]byte{0x30, 0x03, 0x02, 0x01, 0x01}),
			},
		}
		assert.Empty(t, manifestCertificates(manifest))
		assert.Empty(t, manifestCertificates(nil))
	})
}

// Synthetic: document separators, mapping keys and list objects as a
// rendered template can emit them; no target showed this.
func TestParseK8sResourcesStreamShapes(t *testing.T) {
	names := func(t *testing.T, content string) []string {
		t.Helper()
		resources, err := parseK8sResources(newTestRuntime(), "", "mychart/templates/x.yaml", content, false)
		require.NoError(t, err)
		var out []string
		for _, r := range resources {
			out = append(out, r.(*mqlHelmResource).Name.Data)
		}
		return out
	}

	t.Run("CRLF separators split", func(t *testing.T) {
		got := names(t, "kind: ConfigMap\r\nmetadata:\r\n  name: a\r\n---\r\nkind: ConfigMap\r\nmetadata:\r\n  name: b\r\n")
		assert.Equal(t, []string{"a", "b"}, got)
	})

	t.Run("separator with a comment splits", func(t *testing.T) {
		got := names(t, "kind: ConfigMap\nmetadata:\n  name: a\n--- # Source: mychart/templates/x.yaml\nkind: ConfigMap\nmetadata:\n  name: b\n")
		assert.Equal(t, []string{"a", "b"}, got)
	})

	t.Run("separator with a document start marker in content", func(t *testing.T) {
		got := names(t, "kind: ConfigMap\nmetadata:\n  name: a\n--- !!map\nkind: ConfigMap\nmetadata:\n  name: b\n")
		assert.Equal(t, []string{"a", "b"}, got)
	})

	t.Run("numeric mapping key keeps the resource", func(t *testing.T) {
		resources, err := parseK8sResources(newTestRuntime(), "", "mychart/templates/x.yaml", "kind: ConfigMap\nmetadata:\n  name: tcp\ndata:\n  8080: default/web:80\n  true: yes-key\n", false)
		require.NoError(t, err)
		require.Len(t, resources, 1)
		data := resources[0].(*mqlHelmResource).Manifest.Data.(map[string]any)["data"]
		assert.Equal(t, map[string]any{"8080": "default/web:80", "true": "yes-key"}, data)
	})

	t.Run("list items become resources", func(t *testing.T) {
		content := `apiVersion: v1
kind: List
items:
  - apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: one
    spec:
      template:
        spec:
          containers:
            - name: c
              image: one:1
  - apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: two
    spec:
      template:
        spec:
          containers:
            - name: c
              image: two:2
`
		resources, err := parseK8sResources(newTestRuntime(), "", "mychart/templates/list.yaml", content, false)
		require.NoError(t, err)
		require.Len(t, resources, 2)
		var images []any
		for _, r := range resources {
			hr := r.(*mqlHelmResource)
			assert.Equal(t, "Deployment", hr.Kind.Data)
			got, err := hr.images()
			require.NoError(t, err)
			images = append(images, got...)
		}
		assert.Equal(t, []any{"one:1", "two:2"}, images)
		assert.NotEqual(t, resources[0].(*mqlHelmResource).__id, resources[1].(*mqlHelmResource).__id)
	})
}
