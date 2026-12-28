// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cosi-project/runtime/api/v1alpha1"
	"github.com/cosi-project/runtime/pkg/resource/protobuf"
	"github.com/siderolabs/talos/pkg/machinery/config"
	"github.com/siderolabs/talos/pkg/machinery/config/generate"
	"github.com/siderolabs/talos/pkg/machinery/config/generate/secrets"
	"github.com/siderolabs/talos/pkg/machinery/config/machine"
	talosconfig "github.com/siderolabs/talos/pkg/machinery/resources/config"
	"github.com/siderolabs/talos/pkg/machinery/resources/network"
	talossecrets "github.com/siderolabs/talos/pkg/machinery/resources/secrets"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/talos/connection"
)

func TestNormalizeKey(t *testing.T) {
	for in, want := range map[string]string{
		"net.ipv4.tcp_syncookies":                "net.ipv4.tcp_syncookies",
		"proc.sys.net.ipv4.tcp_syncookies":       "net.ipv4.tcp_syncookies",
		"/proc/sys/net/ipv4/tcp_syncookies":      "net.ipv4.tcp_syncookies",
		"proc/sys/net/ipv4/conf/all/rp_filter":   "net.ipv4.conf.all.rp_filter",
		"net/ipv6/conf/default/accept_redirects": "net.ipv6.conf.default.accept_redirects",
		"proc.sys.kernel.kptr_restrict":          "kernel.kptr_restrict",
	} {
		if got := normalizeKey(in); got != want {
			t.Errorf("normalizeKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestToDict(t *testing.T) {
	got, err := toDict(map[string]any{
		"port":    50000,
		"enabled": true,
		"nested":  map[string]any{"list": []any{"a", 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := got.(map[string]any)
	if m["port"] != float64(50000) {
		t.Errorf("port = %#v, want float64 50000", m["port"])
	}
	if m["enabled"] != true {
		t.Errorf("enabled = %#v, want true", m["enabled"])
	}
	list := m["nested"].(map[string]any)["list"].([]any)
	if list[0] != "a" || list[1] != float64(1) {
		t.Errorf("nested.list = %#v", list)
	}
}

// TestMachineConfigDocsRedacts generates a control plane configuration with
// fresh secrets and checks that none of them survives, while the
// configuration itself does.
func TestMachineConfigDocsRedacts(t *testing.T) {
	cfg, bundle := controlPlaneConfig(t)
	data, err := cfg.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	docs, err := redactedDocs(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) < 2 {
		t.Fatalf("got %d documents, want the v1alpha1 config and the others", len(docs))
	}
	out, err := json.Marshal(docs)
	if err != nil {
		t.Fatal(err)
	}

	secretValues := map[string]string{
		"cluster secret":               bundle.Cluster.Secret,
		"bootstrap token":              bundle.Secrets.BootstrapToken,
		"secretbox encryption secret":  bundle.Secrets.SecretboxEncryptionSecret,
		"trustd token":                 bundle.TrustdInfo.Token,
		"OS CA key":                    string(bundle.Certs.OS.Key),
		"Kubernetes CA key":            string(bundle.Certs.K8s.Key),
		"etcd CA key":                  string(bundle.Certs.Etcd.Key),
		"Kubernetes aggregator CA key": string(bundle.Certs.K8sAggregator.Key),
		"service account key":          string(bundle.Certs.K8sServiceAccount.Key),
	}
	// Only the secrets the configuration holds can leak. The v1alpha1 document
	// holds keys base64-encoded; the documents that replace parts of it hold
	// them as indented PEM blocks, where only single lines match.
	checked := 0
	for name, v := range secretValues {
		if v == "" {
			continue
		}
		needles := []string{v, b64(v)}
		if lines := strings.Split(v, "\n"); len(lines) > 2 {
			needles = append(needles, lines[1])
		}
		for _, needle := range needles {
			if !strings.Contains(string(data), needle) {
				continue
			}
			checked++
			if strings.Contains(string(out), needle) {
				t.Errorf("the %s is in the redacted configuration", name)
			}
		}
	}
	if checked < len(secretValues) {
		t.Fatalf("only %d secrets are in the generated configuration, want all %d", checked, len(secretValues))
	}

	v1alpha1, ok := docs[0].(map[string]any)
	if !ok || v1alpha1["machine"] == nil || v1alpha1["cluster"] == nil {
		t.Fatalf("the first document is not the v1alpha1 config: %v", docs[0])
	}
	if typ := v1alpha1["machine"].(map[string]any)["type"]; typ != "controlplane" {
		t.Errorf("machine.type = %v, want controlplane", typ)
	}
}

// controlPlaneConfig generates a control plane configuration with fresh
// secrets, as `talosctl gen config` does.
func controlPlaneConfig(t *testing.T) (config.Provider, *secrets.Bundle) {
	t.Helper()
	contract := config.TalosVersionCurrent
	bundle, err := secrets.NewBundle(secrets.NewFixedClock(time.Now()), contract)
	if err != nil {
		t.Fatal(err)
	}
	input, err := generate.NewInput("test", "https://10.5.0.2:6443", "1.37.1",
		generate.WithVersionContract(contract),
		generate.WithSecretsBundle(bundle),
	)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := input.Config(machine.TypeControlPlane)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, bundle
}

// TestMachineConfigProviderFromResource checks that the configuration comes
// out of a MachineConfig resource as the client receives it over the API.
func TestMachineConfigProviderFromResource(t *testing.T) {
	// Synthetic: a generated control plane configuration in a MachineConfig
	// resource, encoded as the COSI API sends it.
	cfg, bundle := controlPlaneConfig(t)
	want, err := cfg.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := protobuf.FromResource(talosconfig.NewMachineConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := wire.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Measured: a Talos v1.11.5 node in docker (talosctl cluster create,
	// 2026-12-09) sent the YAML spec of MachineConfigs v1alpha1 as a map of
	// the v1alpha1 document, not the configuration as one string. Only the
	// protobuf spec holds it, so the YAML spec must not be read.
	msg.Spec.YamlSpec = "version: v1alpha1\nmachine:\n    type: worker\n"
	received, err := protobuf.Unmarshal(msg)
	if err != nil {
		t.Fatal(err)
	}

	got, err := machineConfigProvider(received)
	if err != nil {
		t.Fatal(err)
	}
	data, err := got.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(want) {
		t.Fatalf("machineConfigProvider returned\n%s\nwant\n%s", data, want)
	}

	docs, err := redactedDocs(got)
	if err != nil {
		t.Fatal(err)
	}
	v1alpha1, ok := docs[0].(map[string]any)
	if !ok || v1alpha1["machine"] == nil {
		t.Fatalf("the first document is not the v1alpha1 config: %v", docs[0])
	}
	if typ := v1alpha1["machine"].(map[string]any)["type"]; typ != "controlplane" {
		t.Errorf("machine.type = %v, want controlplane", typ)
	}
	out, err := json.Marshal(docs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), bundle.Secrets.BootstrapToken) {
		t.Error("the bootstrap token is in the redacted configuration")
	}
}

func TestMachineConfigProviderWithoutConfig(t *testing.T) {
	md := &v1alpha1.Metadata{
		Namespace: machineConfigNamespace,
		Type:      machineConfigType,
		Id:        machineConfigID,
		Version:   "1",
		Phase:     "running",
	}
	for name, protoSpec := range map[string][]byte{
		// Synthetic: a resource with no protobuf spec; no live node sent this.
		"empty": nil,
		// Synthetic: a protobuf spec that doesn't decode; no live node sent this.
		"garbage": {0xff, 0xff, 0xff},
	} {
		t.Run(name, func(t *testing.T) {
			item, err := protobuf.Unmarshal(&v1alpha1.Resource{
				Metadata: md,
				Spec:     &v1alpha1.Spec{ProtoSpec: protoSpec, YamlSpec: "version: v1alpha1\n"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := machineConfigProvider(item); err == nil {
				t.Error("machineConfigProvider returned no error")
			}
		})
	}
}

func b64(s string) string {
	data, _ := json.Marshal([]byte(s))
	return strings.Trim(string(data), `"`)
}

func TestRefused(t *testing.T) {
	err := refused(fmt.Errorf("%w: not authorized", connection.ErrNeedsAdmin))
	if !errors.Is(err, llx.ErrForbidden) {
		t.Fatalf("refused(ErrNeedsAdmin) = %v, want Forbidden", err)
	}
	var lerr *llx.Error
	if !errors.As(err, &lerr) || len(lerr.Permissions) != 1 || lerr.Permissions[0] != "os:admin" {
		t.Errorf("refused(ErrNeedsAdmin) permissions = %+v, want [os:admin]", lerr)
	}

	other := errors.New("talos: connection refused")
	if got := refused(other); got != other {
		t.Errorf("refused(%v) = %v, want it unchanged", other, got)
	}
}

// TestResourceArgsWithholdsSensitiveSpec checks that the spec of a sensitive
// resource never reaches talos.resource, while its metadata does.
func TestResourceArgsWithholdsSensitiveSpec(t *testing.T) {
	// Synthetic: an OSRootSecrets resource with a token, the type the Talos
	// machinery marks sensitive; no live node was read.
	const token = "abcdef.0123456789abcdef"
	root := talossecrets.NewOSRoot(talossecrets.OSRootID)
	root.TypedSpec().Token = token
	def := talossecrets.OSRootExtension{}.ResourceDefinition()
	if !connection.IsSensitive(&def) {
		t.Fatal("OSRootSecrets is not marked sensitive")
	}

	args, err := resourceArgs(root, connection.IsSensitive(&def))
	if err != nil {
		t.Fatal(err)
	}
	if args["spec"].Value != nil {
		t.Errorf("spec = %#v, want null for a sensitive resource", args["spec"].Value)
	}
	if args["id"].Value != "os" || args["type"].Value != talossecrets.OSRootType {
		t.Errorf("id, type = %v, %v", args["id"].Value, args["type"].Value)
	}
	for k, v := range args {
		data, _ := json.Marshal(v.Value)
		if strings.Contains(string(data), token) {
			t.Errorf("%s holds the token: %s", k, data)
		}
	}
}

func TestResourceArgsKeepsSpec(t *testing.T) {
	// Synthetic: a HostnameStatus, which the Talos machinery does not mark
	// sensitive.
	hs := network.NewHostnameStatus(network.NamespaceName, "hostname")
	hs.TypedSpec().Hostname = "talos-cp-1"
	def := network.HostnameStatusExtension{}.ResourceDefinition()

	args, err := resourceArgs(hs, connection.IsSensitive(&def))
	if err != nil {
		t.Fatal(err)
	}
	spec, ok := args["spec"].Value.(map[string]any)
	if !ok || spec["hostname"] != "talos-cp-1" {
		t.Errorf("spec = %#v, want hostname talos-cp-1", args["spec"].Value)
	}
}
