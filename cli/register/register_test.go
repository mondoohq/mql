// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package register

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/viper"
	cliconfig "go.mondoo.com/mql/cli/config"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/ranger-rpc/codes"
	"go.mondoo.com/ranger-rpc/status"
)

// Everything below is synthetic: tokens signed by nobody, served by an in-process
// fake AgentManager. No test contacts Mondoo Platform.

const (
	testSpaceMrn = "//captain.api.mondoo.app/spaces/test-space"
	testAgentMrn = "//agents.api.mondoo.app/spaces/test-space/agents/test-agent"
	testHostname = "scanner-01.example.test"
)

// makeRegistrationToken builds an unsigned JWT carrying claims. ExtractTokenClaims
// reads claims without verifying the signature, so any signature segment does.
func makeRegistrationToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]string{"alg": "HS256", "typ": "JWT"}) + "." + enc(claims) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("synthetic-signature"))
}

func validClaims(endpoint string) map[string]any {
	return map[string]any{
		"space":        testSpaceMrn,
		"api_endpoint": endpoint,
		"exp":          time.Now().Add(time.Hour).Unix(),
	}
}

// makeCert mints a self-signed ECDSA P-384 certificate and PKCS8 key (the shapes a
// service-account config carries; the cert-auth plugin signs ES384).
func makeCert(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

// fakeAgentManager serves RegisterAgent answers from a queue of errors (nil =
// success) and counts calls.
type fakeAgentManager struct {
	mu           sync.Mutex
	registerErrs []error
	noCredential bool
	pingErr      error
	cert, key    string
	endpoint     string

	registerCalls int
	pingCalls     int
	lastRequest   *upstream.AgentRegistrationRequest
}

func (f *fakeAgentManager) RegisterAgent(_ context.Context, req *upstream.AgentRegistrationRequest) (*upstream.AgentRegistrationConfirmation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registerCalls++
	f.lastRequest = req
	if len(f.registerErrs) > 0 {
		err := f.registerErrs[0]
		f.registerErrs = f.registerErrs[1:]
		if err != nil {
			return nil, err
		}
	}
	conf := &upstream.AgentRegistrationConfirmation{AgentMrn: testAgentMrn}
	if !f.noCredential {
		conf.Credential = &upstream.ServiceAccountCredentials{
			Mrn:         "//agents.api.mondoo.app/spaces/test-space/serviceaccounts/test-sa",
			ScopeMrn:    testSpaceMrn,
			PrivateKey:  f.key,
			Certificate: f.cert,
			ApiEndpoint: f.endpoint,
		}
	}
	return conf, nil
}

func (f *fakeAgentManager) UnRegisterAgent(context.Context, *upstream.Mrn) (*upstream.Confirmation, error) {
	return nil, status.Error(codes.Unimplemented, "not used")
}

func (f *fakeAgentManager) PingPong(context.Context, *upstream.Ping) (*upstream.Pong, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pingCalls++
	if f.pingErr != nil {
		return nil, f.pingErr
	}
	return &upstream.Pong{}, nil
}

func (f *fakeAgentManager) HealthCheck(context.Context, *upstream.AgentInfo) (*upstream.AgentCheckinResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not used")
}

// serve starts the fake AgentManager and fills in its endpoint and cert/key.
func serve(t *testing.T, fake *fakeAgentManager) string {
	t.Helper()
	ts := httptest.NewServer(upstream.NewAgentManagerServer(fake))
	t.Cleanup(ts.Close)
	fake.endpoint = ts.URL
	fake.cert, fake.key = makeCert(t)
	return ts.URL
}

// opts builds Options against a fake server with the test seams wired (no backoff,
// fixed hostname).
func opts(t *testing.T, token string) Options {
	return Options{
		Token:    token,
		Hostname: func() (string, error) { return testHostname, nil },
		Backoff:  func(int) time.Duration { return 0 },
	}
}

func TestRegisterSuccess(t *testing.T) {
	fake := &fakeAgentManager{}
	url := serve(t, fake)

	res, err := Register(context.Background(), opts(t, makeRegistrationToken(t, validClaims(url))))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if res.AgentMrn != testAgentMrn || res.SpaceMrn != testSpaceMrn || res.Endpoint != url {
		t.Errorf("result = %+v", res)
	}
	if res.Credential.GetPrivateKey() == "" {
		t.Error("credential has no private key")
	}
	// The hostname rode onto the registration as the dedupe platform id.
	if got := fake.lastRequest.GetAgentInfo().GetPlatformId(); got != "//platformid.api.mondoo.app/hostname/"+testHostname {
		t.Errorf("platform id = %q", got)
	}
	if got := fake.lastRequest.GetName(); got != testHostname {
		t.Errorf("name = %q, want the hostname default", got)
	}
}

func TestRegisterRetriesAborted(t *testing.T) {
	fake := &fakeAgentManager{registerErrs: []error{status.Error(codes.Aborted, "iam race"), status.Error(codes.Aborted, "iam race"), nil}}
	url := serve(t, fake)

	res, err := Register(context.Background(), opts(t, makeRegistrationToken(t, validClaims(url))))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if res.AgentMrn != testAgentMrn {
		t.Errorf("agent mrn = %q", res.AgentMrn)
	}
	if fake.registerCalls != 3 {
		t.Errorf("registerCalls = %d, want 3 (2 aborted + 1 ok)", fake.registerCalls)
	}
}

func TestRegisterRejections(t *testing.T) {
	cases := []struct {
		name    string
		fake    *fakeAgentManager
		wantErr string
		wantReg int
	}{
		{"revoked", &fakeAgentManager{registerErrs: []error{status.Error(codes.Unauthenticated, "revoked")}}, "rejected by Mondoo Platform", 1},
		{"forbidden", &fakeAgentManager{registerErrs: []error{status.Error(codes.PermissionDenied, "no")}}, "rejected by Mondoo Platform", 1},
		{"server error", &fakeAgentManager{registerErrs: []error{status.Error(codes.Internal, "boom")}}, "could not register", 1},
		{"aborted exhausted", &fakeAgentManager{registerErrs: []error{
			status.Error(codes.Aborted, "x"), status.Error(codes.Aborted, "x"), status.Error(codes.Aborted, "x"), status.Error(codes.Aborted, "x"),
		}}, "could not register", DefaultMaxRetries + 1},
		{"no credential", &fakeAgentManager{noCredential: true}, "did not return service-account credentials", 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			url := serve(t, c.fake)
			_, err := Register(context.Background(), opts(t, makeRegistrationToken(t, validClaims(url))))
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, c.wantErr)
			}
			if c.fake.registerCalls != c.wantReg {
				t.Errorf("registerCalls = %d, want %d", c.fake.registerCalls, c.wantReg)
			}
		})
	}
}

func TestRegisterTokenValidation(t *testing.T) {
	cases := []struct {
		name    string
		claims  map[string]any
		wantErr string
	}{
		{"expired", map[string]any{"space": testSpaceMrn, "api_endpoint": "https://x", "exp": time.Now().Add(-time.Hour).Unix()}, "expired"},
		{"no space", map[string]any{"api_endpoint": "https://x", "exp": time.Now().Add(time.Hour).Unix()}, "not scoped to a space"},
		{"no endpoint", map[string]any{"space": testSpaceMrn, "exp": time.Now().Add(time.Hour).Unix()}, "could not determine the API endpoint"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Register(context.Background(), opts(t, makeRegistrationToken(t, c.claims)))
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, c.wantErr)
			}
		})
	}
	t.Run("malformed", func(t *testing.T) {
		if _, err := Register(context.Background(), opts(t, "not-a-jwt")); err == nil || !strings.Contains(err.Error(), "malformed") {
			t.Fatalf("err = %v, want malformed", err)
		}
	})
}

func TestResultVerify(t *testing.T) {
	fake := &fakeAgentManager{}
	url := serve(t, fake)
	res, err := Register(context.Background(), opts(t, makeRegistrationToken(t, validClaims(url))))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := res.Verify(context.Background(), nil); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if fake.pingCalls != 1 {
		t.Errorf("pingCalls = %d, want 1", fake.pingCalls)
	}
}

func TestResultStoreWritesAndDropsInteractiveKeys(t *testing.T) {
	t.Cleanup(func() { viper.Reset(); cliconfig.UserProvidedPath = "" })
	cfg := filepath.Join(t.TempDir(), "mondoo", "mondoo.yml")
	// Pre-seed an interactive-login config at the path: its token/auth/scope_mrn
	// must be dropped so they do not shadow the client key.
	if err := os.MkdirAll(filepath.Dir(cfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("token: interactive-token\nauth:\n  x: y\nscope_mrn: //old/space\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res := &Result{
		AgentMrn: testAgentMrn,
		SpaceMrn: testSpaceMrn,
		Credential: &upstream.ServiceAccountCredentials{
			Mrn: "//sa", ScopeMrn: testSpaceMrn, PrivateKey: "KEY", Certificate: "CERT", ApiEndpoint: "https://us.api.mondoo.com",
		},
	}
	if err := res.Store(cfg); err != nil {
		t.Fatalf("Store: %v", err)
	}
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, want := range []string{"agent_mrn: " + testAgentMrn, "private_key: KEY", "api_endpoint: https://us.api.mondoo.com", "mrn: //sa"} {
		if !strings.Contains(got, want) {
			t.Errorf("config missing %q\n---\n%s", want, got)
		}
	}
	for _, gone := range []string{"interactive-token", "scope_mrn:", "auth:"} {
		if strings.Contains(got, gone) {
			t.Errorf("config still has dropped key %q\n---\n%s", gone, got)
		}
	}
}
