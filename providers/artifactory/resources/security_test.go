// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Measured: Artifactory OSS 7.161.26 (releases-docker.jfrog.io/jfrog/artifactory-oss),
// 2026-12-19. The descriptor's security section as the instance served it
// after anonymous access, the lock policy and the REQUIRED encryption policy
// were set, the rest of the descriptor left out: none of the three is in it.
const measuredDescriptor = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<config xmlns="http://artifactory.jfrog.org/xsd/3.5.11">
    <security>
        <hideUnauthorizedResources>true</hideUnauthorizedResources>
        <passwordSettings>
            <expirationPolicy>
                <enabled>false</enabled>
                <passwordMaxAge>60</passwordMaxAge>
                <notifyByEmail>true</notifyByEmail>
            </expirationPolicy>
            <resetPolicy>
                <enabled>true</enabled>
                <maxAttemptsPerAddress>3</maxAttemptsPerAddress>
                <timeToBlockInMinutes>60</timeToBlockInMinutes>
            </resetPolicy>
        </passwordSettings>
        <buildGlobalBasicReadAllowed>false</buildGlobalBasicReadAllowed>
        <buildGlobalBasicReadForAnonymous>false</buildGlobalBasicReadForAnonymous>
    </security>
</config>`

// Measured: the same instance's /artifactory/api/securityconfig at the same
// moment.
const measuredSecurityConfig = `{"anonAccessEnabled":true,"buildGlobalBasicReadAllowed":false,"buildGlobalBasicReadForAnonymous":false,"hideUnauthorizedResources":true,"passwordSettings":{"encryptionPolicy":"REQUIRED","encryptionRequired":true,"encryptionEnabled":true,"expirationPolicy":{"enabled":false,"passwordMaxAge":60,"notifyByEmail":true},"resetPolicy":{"enabled":true,"maxAttemptsPerAddress":3,"timeToBlockInMinutes":60}},"userLockPolicy":{"enabled":true,"loginAttempts":5},"basicAuthEnabled":true,"centralOAuthProviders":{"enabled":false,"enabledProviderNames":[]},"curationEntitled":false,"allowDownloadWhenUnavailable":false}`

func securityServer(t *testing.T, descriptor string, securityConfigStatus int, securityConfig string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifactory/api/system/configuration":
			_, _ = w.Write([]byte(descriptor))
		case "/artifactory/api/securityconfig":
			w.WriteHeader(securityConfigStatus)
			_, _ = w.Write([]byte(securityConfig))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// The descriptor of a current instance carries no anonAccessEnabled, so on its
// own it reads as anonymous access off on an instance that serves anonymous
// requests. The security configuration must win.
func TestFetchSecurityConfigReadsTheAppliedSettings(t *testing.T) {
	server := securityServer(t, measuredDescriptor, http.StatusOK, measuredSecurityConfig)

	config, err := fetchSecurityConfig(context.Background(), testXrayConnection(t, server.URL))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	args := securityArgs(config)
	if args["anonymousAccessEnabled"].Value != true {
		t.Errorf("anonymousAccessEnabled = %v, want true", args["anonymousAccessEnabled"].Value)
	}
	if args["userLockPolicyEnabled"].Value != true {
		t.Errorf("userLockPolicyEnabled = %v, want true", args["userLockPolicyEnabled"].Value)
	}
	if args["loginAttempts"].Value != int64(5) {
		t.Errorf("loginAttempts = %v, want 5", args["loginAttempts"].Value)
	}
	if args["passwordEncryptionPolicy"].Value != "REQUIRED" {
		t.Errorf("passwordEncryptionPolicy = %v, want REQUIRED", args["passwordEncryptionPolicy"].Value)
	}
	if args["hideUnauthorizedResources"].Value != true {
		t.Errorf("hideUnauthorizedResources = %v, want true", args["hideUnauthorizedResources"].Value)
	}
	if args["passwordExpiryEnabled"].Value != false {
		t.Errorf("passwordExpiryEnabled = %v, want false", args["passwordExpiryEnabled"].Value)
	}
}

// Synthetic: an instance that predates the security configuration endpoint
// answers 404; no target showed this. The descriptor's values stay.
func TestFetchSecurityConfigFallsBackToTheDescriptor(t *testing.T) {
	const descriptor = `<config><security>
		<anonAccessEnabled>true</anonAccessEnabled>
		<userLockPolicy><enabled>true</enabled><loginAttempts>3</loginAttempts></userLockPolicy>
		<passwordSettings><encryptionPolicy>SUPPORTED</encryptionPolicy></passwordSettings>
	</security></config>`
	server := securityServer(t, descriptor, http.StatusNotFound, `{"errors":[{"status":404,"message":"Not Found"}]}`)

	config, err := fetchSecurityConfig(context.Background(), testXrayConnection(t, server.URL))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	args := securityArgs(config)
	if args["anonymousAccessEnabled"].Value != true {
		t.Errorf("anonymousAccessEnabled = %v, want the descriptor's true", args["anonymousAccessEnabled"].Value)
	}
	if args["loginAttempts"].Value != int64(3) {
		t.Errorf("loginAttempts = %v, want the descriptor's 3", args["loginAttempts"].Value)
	}
	if args["passwordEncryptionPolicy"].Value != "SUPPORTED" {
		t.Errorf("passwordEncryptionPolicy = %v, want SUPPORTED", args["passwordEncryptionPolicy"].Value)
	}
}

// Synthetic: a refused security configuration fails the field rather than
// reporting the descriptor's incomplete view; no target showed this.
func TestFetchSecurityConfigReportsARefusal(t *testing.T) {
	server := securityServer(t, measuredDescriptor, http.StatusForbidden, `{"errors":[{"status":403,"message":"Forbidden"}]}`)

	if _, err := fetchSecurityConfig(context.Background(), testXrayConnection(t, server.URL)); err == nil {
		t.Fatal("expected an error for a refused security configuration")
	}
}

// Synthetic: a response that leaves a setting out keeps the descriptor's
// value instead of turning it off; no target showed this.
func TestSecurityConfigRecordKeepsAbsentSettings(t *testing.T) {
	enabled := true
	attempts := int64(4)
	section := securitySection{
		AnonAccessEnabled: &enabled,
		UserLockPolicy:    userLockPolicy{Enabled: &enabled, LoginAttempts: &attempts},
		PasswordSettings:  passwordSettingsRecord{EncryptionPolicy: "REQUIRED"},
	}

	(&securityConfigRecord{}).applyTo(&section)

	if !boolValue(section.AnonAccessEnabled) {
		t.Error("an absent anonAccessEnabled turned anonymous access off")
	}
	if !boolValue(section.UserLockPolicy.Enabled) || *section.UserLockPolicy.LoginAttempts != 4 {
		t.Errorf("an absent lock policy changed it: %+v", section.UserLockPolicy)
	}
	if section.PasswordSettings.EncryptionPolicy != "REQUIRED" {
		t.Errorf("an absent encryption policy changed it to %q", section.PasswordSettings.EncryptionPolicy)
	}
}
