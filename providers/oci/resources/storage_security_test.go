// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/oracle/oci-go-sdk/v65/bastion"
	"github.com/oracle/oci-go-sdk/v65/cloudguard"
	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/objectstorage"
	"github.com/stretchr/testify/assert"
)

func TestLifecycleRuleArgs(t *testing.T) {
	args := lifecycleRuleArgs(objectstorage.ObjectLifecycleRule{
		Name:             new("expire-logs"),
		Action:           new("DELETE"),
		Target:           new("previous-object-versions"),
		TimeAmount:       common.Int64(30),
		TimeUnit:         objectstorage.ObjectLifecycleRuleTimeUnitDays,
		IsEnabled:        new(true),
		ObjectNameFilter: &objectstorage.ObjectNameFilter{InclusionPrefixes: []string{"logs/"}},
	})
	assert.Equal(t, "DELETE", args["action"].Value)
	assert.Equal(t, int64(30), args["timeAmount"].Value)
	assert.Equal(t, "DAYS", args["timeUnit"].Value)
	assert.Equal(t, []any{"logs/"}, args["inclusionPrefixes"].Value)

	bare := lifecycleRuleArgs(objectstorage.ObjectLifecycleRule{Name: new("r")})
	assert.Equal(t, false, bare["isEnabled"].Value)
	assert.Equal(t, []any{}, bare["inclusionPrefixes"].Value, "no filter applies the rule to every object")
}

func TestBastionSessionArgs(t *testing.T) {
	ssh, inst := bastionSessionArgs(bastion.SessionSummary{
		Id: new("s1"),
		TargetResourceDetails: bastion.ManagedSshSessionTargetResourceDetails{
			TargetResourceId:                      new("ocid1.instance..i"),
			TargetResourcePrivateIpAddress:        new("10.0.0.5"),
			TargetResourcePort:                    new(22),
			TargetResourceOperatingSystemUserName: new("opc"),
		},
	})
	assert.Equal(t, "MANAGED_SSH", ssh["sessionType"].Value)
	assert.Equal(t, "opc", ssh["targetUser"].Value)
	assert.Equal(t, int64(22), ssh["targetPort"].Value)
	assert.Equal(t, "ocid1.instance..i", inst)

	pf, inst := bastionSessionArgs(bastion.SessionSummary{
		Id: new("s2"),
		TargetResourceDetails: bastion.PortForwardingSessionTargetResourceDetails{
			TargetResourcePrivateIpAddress: new("10.0.0.9"),
			TargetResourcePort:             new(5432),
		},
	})
	assert.Equal(t, "PORT_FORWARDING", pf["sessionType"].Value)
	assert.Equal(t, "", pf["targetUser"].Value)
	assert.Empty(t, inst, "a port forwarding session to an IP address has no instance")

	dyn, _ := bastionSessionArgs(bastion.SessionSummary{Id: new("s3"), TargetResourceDetails: bastion.DynamicPortForwardingSessionTargetResourceDetails{}})
	assert.Equal(t, "DYNAMIC_PORT_FORWARDING", dyn["sessionType"].Value)
	assert.Nil(t, dyn["targetPort"].Value)

	// Synthetic: the summary fields added beside the target; no target showed this.
	created := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	updated := created.Add(time.Minute)
	full, _ := bastionSessionArgs(bastion.SessionSummary{
		Id:                  new("s4"),
		TimeCreated:         &common.SDKTime{Time: created},
		TimeUpdated:         &common.SDKTime{Time: updated},
		SessionTtlInSeconds: new(1800),
		LifecycleState:      bastion.SessionLifecycleStateFailed,
		LifecycleDetails:    new("target unreachable"),
		TargetResourceDetails: bastion.PortForwardingSessionTargetResourceDetails{
			TargetResourceFqdn:        new("db.internal.example.com"),
			TargetResourceDisplayName: new("db-1"),
		},
	})
	assert.Equal(t, "target unreachable", full["stateDetails"].Value)
	assert.Equal(t, updated, *full["updatedAt"].Value.(*time.Time))
	assert.Equal(t, created.Add(30*time.Minute), *full["expiresAt"].Value.(*time.Time))
	assert.Equal(t, "db.internal.example.com", full["targetFqdn"].Value)
	assert.Equal(t, "db-1", full["targetDisplayName"].Value)

	// Synthetic: what the summary leaves out reads null, not empty or year 1.
	for _, name := range []string{"stateDetails", "updatedAt", "expiresAt", "targetFqdn", "targetDisplayName"} {
		assert.Nil(t, dyn[name].Value, name)
	}
	assert.Nil(t, ssh["targetFqdn"].Value, "a managed SSH target has no domain name")
	assert.Nil(t, ssh["targetDisplayName"].Value, "a target without a display name reads null")
}

func TestBastionSessionExpiry(t *testing.T) {
	// Synthetic: expiry needs both the creation time and the time to live.
	created := &common.SDKTime{Time: time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)}
	assert.Equal(t, time.Date(2026, 5, 1, 13, 0, 0, 0, time.UTC), *bastionSessionExpiry(created, new(10800)))
	assert.Nil(t, bastionSessionExpiry(nil, new(10800)))
	assert.Nil(t, bastionSessionExpiry(created, nil))
}

func TestSshPublicKeyInfo(t *testing.T) {
	// Synthetic: not a key of a bastion session. It is the Ed25519 host key
	// GitHub publishes, with the fingerprint GitHub documents for it, so the
	// expected value does not come from the code under test.
	const key = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const fingerprint = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"

	keyType, fp, ok := sshPublicKeyInfo("ssh-ed25519 " + key + " user@host\n")
	assert.True(t, ok)
	assert.Equal(t, "ssh-ed25519", keyType)
	assert.Equal(t, fingerprint, fp)

	// Synthetic: a comment does not change the fingerprint, and options in
	// front of the algorithm are skipped.
	_, fp, ok = sshPublicKeyInfo("no-pty ssh-ed25519 " + key)
	assert.True(t, ok)
	assert.Equal(t, fingerprint, fp)

	// Synthetic: malformed input yields no key rather than a made-up fingerprint.
	for name, content := range map[string]string{
		"empty":                    "",
		"algorithm only":           "ssh-ed25519",
		"not base64":               "ssh-ed25519 !!!!",
		"algorithm does not match": "ssh-rsa " + key,
		"truncated blob":           "ssh-ed25519 AAAA",
		"length beyond the blob":   "ssh-ed25519 /////w==",
	} {
		keyType, fp, ok := sshPublicKeyInfo(content)
		assert.False(t, ok, name)
		assert.Empty(t, keyType, name)
		assert.Empty(t, fp, name)
	}
}

func TestTargetRecipeIDs(t *testing.T) {
	detector, responder := targetRecipeIDs(&cloudguard.Target{
		TargetDetectorRecipes: []cloudguard.TargetDetectorRecipe{
			{Id: new("copy1"), DetectorRecipeId: new("recipe1")},
			{Id: new("copy2")},
		},
		TargetResponderRecipes: []cloudguard.TargetResponderRecipe{{Id: new("copy3"), ResponderRecipeId: new("recipe3")}},
	})
	assert.Equal(t, []string{"recipe1"}, detector, "the source recipe, not the target's copy")
	assert.Equal(t, []string{"recipe3"}, responder)
}

func TestOciServiceStatus(t *testing.T) {
	assert.Equal(t, http.StatusNotFound, ociServiceStatus(fakeServiceError{status: http.StatusNotFound, code: "NotFound"}))
	assert.Equal(t, 0, ociServiceStatus(errors.New("timeout")), "a transport failure has no status")
	assert.Equal(t, 0, ociServiceStatus(nil))
}
