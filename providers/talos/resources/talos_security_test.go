// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/siderolabs/talos/pkg/machinery/resources/runtime"
)

func TestDecodeSecurityState(t *testing.T) {
	// Synthetic: a hardened node; no target showed this. Built with the Talos
	// machinery types, so the YAML is the encoding the API serves.
	r := runtime.NewSecurityStateSpec(runtime.NamespaceName)
	spec := r.TypedSpec()
	spec.SecureBoot = true
	spec.BootedWithUKI = true
	spec.UKISigningKeyFingerprint = "aa:bb"
	spec.PCRSigningKeyFingerprint = "cc:dd"
	spec.SecureBootAuthorityFingerprints = []string{"ee:ff"}
	spec.SELinuxState = runtime.SELinuxStateEnforcing
	spec.SELinuxCategories = true
	spec.FIPSState = runtime.FIPSStateStrict
	spec.ModuleSignatureEnforced = true
	spec.LockdownState = runtime.LockdownStateConfidentiality

	s, err := decodeSecurityState(r)
	if err != nil {
		t.Fatal(err)
	}
	args := securityStateArgs(s)
	eq(t, "secureBootEnabled", args["secureBootEnabled"].Value, true)
	eq(t, "bootedWithUki", args["bootedWithUki"].Value, true)
	eq(t, "ukiSigningKeyFingerprint", args["ukiSigningKeyFingerprint"].Value, "aa:bb")
	eq(t, "pcrSigningKeyFingerprint", args["pcrSigningKeyFingerprint"].Value, "cc:dd")
	eq(t, "secureBootAuthorityFingerprints", args["secureBootAuthorityFingerprints"].Value, []any{"ee:ff"})
	eq(t, "selinuxState", args["selinuxState"].Value, "enforcing")
	eq(t, "selinuxCategoriesEnabled", args["selinuxCategoriesEnabled"].Value, true)
	eq(t, "fipsState", args["fipsState"].Value, "strict")
	eq(t, "moduleSignatureEnforced", args["moduleSignatureEnforced"].Value, true)
	eq(t, "lockdownState", args["lockdownState"].Value, "confidentiality")
}

func TestDecodeSecurityStateWeaker(t *testing.T) {
	// Synthetic: SELinux permissive, FIPS on without strict mode; no target showed this.
	r := runtime.NewSecurityStateSpec(runtime.NamespaceName)
	r.TypedSpec().SELinuxState = runtime.SELinuxStatePermissive
	r.TypedSpec().FIPSState = runtime.FIPSStateEnabled
	r.TypedSpec().LockdownState = runtime.LockdownStateIntegrity
	s, err := decodeSecurityState(r)
	if err != nil {
		t.Fatal(err)
	}
	args := securityStateArgs(s)
	eq(t, "selinuxState", args["selinuxState"].Value, "permissive")
	eq(t, "fipsState", args["fipsState"].Value, "enabled")
	eq(t, "lockdownState", args["lockdownState"].Value, "integrity")
}

func TestDecodeSecurityStateZero(t *testing.T) {
	// Synthetic: every property at its zero value, which the API leaves out; no target showed this.
	s, err := decodeSecurityState(runtime.NewSecurityStateSpec(runtime.NamespaceName))
	if err != nil {
		t.Fatal(err)
	}
	args := securityStateArgs(s)
	eq(t, "secureBootEnabled", args["secureBootEnabled"].Value, false)
	eq(t, "ukiSigningKeyFingerprint", args["ukiSigningKeyFingerprint"].Value, nil)
	eq(t, "selinuxState", args["selinuxState"].Value, "disabled")
	eq(t, "fipsState", args["fipsState"].Value, "disabled")
	eq(t, "lockdownState", args["lockdownState"].Value, "none")
}
