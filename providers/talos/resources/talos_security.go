// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"

	"github.com/cosi-project/runtime/pkg/resource"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/talos/connection"
	"go.mondoo.com/mql/types"
)

const (
	securityStateType      = "SecurityStates.talos.dev"
	securityStateNamespace = "runtime"
	securityStateID        = "securitystate"
)

// securityStateSpec is a SecurityState spec. The API leaves out every property
// with its zero value, and an older Talos the ones it doesn't know.
type securityStateSpec struct {
	SecureBoot                      bool     `yaml:"secureBoot"`
	UKISigningKeyFingerprint        string   `yaml:"ukiSigningKeyFingerprint"`
	PCRSigningKeyFingerprint        string   `yaml:"pcrSigningKeyFingerprint"`
	SELinuxState                    string   `yaml:"selinuxState"`
	SELinuxCategories               bool     `yaml:"selinuxCategories"`
	FIPSState                       string   `yaml:"fipsState"`
	BootedWithUKI                   bool     `yaml:"bootedWithUKI"`
	ModuleSignatureEnforced         bool     `yaml:"moduleSignatureEnforced"`
	LockdownState                   string   `yaml:"lockdownState"`
	SecureBootAuthorityFingerprints []string `yaml:"secureBootAuthorityFingerprints"`
}

func decodeSecurityState(r resource.Resource) (securityStateSpec, error) {
	var s securityStateSpec
	if err := decodeSpec(r, &s); err != nil {
		return s, fmt.Errorf("talos: decode security state: %w", err)
	}
	return s, nil
}

// stateOr shortens a state as Talos prints it ("enabled, enforcing") to its
// last word, and names the zero value the API leaves out.
func stateOr(state, zero string) string {
	if state == "" {
		return zero
	}
	return state[strings.LastIndex(state, " ")+1:]
}

func (r *mqlTalos) securityState() (*mqlTalosSecurityState, error) {
	item, err := talosConnection(r.MqlRuntime).Get(securityStateNamespace, securityStateType, securityStateID)
	if err != nil {
		if connection.IsNotFound(err) {
			r.SecurityState.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, refused(err)
	}
	s, err := decodeSecurityState(item)
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "talos.securityState", securityStateArgs(s))
	if err != nil {
		return nil, err
	}
	return res.(*mqlTalosSecurityState), nil
}

func securityStateArgs(s securityStateSpec) map[string]*llx.RawData {
	authorities := make([]any, 0, len(s.SecureBootAuthorityFingerprints))
	for _, f := range s.SecureBootAuthorityFingerprints {
		authorities = append(authorities, f)
	}
	optional := func(v string) *llx.RawData {
		if v == "" {
			return llx.NilData
		}
		return llx.StringData(v)
	}
	return map[string]*llx.RawData{
		"__id":                            llx.StringData("talos.securityState"),
		"secureBootEnabled":               llx.BoolData(s.SecureBoot),
		"bootedWithUki":                   llx.BoolData(s.BootedWithUKI),
		"ukiSigningKeyFingerprint":        optional(s.UKISigningKeyFingerprint),
		"pcrSigningKeyFingerprint":        optional(s.PCRSigningKeyFingerprint),
		"secureBootAuthorityFingerprints": llx.ArrayData(authorities, types.String),
		"selinuxState":                    llx.StringData(stateOr(s.SELinuxState, "disabled")),
		"selinuxCategoriesEnabled":        llx.BoolData(s.SELinuxCategories),
		"fipsState":                       llx.StringData(stateOr(s.FIPSState, "disabled")),
		"moduleSignatureEnforced":         llx.BoolData(s.ModuleSignatureEnforced),
		"lockdownState":                   llx.StringData(stateOr(s.LockdownState, "none")),
	}
}
