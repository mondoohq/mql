// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/gophercloud/gophercloud/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// domainSecurityCompliance is the part of Keystone's [security_compliance]
// options that GET /v3/domains/{domain_id}/config/security_compliance
// returns. Keystone serves these two options and no other: the lockout,
// expiry and history options of the group cannot be read through the API. An
// option the deployment does not set comes back as JSON null.
type domainSecurityCompliance struct {
	PasswordRegex            *string `json:"password_regex"`
	PasswordRegexDescription *string `json:"password_regex_description"`
}

// securityComplianceDefaultDomainOnly is the part of Keystone's refusal that
// tells a domain other than the default one apart from a missing permission.
// Both are answered with 403.
const securityComplianceDefaultDomainOnly = "other than the default domain"

// classifyResponseError gives an OpenStack answer with an error status its
// error kind. An error that is not an HTTP answer is returned as it is.
func classifyResponseError(err error) error {
	if resp, ok := errors.AsType[gophercloud.ErrUnexpectedResponseCode](err); ok {
		return plugin.ClassifyHTTPStatus(err, resp.Actual, resp.ResponseHeader)
	}
	return err
}

// classifySecurityComplianceError gives a failed read of the security
// compliance options its error kind. Keystone reads the options from its own
// configuration and serves them under the default domain only, so its 403 for
// another domain says the request does not apply to that domain, not that the
// caller lacks a permission.
func classifySecurityComplianceError(err error) error {
	if resp, ok := errors.AsType[gophercloud.ErrUnexpectedResponseCode](err); ok {
		if resp.Actual == http.StatusForbidden && strings.Contains(string(resp.Body), securityComplianceDefaultDomainOnly) {
			return llx.NotApplicable(err)
		}
	}
	return classifyResponseError(err)
}

// getDomainSecurityCompliance reads the security compliance options Keystone
// serves for a domain. gophercloud has no call for the domain configuration
// API, so this is a raw request.
func getDomainSecurityCompliance(client *gophercloud.ServiceClient, domainID string) (*domainSecurityCompliance, error) {
	var body struct {
		Config struct {
			SecurityCompliance domainSecurityCompliance `json:"security_compliance"`
		} `json:"config"`
	}
	url := client.ServiceURL("domains", domainID, "config", "security_compliance")
	if _, err := client.Get(ctx(), url, &body, &gophercloud.RequestOpts{OkCodes: []int{200}}); err != nil {
		return nil, classifySecurityComplianceError(err)
	}
	return &body.Config.SecurityCompliance, nil
}

// optionValue returns the value of a string option and whether the deployment
// sets it. Keystone applies a password regex only when it is non-empty, so an
// empty option is as unset as a null one.
func optionValue(v *string) (string, bool) {
	if v == nil || *v == "" {
		return "", false
	}
	return *v, true
}

// mqlOpenstackDomainInternal caches the one security compliance read that
// feeds both password fields.
type mqlOpenstackDomainInternal struct {
	securityComplianceLock    sync.Mutex
	securityComplianceFetched bool
	securityCompliance        *domainSecurityCompliance
	securityComplianceErr     error
}

func (r *mqlOpenstackDomain) fetchSecurityCompliance() (*domainSecurityCompliance, error) {
	r.securityComplianceLock.Lock()
	defer r.securityComplianceLock.Unlock()
	if r.securityComplianceFetched {
		return r.securityCompliance, r.securityComplianceErr
	}
	r.securityComplianceFetched = true
	client, err := conn(r.MqlRuntime).IdentityClient()
	if err != nil {
		r.securityComplianceErr = err
		return nil, err
	}
	r.securityCompliance, r.securityComplianceErr = getDomainSecurityCompliance(client, r.Id.Data)
	return r.securityCompliance, r.securityComplianceErr
}

func (r *mqlOpenstackDomain) passwordRegex() (string, error) {
	sc, err := r.fetchSecurityCompliance()
	if err != nil {
		return "", err
	}
	v, ok := optionValue(sc.PasswordRegex)
	if !ok {
		r.PasswordRegex.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlOpenstackDomain) passwordRegexDescription() (string, error) {
	sc, err := r.fetchSecurityCompliance()
	if err != nil {
		return "", err
	}
	v, ok := optionValue(sc.PasswordRegexDescription)
	if !ok {
		r.PasswordRegexDescription.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}
