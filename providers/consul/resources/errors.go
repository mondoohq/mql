// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	consulapi "github.com/hashicorp/consul/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// aclDisabledMessage is the body a Consul agent returns from every ACL endpoint
// when the ACL system is switched off.
const aclDisabledMessage = "ACL support disabled"

// isACLSystemDisabled reports whether the agent answered that its ACL system is
// switched off, which is the one answer that may be turned into an empty
// inventory. The endpoints do not exist on such an agent, so reporting no
// tokens is a fact about the agent rather than a failure to read it.
//
// A 403 is deliberately excluded, and it is the status that matters here: a
// Consul agent answers 403 both for a token it does not recognize ("ACL not
// found") and for one lacking acl:read ("Permission denied"). Neither says
// anything about what is behind the endpoint, so reporting "none" would turn a
// missing permission into a clean audit pass.
//
// The classifier matches on the structured status and body the client attaches
// to the error, never on the stringified error, so a transport failure cannot
// be mistaken for a definitive answer. The body is required as well as the
// status because a bare 401 from something other than the ACL subsystem, a
// proxy in front of the agent for instance, must fail loudly rather than read
// as an absent feature.
func isACLSystemDisabled(err error) bool {
	if err == nil {
		return false
	}

	var statusErr consulapi.StatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	if statusErr.Code != http.StatusUnauthorized {
		return false
	}
	return strings.Contains(statusErr.Body, aclDisabledMessage)
}

// isNotFound reports whether the agent answered that the thing asked for does
// not exist. Only a 404 counts: a permission failure is not an absence.
func isNotFound(err error) bool {
	if err == nil {
		return false
	}

	var statusErr consulapi.StatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	return statusErr.Code == http.StatusNotFound
}

// aclNotFoundMessage is the body a Consul agent returns with a 403 when the
// token presented is not one it knows.
const aclNotFoundMessage = "ACL not found"

// noLeaderMessage is the body of the 500 an agent answers while the cluster
// has no leader. The cluster cannot serve the call until it elects one.
const noLeaderMessage = "No cluster leader"

// classifyError attaches an ADR 046 error kind to a failed Consul API call,
// naming the ACL grant the call needed. The kind is read from the structured
// status the client attaches, never from the error text, so a transport failure
// stays unclassified apart from the timeout case below. An error the agent did
// not answer with a recognized status is returned as is.
func classifyError(err error, permission string) error {
	if err == nil {
		return nil
	}

	var statusErr consulapi.StatusError
	if !errors.As(err, &statusErr) {
		return err
	}

	opts := []llx.ErrorOption{}
	if permission != "" {
		opts = append(opts, llx.WithPermissions(permission))
	}

	switch {
	case statusErr.Code == http.StatusForbidden && strings.Contains(statusErr.Body, aclNotFoundMessage):
		// Consul answers an unknown token with 403 rather than 401. The token
		// itself is the problem, so no grant would help.
		return llx.Unauthenticated(err)
	case statusErr.Code == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case statusErr.Code == http.StatusForbidden:
		return llx.Forbidden(err, opts...)
	case statusErr.Code == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case statusErr.Code == http.StatusInternalServerError && strings.Contains(statusErr.Body, noLeaderMessage):
		return llx.Unavailable(err)
	case statusErr.Code >= http.StatusInternalServerError:
		return plugin.ClassifyHTTPStatus(err, statusErr.Code, nil)
	}
	return err
}

// errResultsFiltered reports a list the agent shortened because the token may
// not read every entry. Consul filters such lists silently and only flags it in
// a response header, so without this check a token lacking node:read would see
// a catalog with no nodes and every check over that list would pass.
func errResultsFiltered(meta *consulapi.QueryMeta, what string, permission string) error {
	if meta == nil || !meta.ResultsFilteredByACLs {
		return nil
	}
	return llx.Forbidden(
		fmt.Errorf("the Consul agent removed %s the token may not read", what),
		llx.WithPermissions(permission),
	)
}
