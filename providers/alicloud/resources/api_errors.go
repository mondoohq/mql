// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	tea "github.com/alibabacloud-go/tea/tea"
	oss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// alicloudErrorStatus returns the HTTP status and error code of an Alibaba Cloud
// SDK error. The Darabonba clients convert every service response error into a
// *tea.SDKError before returning it, and Object Storage Service, which ships its
// own SDK, returns an *oss.ServiceError. ok is false for anything else, such as a
// transport failure.
func alicloudErrorStatus(err error) (status int, code string, ok bool) {
	var ossErr *oss.ServiceError
	if errors.As(err, &ossErr) {
		return ossErr.StatusCode, ossErr.Code, true
	}
	var sdkErr *tea.SDKError
	if !errors.As(err, &sdkErr) || sdkErr.StatusCode == nil {
		return 0, "", false
	}
	return *sdkErr.StatusCode, tea.StringValue(sdkErr.Code), true
}

// alicloudServiceNotOpen reports whether an error code says the service is not
// activated for the account. Alibaba Cloud spells this per service
// (NotOpen, Forbidden.NotOpen, ServiceNotOpen, NotActivated), so the check
// matches the shared fragments.
func alicloudServiceNotOpen(code string) bool {
	lower := strings.ToLower(code)
	return strings.Contains(lower, "notopen") || strings.Contains(lower, "notactivat")
}

// alicloudThrottled reports whether a call was turned away for its rate. Most
// services answer 400 with a Throttling code; Log Service answers 403 with
// ReadQuotaExceed, which is not a missing permission.
func alicloudThrottled(status int, code string) bool {
	return status == http.StatusTooManyRequests ||
		strings.Contains(code, "Throttling") ||
		strings.Contains(code, "ReadQuotaExceed")
}

// alicloudCredentialRejected reports whether the service turned down the access
// key itself. That holds in every region, whatever the status: an unknown access
// key is a 404 and an expired token a 400.
func alicloudCredentialRejected(status int, code string) bool {
	return status == http.StatusUnauthorized ||
		strings.HasPrefix(code, "InvalidAccessKeyId") ||
		strings.HasPrefix(code, "InvalidSecurityToken") ||
		strings.HasPrefix(code, "SignatureDoesNotMatch")
}

// alicloudNotOffered reports whether the service answered that there is nothing
// to read here: it is not open to the account, the region does not have it, or
// the thing asked about does not exist.
func alicloudNotOffered(err error) bool {
	status, code, ok := alicloudErrorStatus(err)
	if !ok || alicloudThrottled(status, code) || alicloudCredentialRejected(status, code) {
		return false
	}
	lower := strings.ToLower(code)
	return alicloudServiceNotOpen(code) || status == http.StatusNotFound ||
		// Region.NotSupported, RegionDissolvedEOM, RegionEndTimeDissolvedAustralia
		(strings.Contains(lower, "region") && (strings.Contains(lower, "notsupport") || strings.Contains(lower, "dissolved")))
}

// classifyAlicloudError maps a refused Alibaba Cloud API call to its ADR 046
// kind, naming the permission the call needs. An error the target did not
// refuse, such as a transport failure, is returned unchanged.
func classifyAlicloudError(err error, permission string) error {
	if err == nil {
		return nil
	}
	if llx.KindOf(err) != llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
		return err // classified where the call was made
	}
	status, code, ok := alicloudErrorStatus(err)
	if !ok {
		return err
	}
	if alicloudServiceNotOpen(code) {
		return llx.NotApplicable(err)
	}
	if alicloudThrottled(status, code) {
		return llx.TooManyRequests(err)
	}
	switch {
	case status == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case status == http.StatusForbidden:
		return llx.Forbidden(err, llx.WithPermissions(permission))
	case status >= 500:
		return llx.Unavailable(err)
	}
	return err
}

// alicloudIsRefusal reports whether a classified error is a refused call: the
// credential may not make it, or the service is not open to the account.
func alicloudIsRefusal(err error) bool {
	switch llx.KindOf(err) {
	case llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE:
		return true
	}
	return false
}

// unreadField is the return path of a field whose API call failed, so that a
// value nobody read never looks like a setting that is off. A refused call
// leaves the field null, or returns the classified error when structured errors
// are on. Any other failure, such as throttling or a lost connection, is always
// returned.
func unreadField[T any](err error, field *plugin.TValue[T], permission string) (T, error) {
	var zero T
	err = classifyAlicloudError(err, permission)
	if plugin.StructuredErrors() || !alicloudIsRefusal(err) {
		return zero, err
	}
	log.Warn().Err(err).Str("permission", permission).Msg("alicloud> could not read a field, leaving it null")
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return zero, nil
}

// alicloudRegionSkippable reports whether a first-page error in a per-region
// listing means the region does not offer the service to this account or the
// credential cannot read it there. Both are ordinary on an account with many
// enabled regions and are logged at debug level; anything else is warned about,
// so a region skipped because the API failed is distinguishable from one that
// legitimately has nothing.
func alicloudRegionSkippable(err error) bool {
	if alicloudNotOffered(err) || alicloudNoEndpoint(err) {
		return true
	}
	status, code, ok := alicloudErrorStatus(err)
	return ok && status == http.StatusForbidden &&
		!alicloudThrottled(status, code) && !alicloudCredentialRejected(status, code)
}

// alicloudNoEndpoint reports whether the service has no host name in the region,
// which is how most Alibaba Cloud services are absent from one.
func alicloudNoEndpoint(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// logSkippedRegion records a per-region listing that was skipped after a
// first-page error. The other regions' results are kept.
func logSkippedRegion(err error, service, region string) {
	if alicloudRegionSkippable(err) {
		log.Debug().Err(err).Str("region", region).
			Msgf("alicloud> skipping region with no %s access", service)
		return
	}
	log.Warn().Err(err).Str("region", region).
		Msgf("alicloud> skipping %s region after an unexpected error", service)
}

// alicloudTimeLayouts are the timestamp formats the newer Alibaba Cloud APIs
// return, from full RFC 3339 down to a bare date.
var alicloudTimeLayouts = []string{
	time.RFC3339,
	"2006-01-02T15:04:05Z",
	"2006-01-02T15:04Z",
	"2006-01-02 15:04:05",
	"2006-01-02",
}

// parseAlicloudTime parses an Alibaba Cloud timestamp string. A nil, empty, or
// unparseable value yields nil rather than a fabricated date.
func parseAlicloudTime(s *string) *time.Time {
	if s == nil {
		return nil
	}
	v := strings.TrimSpace(*s)
	if v == "" {
		return nil
	}
	for _, layout := range alicloudTimeLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// epochAuto converts an epoch timestamp that may be in seconds or in
// milliseconds into a time. APIs are not consistent about the unit, and a
// value in milliseconds read as seconds lands tens of thousands of years in
// the future, so anything above 1e12 (September 2001 in milliseconds) is taken
// as milliseconds. A nil or non-positive value yields nil.
func epochAuto(v *int64) *time.Time {
	if v == nil || *v <= 0 {
		return nil
	}
	var t time.Time
	if *v > 1e12 {
		t = time.UnixMilli(*v).UTC()
	} else {
		t = time.Unix(*v, 0).UTC()
	}
	return &t
}

// parseJSONStringList decodes an API value that carries a JSON array encoded
// as a string, such as `["0","1","23"]` or `[1,2]`, into its members as
// strings. An empty or undecodable value yields an empty list.
func parseJSONStringList(s *string) []string {
	res := []string{}
	if s == nil || strings.TrimSpace(*s) == "" {
		return res
	}
	var raw []any
	if err := json.Unmarshal([]byte(*s), &raw); err != nil {
		return res
	}
	for _, item := range raw {
		switch v := item.(type) {
		case string:
			if t := strings.TrimSpace(v); t != "" {
				res = append(res, t)
			}
		case float64:
			res = append(res, strconv.FormatFloat(v, 'f', -1, 64))
		}
	}
	return res
}

// parseJSONIntList decodes a JSON array encoded as a string into its integer
// members, dropping any member that is not a whole number.
func parseJSONIntList(s *string) []any {
	res := []any{}
	for _, item := range parseJSONStringList(s) {
		if n, err := strconv.ParseInt(item, 10, 64); err == nil {
			res = append(res, n)
		}
	}
	return res
}

// stringsToAny converts a []string into a []any for an MQL list field.
func stringsToAny(in []string) []any {
	res := make([]any, 0, len(in))
	for _, s := range in {
		res = append(res, s)
	}
	return res
}
