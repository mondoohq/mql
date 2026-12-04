// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"regexp"
)

// Compiled once for the two fields the metric-filter accessors select on,
// rather than recompiling on every call.
var (
	monitoredEventNameRe   = filterPatternValueRe("eventName")
	monitoredEventSourceRe = filterPatternValueRe("eventSource")
)

// filterPatternValueRe matches an equality selector in a CloudWatch Logs metric
// filter pattern — `$.<field> = <value>` — capturing the value whether it is
// quoted or bare. The `=` is not preceded by `!`, so `!=` selectors are
// excluded.
func filterPatternValueRe(field string) *regexp.Regexp {
	return regexp.MustCompile(`\$\.` + regexp.QuoteMeta(field) + `\s*=\s*(?:"([^"]*)"|([^\s)|&"]+))`)
}

// extractFilterPatternValues returns the distinct values a metric filter pattern
// selects via the `$.<field> = <value>` terms matched by re, preserving the
// order they appear. Inequality (`!=`) terms are ignored.
func extractFilterPatternValues(re *regexp.Regexp, pattern string) []string {
	matches := re.FindAllStringSubmatch(pattern, -1)
	res := []string{}
	seen := map[string]struct{}{}
	for _, m := range matches {
		v := m[1]
		if v == "" {
			v = m[2]
		}
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		res = append(res, v)
	}
	return res
}

func (a *mqlAwsCloudwatchLoggroupMetricsfilter) monitoredEventNames() ([]any, error) {
	pattern := a.GetFilterPattern()
	if pattern.Error != nil {
		return nil, pattern.Error
	}
	return toAnySlice(extractFilterPatternValues(monitoredEventNameRe, pattern.Data)), nil
}

func (a *mqlAwsCloudwatchLoggroupMetricsfilter) monitoredEventSources() ([]any, error) {
	pattern := a.GetFilterPattern()
	if pattern.Error != nil {
		return nil, pattern.Error
	}
	return toAnySlice(extractFilterPatternValues(monitoredEventSourceRe, pattern.Data)), nil
}

// isActiveSubscriptionArn reports whether an SNS subscription ARN belongs to a
// confirmed subscriber. SNS reports "PendingConfirmation" or "Deleted" in place
// of a real ARN for subscriptions that cannot receive notifications.
func isActiveSubscriptionArn(arn string) bool {
	return arn != "" && arn != "PendingConfirmation" && arn != "Deleted"
}

// alarmNotifiesActiveSubscriber reports whether an alarm notifies at least one
// confirmed SNS subscriber. An alarm whose actions are disabled notifies nobody,
// so its actions are not inspected. Actions that are not SNS topics (Auto
// Scaling policies, EC2 actions, Systems Manager OpsItems) are skipped, in every
// partition. subscriptionArns returns the subscription ARNs of one topic.
func alarmNotifiesActiveSubscriber(actionsEnabled bool, actionArns []string, subscriptionArns func(topicArn string) ([]string, error)) (bool, error) {
	if !actionsEnabled {
		return false, nil
	}
	for _, actionArn := range actionArns {
		if arnService(actionArn) != "sns" {
			continue
		}
		subs, err := subscriptionArns(actionArn)
		if err != nil {
			return false, err
		}
		for _, subArn := range subs {
			if isActiveSubscriptionArn(subArn) {
				return true, nil
			}
		}
	}
	return false, nil
}

// hasActiveAlarm reports whether any of the filter's metrics has an alarm with
// actions enabled that notifies a confirmed SNS subscriber. It walks metrics ->
// alarms -> SNS topic actions -> subscriptions.
func (a *mqlAwsCloudwatchLoggroupMetricsfilter) hasActiveAlarm() (bool, error) {
	metrics := a.GetMetrics()
	if metrics.Error != nil {
		return false, metrics.Error
	}
	for _, m := range metrics.Data {
		metric := m.(*mqlAwsCloudwatchMetric)
		alarms := metric.GetAlarms()
		if alarms.Error != nil {
			return false, alarms.Error
		}
		for _, al := range alarms.Data {
			alarm := al.(*mqlAwsCloudwatchMetricsalarm)
			enabled := alarm.GetActionsEnabled()
			if enabled.Error != nil {
				return false, enabled.Error
			}
			actions := alarm.GetActions()
			if actions.Error != nil {
				return false, actions.Error
			}
			actionArns := make([]string, 0, len(actions.Data))
			topics := make(map[string]*mqlAwsSnsTopic, len(actions.Data))
			for _, ac := range actions.Data {
				topic := ac.(*mqlAwsSnsTopic)
				arn := topic.GetArn()
				if arn.Error != nil {
					return false, arn.Error
				}
				actionArns = append(actionArns, arn.Data)
				topics[arn.Data] = topic
			}
			active, err := alarmNotifiesActiveSubscriber(enabled.Data, actionArns, func(topicArn string) ([]string, error) {
				subs := topics[topicArn].GetSubscriptions()
				if subs.Error != nil {
					return nil, subs.Error
				}
				res := make([]string, 0, len(subs.Data))
				for _, s := range subs.Data {
					subArn := s.(*mqlAwsSnsSubscription).GetArn()
					if subArn.Error != nil {
						return nil, subArn.Error
					}
					res = append(res, subArn.Data)
				}
				return res, nil
			})
			if err != nil {
				return false, err
			}
			if active {
				return true, nil
			}
		}
	}
	return false, nil
}
