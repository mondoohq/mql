// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"math"
	"strconv"
	"strings"
)

// Node types that start a workflow on a timetable. Cron and Interval are the
// predecessors of the Schedule Trigger; n8n 2 still runs them.
const (
	NodeTypeScheduleTrigger = "n8n-nodes-base.scheduleTrigger"
	NodeTypeCron            = "n8n-nodes-base.cron"
	NodeTypeInterval        = "n8n-nodes-base.interval"
)

// ScheduleUnitCron is the unit of a rule written as a cron expression.
const ScheduleUnitCron = "cron"

// ScheduleRule is one timetable of a schedule node. An empty Unit or
// CronExpression, a nil pointer, and a nil Weekdays mean the setting does not
// apply to the rule, the workflow does not set it, or an expression decides it.
type ScheduleRule struct {
	Unit           string
	Interval       *int64
	CronExpression string
	Hour           *int64
	Minute         *int64
	DayOfMonth     *int64
	Weekdays       []int64
}

func isScheduleNode(nodeType string) bool {
	switch nodeType {
	case NodeTypeScheduleTrigger, NodeTypeCron, NodeTypeInterval:
		return true
	}
	return false
}

// readScheduleRules reads the timetables of a schedule node. It returns nil
// for other node types and when an expression decides the whole list, which is
// not the same as an empty list: a schedule node without rules never runs.
//
// The editor leaves out parameters that keep their default, so the defaults of
// the node definitions fill in the unit and the interval. An unset hour or
// minute stays nil: depending on the version n8n runs at 0 or picks a value.
func readScheduleRules(nodeType string, params map[string]any) []ScheduleRule {
	switch nodeType {
	case NodeTypeScheduleTrigger:
		items, known := collection(params, "rule", "interval")
		if !known {
			return nil
		}
		if items == nil {
			// Without a rule the node runs once a day.
			items = []any{map[string]any{}}
		}
		return mapRules(items, triggerRule)
	case NodeTypeCron:
		items, known := collection(params, "triggerTimes", "item")
		if !known {
			return nil
		}
		return mapRules(items, cronNodeRule)
	case NodeTypeInterval:
		return []ScheduleRule{{
			Unit:     stringParam(params, "unit", "seconds"),
			Interval: intParam(params, "interval", ptr(1)),
		}}
	}
	return nil
}

// triggerRule reads one rule of a Schedule Trigger.
func triggerRule(p map[string]any) ScheduleRule {
	unit := stringParam(p, "field", "days")
	r := ScheduleRule{Unit: unit}
	switch unit {
	case "cronExpression":
		r.Unit = ScheduleUnitCron
		r.CronExpression = strings.TrimSpace(stringParam(p, "expression", ""))
		return r
	case "seconds":
		r.Interval = intParam(p, "secondsInterval", ptr(30))
		return r
	case "minutes":
		r.Interval = intParam(p, "minutesInterval", ptr(5))
		return r
	case "hours", "days", "weeks", "months":
		r.Interval = intParam(p, unit+"Interval", ptr(1))
	default:
		return r
	}

	r.Minute = intParam(p, "triggerAtMinute", nil)
	if unit != "hours" {
		r.Hour = intParam(p, "triggerAtHour", nil)
	}
	if unit == "months" {
		r.DayOfMonth = intParam(p, "triggerAtDayOfMonth", nil)
	}
	if unit == "weeks" {
		r.Weekdays = weekdaysParam(p, "triggerAtDay")
	}
	return r
}

// cronNodeRule reads one trigger time of the older Cron node.
func cronNodeRule(p map[string]any) ScheduleRule {
	var r ScheduleRule
	switch stringParam(p, "mode", "everyDay") {
	case "custom":
		r.Unit = ScheduleUnitCron
		r.CronExpression = strings.TrimSpace(stringParam(p, "cronExpression", "* * * * * *"))
		return r
	case "everyX":
		r.Unit = stringParam(p, "unit", "hours")
		r.Interval = intParam(p, "value", ptr(2))
		return r
	case "everyMinute":
		return ScheduleRule{Unit: "minutes", Interval: ptr(1)}
	case "everyHour":
		r.Unit = "hours"
	case "everyDay":
		r.Unit = "days"
	case "everyWeek":
		r.Unit = "weeks"
		if day := intParam(p, "weekday", ptr(1)); day != nil {
			r.Weekdays = []int64{*day}
		}
	case "everyMonth":
		r.Unit = "months"
		r.DayOfMonth = intParam(p, "dayOfMonth", ptr(1))
	default:
		return r
	}
	r.Interval = ptr(1)
	r.Minute = intParam(p, "minute", ptr(0))
	if r.Unit != "hours" {
		r.Hour = intParam(p, "hour", ptr(14))
	}
	return r
}

func mapRules(items []any, read func(map[string]any) ScheduleRule) []ScheduleRule {
	rules := make([]ScheduleRule, 0, len(items))
	for _, item := range items {
		// An item that is not an object is an expression: the rule exists,
		// but nothing about it is known.
		p, ok := item.(map[string]any)
		if !ok {
			rules = append(rules, ScheduleRule{})
			continue
		}
		rules = append(rules, read(p))
	}
	return rules
}

// collection reads the items of a collection parameter, stored as
// {name: {key: [...]}}. known is false when an expression stands in for the
// collection or its items; items is nil when they are not set.
func collection(params map[string]any, name, key string) (items []any, known bool) {
	raw, ok := params[name]
	if !ok || raw == nil {
		return nil, true
	}
	group, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	list, ok := group[key]
	if !ok || list == nil {
		return nil, true
	}
	items, ok = list.([]any)
	return items, ok
}

// intParam reads a whole number parameter, or the default when it is unset. A
// value that is not a whole number, such as an expression, reads as nil. The
// Cron node stores weekdays as strings, so digits in a string count.
func intParam(params map[string]any, key string, def *int64) *int64 {
	v, ok := params[key]
	if !ok || v == nil {
		return def
	}
	return wholeNumber(v)
}

func wholeNumber(v any) *int64 {
	switch n := v.(type) {
	case float64:
		if n != math.Trunc(n) || math.Abs(n) > 1<<53 {
			return nil
		}
		return ptr(int64(n))
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		if err != nil {
			return nil
		}
		return &i
	}
	return nil
}

// weekdaysParam reads the days a weekly rule runs on, 0 for Sunday. Sunday is
// the default. A list with a value that is not a number is not reported at
// all, since a shorter list would claim the rule skips a day.
func weekdaysParam(params map[string]any, key string) []int64 {
	v, ok := params[key]
	if !ok || v == nil {
		return []int64{0}
	}
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	days := make([]int64, 0, len(list))
	for _, item := range list {
		day := wholeNumber(item)
		if day == nil {
			return nil
		}
		days = append(days, *day)
	}
	return days
}

// runsOnSchedule reports whether any enabled node starts the workflow on a
// timetable. A node whose rules an expression decides counts.
func runsOnSchedule(nodes []nodeRecord) bool {
	for _, n := range nodes {
		if n.Disabled || !isScheduleNode(n.Type) {
			continue
		}
		if rules := readScheduleRules(n.Type, n.Parameters); rules == nil || len(rules) > 0 {
			return true
		}
	}
	return false
}

func ptr(v int64) *int64 { return &v }
