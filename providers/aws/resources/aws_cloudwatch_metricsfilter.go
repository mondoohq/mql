// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
)

// filterPatternEqualityValues returns the distinct values that `$.<field> = <value>`
// terms compare against, in the order they appear. Inequality (`!=`) terms are
// ignored.
func filterPatternEqualityValues(terms []filterPatternTerm, field string) []string {
	res := []string{}
	seen := map[string]struct{}{}
	for _, t := range terms {
		if t.Field != field || t.Op != "=" || t.Value == "" {
			continue
		}
		if _, ok := seen[t.Value]; ok {
			continue
		}
		seen[t.Value] = struct{}{}
		res = append(res, t.Value)
	}
	return res
}

// patternTerms parses the filter's pattern. A JSON pattern that does not parse
// is reported as malformed data rather than as a pattern without terms.
func (a *mqlAwsCloudwatchLoggroupMetricsfilter) patternTerms() ([]filterPatternTerm, error) {
	pattern := a.GetFilterPattern()
	if pattern.Error != nil {
		return nil, pattern.Error
	}
	terms, err := parseFilterPatternTerms(pattern.Data)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("metric filter %q: %w", a.FilterName.Data, err))
	}
	return terms, nil
}

func (a *mqlAwsCloudwatchLoggroupMetricsfilter) isJsonPattern() (bool, error) {
	pattern := a.GetFilterPattern()
	if pattern.Error != nil {
		return false, pattern.Error
	}
	return isJSONFilterPattern(pattern.Data), nil
}

func (a *mqlAwsCloudwatchLoggroupMetricsfilter) selectors() ([]any, error) {
	terms, err := a.patternTerms()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(terms))
	for i, t := range terms {
		r, err := CreateResource(a.MqlRuntime, "aws.cloudwatch.loggroup.metricsfilter.selector", map[string]*llx.RawData{
			"__id":  llx.StringData(a.Id.Data + "/selector/" + strconv.Itoa(i)),
			"field": llx.StringData(t.Field),
			"op":    llx.StringData(t.Op),
			"value": llx.StringData(t.Value),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsCloudwatchLoggroupMetricsfilter) monitoredEventNames() ([]any, error) {
	terms, err := a.patternTerms()
	if err != nil {
		return nil, err
	}
	return toAnySlice(filterPatternEqualityValues(terms, "eventName")), nil
}

func (a *mqlAwsCloudwatchLoggroupMetricsfilter) monitoredEventSources() ([]any, error) {
	terms, err := a.patternTerms()
	if err != nil {
		return nil, err
	}
	return toAnySlice(filterPatternEqualityValues(terms, "eventSource")), nil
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

// filterPatternTerm is one comparison term of a CloudWatch Logs JSON filter
// pattern, such as `$.userIdentity.type = "Root"` or
// `$.userIdentity.invokedBy NOT EXISTS`.
type filterPatternTerm struct {
	// Field is the property selector without its leading `$.`, as written
	// (`userIdentity.type`, `arrayKey[0]`, `['cluster.name']`, `*`).
	Field string
	// Op is one of =, !=, >, <, >=, <=, NOT EXISTS, IS NULL, IS TRUE, IS FALSE.
	// Keyword operators are reported in upper case.
	Op string
	// Value is the compared value: a quoted string without its quotes and with
	// `\"` and `\\` unescaped, a bare value verbatim (wildcards included), or a
	// regular expression verbatim with its surrounding `%`. Empty for the
	// keyword operators.
	Value string
}

// isJSONFilterPattern reports whether a filter pattern is a JSON pattern, that
// is, enclosed in curly braces. Plain-text, regex and space-delimited (`[...]`)
// patterns are not.
func isJSONFilterPattern(pattern string) bool {
	p := strings.TrimSpace(pattern)
	return len(p) >= 2 && p[0] == '{' && p[len(p)-1] == '}'
}

// parseFilterPatternTerms returns the comparison terms of a JSON filter
// pattern in the order they are written. The && / || structure and
// parentheses are validated but not kept. A pattern that is not a JSON pattern
// has no terms and returns nil without an error.
//
// Grammar, following the CloudWatch Logs filter pattern syntax:
//
//	pattern := "{" or "}"
//	or      := and { "||" and }
//	and     := unary { "&&" unary }
//	unary   := "(" or ")" | term
//	term    := selector ( binop value | "NOT" "EXISTS" | "IS" ( "NULL" | "TRUE" | "FALSE" ) )
//	binop   := "=" | "!=" | ">" | "<" | ">=" | "<="
//	value   := '"' chars '"' | "%" regex "%" | bare
func parseFilterPatternTerms(pattern string) ([]filterPatternTerm, error) {
	if !isJSONFilterPattern(pattern) {
		return nil, nil
	}
	p := strings.TrimSpace(pattern)
	fp := &filterPatternParser{src: p[1 : len(p)-1]}
	fp.skipSpace()
	if fp.eof() {
		return nil, errors.New("empty JSON filter pattern")
	}
	if err := fp.parseOr(); err != nil {
		return nil, err
	}
	fp.skipSpace()
	if !fp.eof() {
		return nil, fp.errorf("unexpected %q", fp.src[fp.pos:])
	}
	return fp.terms, nil
}

type filterPatternParser struct {
	src   string
	pos   int
	terms []filterPatternTerm
}

func (p *filterPatternParser) eof() bool { return p.pos >= len(p.src) }

func (p *filterPatternParser) errorf(format string, args ...any) error {
	return fmt.Errorf("invalid JSON filter pattern at offset %d: %s", p.pos+1, fmt.Sprintf(format, args...))
}

func (p *filterPatternParser) skipSpace() {
	for !p.eof() && isFilterPatternSpace(p.src[p.pos]) {
		p.pos++
	}
}

// consume skips whitespace and advances past lit if the input continues with it.
func (p *filterPatternParser) consume(lit string) bool {
	p.skipSpace()
	if strings.HasPrefix(p.src[p.pos:], lit) {
		p.pos += len(lit)
		return true
	}
	return false
}

func (p *filterPatternParser) parseOr() error {
	if err := p.parseAnd(); err != nil {
		return err
	}
	for p.consume("||") {
		if err := p.parseAnd(); err != nil {
			return err
		}
	}
	return nil
}

func (p *filterPatternParser) parseAnd() error {
	if err := p.parseUnary(); err != nil {
		return err
	}
	for p.consume("&&") {
		if err := p.parseUnary(); err != nil {
			return err
		}
	}
	return nil
}

func (p *filterPatternParser) parseUnary() error {
	if p.consume("(") {
		if err := p.parseOr(); err != nil {
			return err
		}
		if !p.consume(")") {
			return p.errorf("missing )")
		}
		return nil
	}
	return p.parseTerm()
}

func (p *filterPatternParser) parseTerm() error {
	field, err := p.parseSelector()
	if err != nil {
		return err
	}
	p.skipSpace()
	for _, op := range []string{"!=", ">=", "<=", "=", ">", "<"} {
		if strings.HasPrefix(p.src[p.pos:], op) {
			p.pos += len(op)
			value, err := p.parseValue()
			if err != nil {
				return err
			}
			p.terms = append(p.terms, filterPatternTerm{Field: field, Op: op, Value: value})
			return nil
		}
	}
	op, err := p.parseKeywordOp()
	if err != nil {
		return err
	}
	p.terms = append(p.terms, filterPatternTerm{Field: field, Op: op})
	return nil
}

// parseSelector reads `$.<selector>` and returns the selector without `$.`.
// Brackets may hold single-quoted names containing any character, such as
// `$.['cluster.name']`.
func (p *filterPatternParser) parseSelector() (string, error) {
	p.skipSpace()
	if !strings.HasPrefix(p.src[p.pos:], "$.") {
		return "", p.errorf("expected a $. property selector")
	}
	p.pos += 2
	start := p.pos
	for !p.eof() {
		c := p.src[p.pos]
		if c == '[' {
			end, err := p.bracketEnd()
			if err != nil {
				return "", err
			}
			p.pos = end
			continue
		}
		if isFilterPatternSpace(c) || strings.IndexByte("=!<>()&|\"%", c) >= 0 {
			break
		}
		p.pos++
	}
	if p.pos == start {
		return "", p.errorf("empty property selector")
	}
	return p.src[start:p.pos], nil
}

// bracketEnd returns the offset just past the `]` that closes the `[` at the
// current position, skipping over single-quoted names.
func (p *filterPatternParser) bracketEnd() (int, error) {
	inQuote := false
	for i := p.pos + 1; i < len(p.src); i++ {
		switch c := p.src[i]; {
		case c == '\'':
			inQuote = !inQuote
		case c == ']' && !inQuote:
			return i + 1, nil
		}
	}
	return 0, p.errorf("missing ] in property selector")
}

func (p *filterPatternParser) parseKeywordOp() (string, error) {
	first := strings.ToUpper(p.word())
	switch first {
	case "NOT":
		if strings.ToUpper(p.word()) == "EXISTS" {
			return "NOT EXISTS", nil
		}
		return "", p.errorf("expected EXISTS after NOT")
	case "IS":
		switch second := strings.ToUpper(p.word()); second {
		case "NULL", "TRUE", "FALSE":
			return "IS " + second, nil
		}
		return "", p.errorf("expected NULL, TRUE or FALSE after IS")
	case "":
		return "", p.errorf("expected an operator")
	}
	return "", p.errorf("unknown operator %q", first)
}

// word skips whitespace and reads a run of ASCII letters.
func (p *filterPatternParser) word() string {
	p.skipSpace()
	start := p.pos
	for !p.eof() {
		c := p.src[p.pos]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			break
		}
		p.pos++
	}
	return p.src[start:p.pos]
}

func (p *filterPatternParser) parseValue() (string, error) {
	p.skipSpace()
	if p.eof() {
		return "", p.errorf("missing value")
	}
	switch p.src[p.pos] {
	case '"':
		return p.quotedValue()
	case '%':
		return p.regexValue()
	}
	start := p.pos
	for !p.eof() {
		c := p.src[p.pos]
		if isFilterPatternSpace(c) || strings.IndexByte("()&|{}\"", c) >= 0 {
			break
		}
		p.pos++
	}
	if p.pos == start {
		return "", p.errorf("missing value")
	}
	return p.src[start:p.pos], nil
}

// quotedValue reads a double-quoted string, unescaping `\"` and `\\`. Other
// backslash sequences are kept as written.
func (p *filterPatternParser) quotedValue() (string, error) {
	var b strings.Builder
	for i := p.pos + 1; i < len(p.src); i++ {
		c := p.src[i]
		switch {
		case c == '\\' && i+1 < len(p.src) && (p.src[i+1] == '"' || p.src[i+1] == '\\'):
			b.WriteByte(p.src[i+1])
			i++
		case c == '"':
			p.pos = i + 1
			return b.String(), nil
		default:
			b.WriteByte(c)
		}
	}
	return "", p.errorf("unterminated quoted value")
}

// regexValue reads a `%...%` regular expression and returns it with its
// percent signs, so it stays distinguishable from a literal. A backslash
// escapes the next character.
func (p *filterPatternParser) regexValue() (string, error) {
	for i := p.pos + 1; i < len(p.src); i++ {
		switch p.src[i] {
		case '\\':
			i++
		case '%':
			v := p.src[p.pos : i+1]
			p.pos = i + 1
			return v, nil
		}
	}
	return "", p.errorf("unterminated regular expression")
}

func isFilterPatternSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
