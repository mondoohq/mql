// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// setAnyList builds a resolved list field so a resource method can be exercised
// without a runtime: GetOrCompute returns a set value without calling compute.
func setAnyList(values ...string) plugin.TValue[[]any] {
	data := make([]any, 0, len(values))
	for _, v := range values {
		data = append(data, v)
	}
	return plugin.TValue[[]any]{Data: data, State: plugin.StateIsSet}
}

// equalsSelector builds a field selector matching field against values.
func equalsSelector(field string, values ...string) *mqlAwsCloudtrailTrailAdvancedEventSelectorFieldSelector {
	fs := &mqlAwsCloudtrailTrailAdvancedEventSelectorFieldSelector{}
	fs.Field = plugin.TValue[string]{Data: field, State: plugin.StateIsSet}
	fs.Equals = setAnyList(values...)
	fs.NotEquals = setAnyList()
	fs.StartsWith = setAnyList()
	fs.NotStartsWith = setAnyList()
	fs.EndsWith = setAnyList()
	fs.NotEndsWith = setAnyList()
	return fs
}

// notEqualsSelector builds a field selector excluding values from field.
func notEqualsSelector(field string, values ...string) *mqlAwsCloudtrailTrailAdvancedEventSelectorFieldSelector {
	fs := equalsSelector(field)
	fs.NotEquals = setAnyList(values...)
	return fs
}

func advancedSelector(fieldSelectors ...*mqlAwsCloudtrailTrailAdvancedEventSelectorFieldSelector) *mqlAwsCloudtrailTrailAdvancedEventSelector {
	data := make([]any, 0, len(fieldSelectors))
	for _, fs := range fieldSelectors {
		data = append(data, fs)
	}
	sel := &mqlAwsCloudtrailTrailAdvancedEventSelector{}
	sel.FieldSelectors = plugin.TValue[[]any]{Data: data, State: plugin.StateIsSet}
	return sel
}

func advancedSelectors(sels ...*mqlAwsCloudtrailTrailAdvancedEventSelector) []any {
	data := make([]any, 0, len(sels))
	for _, s := range sels {
		data = append(data, s)
	}
	return data
}

// TestAdvancedSelectorsCaptureAllManagementEvents covers the mechanism a trail
// configured through CloudFormation or Terraform uses. An advanced selector
// says what it captures through its field selectors rather than through a
// readWriteType enum: eventCategory Equals ["Management"] selects management
// events, and the selector captures both reads and writes unless it also
// constrains readOnly.
func TestAdvancedSelectorsCaptureAllManagementEvents(t *testing.T) {
	tests := []struct {
		name      string
		selectors []any
		expected  bool
	}{
		{
			name:      "no advanced selectors",
			selectors: nil,
			expected:  false,
		},
		{
			// The shape both CloudFormation and Terraform emit for a trail that
			// logs all management events.
			name:      "management with no readOnly constraint",
			selectors: advancedSelectors(advancedSelector(equalsSelector("eventCategory", "Management"))),
			expected:  true,
		},
		{
			name: "management restricted to read events",
			selectors: advancedSelectors(advancedSelector(
				equalsSelector("eventCategory", "Management"),
				equalsSelector("readOnly", "true"),
			)),
			expected: false,
		},
		{
			name: "management restricted to write events",
			selectors: advancedSelectors(advancedSelector(
				equalsSelector("eventCategory", "Management"),
				equalsSelector("readOnly", "false"),
			)),
			expected: false,
		},
		{
			// NotEquals narrows the selector just as Equals does, so it is not
			// capturing both directions either.
			name: "management with a negated readOnly constraint",
			selectors: advancedSelectors(advancedSelector(
				equalsSelector("eventCategory", "Management"),
				notEqualsSelector("readOnly", "true"),
			)),
			expected: false,
		},
		{
			name: "data events only",
			selectors: advancedSelectors(advancedSelector(
				equalsSelector("eventCategory", "Data"),
				equalsSelector("resources.type", "AWS::S3::Object"),
			)),
			expected: false,
		},
		{
			// A trail commonly carries several selectors; one that qualifies is
			// enough, and it must be found even when it is not the first.
			name: "a qualifying selector alongside a data selector",
			selectors: advancedSelectors(
				advancedSelector(
					equalsSelector("eventCategory", "Data"),
					equalsSelector("resources.type", "AWS::S3::Object"),
				),
				advancedSelector(equalsSelector("eventCategory", "Management")),
			),
			expected: true,
		},
		{
			name: "read-only and write-only management selectors do not combine",
			selectors: advancedSelectors(
				advancedSelector(
					equalsSelector("eventCategory", "Management"),
					equalsSelector("readOnly", "true"),
				),
				advancedSelector(
					equalsSelector("eventCategory", "Management"),
					equalsSelector("readOnly", "false"),
				),
			),
			expected: false,
		},
		{
			name:      "field name in a different case",
			selectors: advancedSelectors(advancedSelector(equalsSelector("eventcategory", "management"))),
			expected:  true,
		},
		{
			// A selector with no field selectors at all selects nothing this
			// predicate can vouch for.
			name:      "selector with no field selectors",
			selectors: advancedSelectors(advancedSelector()),
			expected:  false,
		},
		{
			// An empty field name must not be read as matching either name.
			name:      "field selector with no field name",
			selectors: advancedSelectors(advancedSelector(equalsSelector("", "Management"))),
			expected:  false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := advancedSelectorsCaptureAllManagementEvents(test.selectors)
			require.NoError(t, err)
			assert.Equal(t, test.expected, got)
		})
	}
}

func TestFieldSelectorConstrains(t *testing.T) {
	t.Run("no condition at all", func(t *testing.T) {
		got, err := fieldSelectorConstrains(equalsSelector("readOnly"))
		require.NoError(t, err)
		assert.False(t, got)
	})

	// Every match kind narrows the selector, so every one of them counts.
	for _, tc := range []struct {
		name string
		fs   *mqlAwsCloudtrailTrailAdvancedEventSelectorFieldSelector
	}{
		{"equals", equalsSelector("readOnly", "true")},
		{"notEquals", notEqualsSelector("readOnly", "true")},
		{"startsWith", func() *mqlAwsCloudtrailTrailAdvancedEventSelectorFieldSelector {
			fs := equalsSelector("readOnly")
			fs.StartsWith = setAnyList("t")
			return fs
		}()},
		{"endsWith", func() *mqlAwsCloudtrailTrailAdvancedEventSelectorFieldSelector {
			fs := equalsSelector("readOnly")
			fs.EndsWith = setAnyList("e")
			return fs
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := fieldSelectorConstrains(tc.fs)
			require.NoError(t, err)
			assert.True(t, got)
		})
	}
}

func TestContainsFold(t *testing.T) {
	assert.True(t, containsFold([]any{"Data", "Management"}, "Management"))
	assert.True(t, containsFold([]any{"management"}, "Management"))
	assert.False(t, containsFold([]any{"Data"}, "Management"))
	assert.False(t, containsFold(nil, "Management"))
	// A non-string element is not a match and must not panic.
	assert.False(t, containsFold([]any{42}, "Management"))
}

// classicDataSelector builds a classic event selector with one data resource
// per resource type, each selecting values.
func classicDataSelector(rw types.ReadWriteType, values []string, resourceTypes ...string) types.EventSelector {
	sel := types.EventSelector{ReadWriteType: rw}
	for _, t := range resourceTypes {
		sel.DataResources = append(sel.DataResources, types.DataResource{Type: &t, Values: values})
	}
	return sel
}

// fieldEquals builds an advanced field selector matching field against values.
func fieldEquals(field string, values ...string) types.AdvancedFieldSelector {
	return types.AdvancedFieldSelector{Field: &field, Equals: values}
}

func advancedDataSelector(fieldSelectors ...types.AdvancedFieldSelector) types.AdvancedEventSelector {
	return types.AdvancedEventSelector{FieldSelectors: fieldSelectors}
}

// TestSelectorsDataEventCoverage has no measured case: no AWS account was
// available, so every selector below is written from the CloudTrail API
// reference for EventSelector, DataResource and AdvancedFieldSelector.
func TestSelectorsDataEventCoverage(t *testing.T) {
	const (
		s3       = "AWS::S3::Object"
		lambda   = "AWS::Lambda::Function"
		dynamodb = "AWS::DynamoDB::Table"
	)
	allS3 := []string{"arn:aws:s3"}
	data := fieldEquals("eventCategory", "Data")
	field := func(name string) *string { return &name }
	includeManagement := true

	tests := []struct {
		name     string
		classic  []types.EventSelector
		advanced []types.AdvancedEventSelector
		want     dataEventCoverage
	}{
		{
			// Synthetic: a trail without selectors captures no data events; no target showed this.
			name: "no selectors",
			want: dataEventCoverage{},
		},
		{
			// Synthetic: readWriteType All is both directions; no target showed this.
			name:    "classic S3, All",
			classic: []types.EventSelector{classicDataSelector(types.ReadWriteTypeAll, allS3, s3)},
			want:    dataEventCoverage{s3Read: true, s3Write: true},
		},
		{
			// Synthetic: WriteOnly must not report reads; no target showed this.
			name:    "classic S3, WriteOnly",
			classic: []types.EventSelector{classicDataSelector(types.ReadWriteTypeWriteOnly, allS3, s3)},
			want:    dataEventCoverage{s3Write: true},
		},
		{
			// Synthetic: ReadOnly must not report writes; no target showed this.
			name:    "classic S3, ReadOnly",
			classic: []types.EventSelector{classicDataSelector(types.ReadWriteTypeReadOnly, allS3, s3)},
			want:    dataEventCoverage{s3Read: true},
		},
		{
			// Synthetic: a selector that sets no readWriteType has the API default All; no target showed this.
			name:    "classic S3, readWriteType unset",
			classic: []types.EventSelector{classicDataSelector("", allS3, s3)},
			want:    dataEventCoverage{s3Read: true, s3Write: true},
		},
		{
			// Synthetic: a value CloudTrail does not document is no direction; no target showed this.
			name:    "classic S3, unknown readWriteType",
			classic: []types.EventSelector{classicDataSelector("Sometimes", allS3, s3)},
			want:    dataEventCoverage{},
		},
		{
			// Synthetic: a read selector and a write selector add up across selectors; no target showed this.
			name: "classic S3, ReadOnly and WriteOnly in two selectors",
			classic: []types.EventSelector{
				classicDataSelector(types.ReadWriteTypeReadOnly, allS3, s3),
				classicDataSelector(types.ReadWriteTypeWriteOnly, []string{"arn:aws:s3:::audit-bucket/"}, s3),
			},
			want: dataEventCoverage{s3Read: true, s3Write: true},
		},
		{
			// Synthetic: one bucket is partial coverage and still counts; no target showed this.
			name:    "classic S3, one bucket",
			classic: []types.EventSelector{classicDataSelector(types.ReadWriteTypeAll, []string{"arn:aws:s3:::audit-bucket/"}, s3)},
			want:    dataEventCoverage{s3Read: true, s3Write: true},
		},
		{
			// Synthetic: a data resource without values selects no resource; no target showed this.
			name:    "classic S3, no values",
			classic: []types.EventSelector{classicDataSelector(types.ReadWriteTypeAll, nil, s3)},
			want:    dataEventCoverage{},
		},
		{
			// Synthetic: a data resource without a type is skipped, not dereferenced; no target showed this.
			name:    "classic, data resource without a type",
			classic: []types.EventSelector{{ReadWriteType: types.ReadWriteTypeAll, DataResources: []types.DataResource{{Values: allS3}}}},
			want:    dataEventCoverage{},
		},
		{
			// Synthetic: Lambda and DynamoDB are told apart from S3 and from each other; no target showed this.
			name:    "classic Lambda and DynamoDB",
			classic: []types.EventSelector{classicDataSelector(types.ReadWriteTypeWriteOnly, []string{"arn:aws:lambda"}, lambda, dynamodb)},
			want:    dataEventCoverage{lambda: true, dynamodb: true},
		},
		{
			// Synthetic: only Lambda; DynamoDB must stay false; no target showed this.
			name:    "classic Lambda only",
			classic: []types.EventSelector{classicDataSelector(types.ReadWriteTypeAll, []string{"arn:aws:lambda"}, lambda)},
			want:    dataEventCoverage{lambda: true},
		},
		{
			// Synthetic: a management-only classic selector has no data resources; no target showed this.
			name:    "classic management events only",
			classic: []types.EventSelector{{ReadWriteType: types.ReadWriteTypeAll, IncludeManagementEvents: &includeManagement}},
			want:    dataEventCoverage{},
		},
		{
			// Synthetic: an advanced selector with no readOnly condition covers both directions; no target showed this.
			name:     "advanced S3, no readOnly",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, fieldEquals("resources.type", s3))},
			want:     dataEventCoverage{s3Read: true, s3Write: true},
		},
		{
			// Synthetic: readOnly equals true is reads only; no target showed this.
			name:     "advanced S3, readOnly true",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, fieldEquals("resources.type", s3), fieldEquals("readOnly", "true"))},
			want:     dataEventCoverage{s3Read: true},
		},
		{
			// Synthetic: readOnly equals false is writes only; no target showed this.
			name:     "advanced S3, readOnly false",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, fieldEquals("resources.type", s3), fieldEquals("readOnly", "false"))},
			want:     dataEventCoverage{s3Write: true},
		},
		{
			// Synthetic: a negated readOnly leaves out the named direction; no target showed this.
			name: "advanced S3, readOnly notEquals true",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, fieldEquals("resources.type", s3),
				types.AdvancedFieldSelector{Field: field("readOnly"), NotEquals: []string{"true"}})},
			want: dataEventCoverage{s3Write: true},
		},
		{
			// Synthetic: a bucket ARN prefix is partial coverage and still counts; no target showed this.
			name: "advanced S3, resources.ARN startsWith one bucket",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, fieldEquals("resources.type", s3),
				types.AdvancedFieldSelector{Field: field("resources.ARN"), StartsWith: []string{"arn:aws:s3:::audit-bucket/"}})},
			want: dataEventCoverage{s3Read: true, s3Write: true},
		},
		{
			// Synthetic: an exact object ARN is partial coverage and still counts; no target showed this.
			name: "advanced S3, resources.ARN equals, write only",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, fieldEquals("resources.type", s3),
				fieldEquals("resources.ARN", "arn:aws:s3:::audit-bucket/key"), fieldEquals("readOnly", "false"))},
			want: dataEventCoverage{s3Write: true},
		},
		{
			// Synthetic: a management selector is not a data selector; no target showed this.
			name:     "advanced management events",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(fieldEquals("eventCategory", "Management"))},
			want:     dataEventCoverage{},
		},
		{
			// Synthetic: network activity events are not data events, whatever else the selector names; no target showed this.
			name: "advanced network activity events",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(fieldEquals("eventCategory", "NetworkActivity"),
				fieldEquals("eventSource", "s3.amazonaws.com"), fieldEquals("resources.type", s3))},
			want: dataEventCoverage{},
		},
		{
			// Synthetic: a selector with no eventCategory is not vouched for as a data selector; no target showed this.
			name:     "advanced, no eventCategory",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(fieldEquals("resources.type", s3))},
			want:     dataEventCoverage{},
		},
		{
			// Synthetic: a negated eventCategory names no category; no target showed this.
			name: "advanced, eventCategory notEquals Management",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(
				types.AdvancedFieldSelector{Field: field("eventCategory"), NotEquals: []string{"Management"}}, fieldEquals("resources.type", s3))},
			want: dataEventCoverage{},
		},
		{
			// Synthetic: notEquals on resources.type is not a match for the type it excludes; no target showed this.
			name: "advanced, resources.type notEquals S3",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data,
				types.AdvancedFieldSelector{Field: field("resources.type"), NotEquals: []string{s3}})},
			want: dataEventCoverage{},
		},
		{
			// Synthetic: excluding Lambda names no other type either, so nothing is captured; no target showed this.
			name: "advanced, resources.type notEquals Lambda",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data,
				types.AdvancedFieldSelector{Field: field("resources.type"), NotEquals: []string{lambda}})},
			want: dataEventCoverage{},
		},
		{
			// Synthetic: a type both named and excluded in one selector matches nothing; no target showed this.
			name: "advanced, resources.type equals and notEquals S3",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, fieldEquals("resources.type", s3),
				types.AdvancedFieldSelector{Field: field("resources.type"), NotEquals: []string{s3}})},
			want: dataEventCoverage{},
		},
		{
			// Synthetic: a data selector for another resource type is none of the three; no target showed this.
			name:     "advanced, another resource type",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, fieldEquals("resources.type", "AWS::S3::AccessPoint"))},
			want:     dataEventCoverage{},
		},
		{
			// Synthetic: a data selector without resources.type names no type; no target showed this.
			name:     "advanced, no resources.type",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data)},
			want:     dataEventCoverage{},
		},
		{
			// Synthetic: Lambda and DynamoDB selectors beside a management selector; no target showed this.
			name: "advanced Lambda and DynamoDB in separate selectors",
			advanced: []types.AdvancedEventSelector{
				advancedDataSelector(fieldEquals("eventCategory", "Management")),
				advancedDataSelector(data, fieldEquals("resources.type", lambda)),
				advancedDataSelector(data, fieldEquals("resources.type", dynamodb), fieldEquals("readOnly", "false")),
			},
			want: dataEventCoverage{lambda: true, dynamodb: true},
		},
		{
			// Synthetic: a read selector and a write selector add up across selectors; no target showed this.
			name: "advanced S3, read and write in two selectors",
			advanced: []types.AdvancedEventSelector{
				advancedDataSelector(data, fieldEquals("resources.type", s3), fieldEquals("readOnly", "true")),
				advancedDataSelector(data, fieldEquals("resources.type", s3), fieldEquals("readOnly", "false")),
			},
			want: dataEventCoverage{s3Read: true, s3Write: true},
		},
		{
			// Synthetic: field names and values in another case, as the management predicate accepts; no target showed this.
			name:     "advanced S3, different case",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(fieldEquals("EventCategory", "data"), fieldEquals("Resources.Type", "aws::s3::object"), fieldEquals("READONLY", "True"))},
			want:     dataEventCoverage{s3Read: true},
		},
		{
			// Synthetic: a field selector without a field name is skipped, not dereferenced; no target showed this.
			name:     "advanced, field selector without a field",
			advanced: []types.AdvancedEventSelector{advancedDataSelector(data, types.AdvancedFieldSelector{Equals: []string{s3}})},
			want:     dataEventCoverage{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, selectorsDataEventCoverage(tc.classic, tc.advanced))
		})
	}
}

func TestAdvancedFieldSelectorMatches(t *testing.T) {
	const bucket = "arn:aws:s3:::audit-bucket/logs/a.json"
	for _, tc := range []struct {
		name string
		fs   types.AdvancedFieldSelector
		want bool
	}{
		// Synthetic: each operator alone, accepting and rejecting; no target showed these.
		{"no condition", types.AdvancedFieldSelector{}, true},
		{"equals, one of the values", types.AdvancedFieldSelector{Equals: []string{"other", bucket}}, true},
		{"equals, none of the values", types.AdvancedFieldSelector{Equals: []string{"other"}}, false},
		{"startsWith hit", types.AdvancedFieldSelector{StartsWith: []string{"arn:aws:s3:::audit-bucket/"}}, true},
		{"startsWith miss", types.AdvancedFieldSelector{StartsWith: []string{"arn:aws:s3:::other/"}}, false},
		{"endsWith hit", types.AdvancedFieldSelector{EndsWith: []string{".json"}}, true},
		{"endsWith miss", types.AdvancedFieldSelector{EndsWith: []string{".csv"}}, false},
		{"notEquals hit", types.AdvancedFieldSelector{NotEquals: []string{bucket}}, false},
		{"notEquals miss", types.AdvancedFieldSelector{NotEquals: []string{"other"}}, true},
		{"notStartsWith hit", types.AdvancedFieldSelector{NotStartsWith: []string{"arn:aws:s3"}}, false},
		{"notStartsWith miss", types.AdvancedFieldSelector{NotStartsWith: []string{"arn:aws:lambda"}}, true},
		{"notEndsWith hit", types.AdvancedFieldSelector{NotEndsWith: []string{".json"}}, false},
		{"notEndsWith miss", types.AdvancedFieldSelector{NotEndsWith: []string{".csv"}}, true},
		// Synthetic: operators combine as a conjunction; no target showed this.
		{"startsWith hit, notEndsWith hit", types.AdvancedFieldSelector{StartsWith: []string{"arn:aws:s3"}, NotEndsWith: []string{".json"}}, false},
		{"startsWith hit, endsWith hit", types.AdvancedFieldSelector{StartsWith: []string{"arn:aws:s3"}, EndsWith: []string{".json"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, advancedFieldSelectorMatches(tc.fs, bucket))
		})
	}
}

// TestTrailDataEventPredicates checks that each predicate reads its own flag of
// the coverage, and that a failed selector read is an error on every one of
// them instead of a false.
func TestTrailDataEventPredicates(t *testing.T) {
	trail := func(resp *cloudtrail.GetEventSelectorsOutput) *mqlAwsCloudtrailTrail {
		tr := &mqlAwsCloudtrailTrail{}
		tr.EventSelectorEntries = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
		tr.AdvancedEventSelectors = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
		tr.cachedEventSelectors = resp
		return tr
	}
	predicates := func(tr *mqlAwsCloudtrailTrail) map[string]func() (bool, error) {
		return map[string]func() (bool, error){
			"s3":       tr.capturesS3DataEvents,
			"s3Read":   tr.capturesS3ReadDataEvents,
			"s3Write":  tr.capturesS3WriteDataEvents,
			"lambda":   tr.capturesLambdaDataEvents,
			"dynamodb": tr.capturesDynamodbDataEvents,
		}
	}
	data := fieldEquals("eventCategory", "Data")

	for _, tc := range []struct {
		name string
		resp *cloudtrail.GetEventSelectorsOutput
		want map[string]bool
	}{
		{
			// Synthetic: write-only S3 selector, classic; no target showed this.
			name: "classic S3 writes",
			resp: &cloudtrail.GetEventSelectorsOutput{EventSelectors: []types.EventSelector{
				classicDataSelector(types.ReadWriteTypeWriteOnly, []string{"arn:aws:s3"}, "AWS::S3::Object"),
			}},
			want: map[string]bool{"s3": true, "s3Read": false, "s3Write": true, "lambda": false, "dynamodb": false},
		},
		{
			// Synthetic: read-only S3 selector, advanced; no target showed this.
			name: "advanced S3 reads",
			resp: &cloudtrail.GetEventSelectorsOutput{AdvancedEventSelectors: []types.AdvancedEventSelector{
				advancedDataSelector(data, fieldEquals("resources.type", "AWS::S3::Object"), fieldEquals("readOnly", "true")),
			}},
			want: map[string]bool{"s3": true, "s3Read": true, "s3Write": false, "lambda": false, "dynamodb": false},
		},
		{
			// Synthetic: Lambda only; no target showed this.
			name: "advanced Lambda",
			resp: &cloudtrail.GetEventSelectorsOutput{AdvancedEventSelectors: []types.AdvancedEventSelector{
				advancedDataSelector(data, fieldEquals("resources.type", "AWS::Lambda::Function")),
			}},
			want: map[string]bool{"s3": false, "s3Read": false, "s3Write": false, "lambda": true, "dynamodb": false},
		},
		{
			// Synthetic: DynamoDB only; no target showed this.
			name: "classic DynamoDB",
			resp: &cloudtrail.GetEventSelectorsOutput{EventSelectors: []types.EventSelector{
				classicDataSelector(types.ReadWriteTypeAll, []string{"arn:aws:dynamodb"}, "AWS::DynamoDB::Table"),
			}},
			want: map[string]bool{"s3": false, "s3Read": false, "s3Write": false, "lambda": false, "dynamodb": true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, predicate := range predicates(trail(tc.resp)) {
				got, err := predicate()
				require.NoError(t, err, name)
				assert.Equal(t, tc.want[name], got, name)
			}
		})
	}

	// Synthetic: the selectors could not be read, as on a denied
	// GetEventSelectors call; no target showed this. The response that would
	// answer true is present, so only the error check keeps the predicates
	// from answering.
	for _, failed := range []string{"eventSelectorEntries", "advancedEventSelectors"} {
		t.Run("selectors unreadable: "+failed, func(t *testing.T) {
			denied := trailDeniedErr()
			tr := trail(&cloudtrail.GetEventSelectorsOutput{EventSelectors: []types.EventSelector{
				classicDataSelector(types.ReadWriteTypeAll, []string{"arn:aws:s3"}, "AWS::S3::Object", "AWS::Lambda::Function", "AWS::DynamoDB::Table"),
			}})
			unreadable := plugin.TValue[[]any]{Error: denied, State: plugin.StateIsSet | plugin.StateIsNull}
			if failed == "eventSelectorEntries" {
				tr.EventSelectorEntries = unreadable
			} else {
				tr.AdvancedEventSelectors = unreadable
			}
			for name, predicate := range predicates(tr) {
				got, err := predicate()
				assert.ErrorIs(t, err, denied, name)
				assert.False(t, got, name)
			}
		})
	}
}
