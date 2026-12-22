// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	qstypes "github.com/aws/aws-sdk-go-v2/service/quicksight/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuicksightPages(t *testing.T) {
	walk := func(next map[string]string) []string {
		seen := []string{}
		require.NoError(t, quicksightPages(func(token *string) (*string, error) {
			cur := aws.ToString(token)
			seen = append(seen, cur)
			require.Less(t, len(seen), 10, "the walk does not end")
			if n, ok := next[cur]; ok {
				return &n, nil
			}
			return nil, nil
		}))
		return seen
	}
	// Synthetic: every page is read, with the token of the one before.
	assert.Equal(t, []string{"", "a", "b"}, walk(map[string]string{"": "a", "a": "b"}))
	// Synthetic: an empty token ends the walk like an absent one.
	assert.Equal(t, []string{""}, walk(map[string]string{"": ""}))
	// Synthetic: a cursor that does not advance ends the walk.
	assert.Equal(t, []string{"", "a"}, walk(map[string]string{"": "a", "a": "a"}))

	// Synthetic: an error stops the walk and is returned.
	boom := errors.New("boom")
	assert.ErrorIs(t, quicksightPages(func(*string) (*string, error) { return nil, boom }), boom)
}

func TestQuicksightDataSetScheduleArgs(t *testing.T) {
	start := time.Date(2026, 3, 1, 6, 0, 0, 0, time.UTC)
	// Synthetic: a weekly full refresh.
	args := quicksightDataSetScheduleArgs("arn:ds", qstypes.RefreshSchedule{
		ScheduleId:         aws.String("s1"),
		RefreshType:        qstypes.IngestionTypeFullRefresh,
		StartAfterDateTime: &start,
		ScheduleFrequency: &qstypes.RefreshFrequency{
			Interval:     qstypes.RefreshIntervalWeekly,
			TimeOfTheDay: aws.String("06:30"),
			Timezone:     aws.String("Europe/Berlin"),
			RefreshOnDay: &qstypes.ScheduleRefreshOnEntity{DayOfWeek: qstypes.DayOfWeekMonday},
		},
	})
	assert.Equal(t, "arn:ds/refreshSchedule/s1", args["__id"].Value)
	assert.Equal(t, "FULL_REFRESH", args["refreshType"].Value)
	assert.Equal(t, "WEEKLY", args["interval"].Value)
	assert.Equal(t, "MONDAY", args["dayOfWeek"].Value)
	assert.Equal(t, "06:30", args["timeOfDay"].Value)
	assert.Equal(t, "Europe/Berlin", args["timezone"].Value)
	assert.Equal(t, &start, args["startsAt"].Value)
	assert.Nil(t, args["dayOfMonth"].Value)

	// Synthetic: an hourly schedule has no day, and a missing frequency or
	// start time stays null.
	args = quicksightDataSetScheduleArgs("arn:ds", qstypes.RefreshSchedule{ScheduleId: aws.String("s2")})
	assert.Nil(t, args["interval"].Value)
	assert.Nil(t, args["dayOfWeek"].Value)
	assert.Nil(t, args["startsAt"].Value)
}

func TestQuicksightKnowledgeBaseScheduleArgs(t *testing.T) {
	// Synthetic: an enabled monthly schedule on the last day of the month.
	args := quicksightKnowledgeBaseScheduleArgs("arn:kb", qstypes.KnowledgeBaseRefreshScheduleSummary{
		ScheduleId: aws.String("s1"),
		State:      qstypes.ScheduleStateEnabled,
		ScheduleFrequency: &qstypes.KnowledgeBaseRefreshFrequency{
			Interval:     qstypes.KbRefreshIntervalMonthly,
			RefreshOnDay: &qstypes.KnowledgeBaseScheduleRefreshOnEntity{DayOfMonth: aws.String("LAST_DAY_OF_MONTH")},
		},
	})
	assert.Equal(t, "arn:kb/refreshSchedule/s1", args["__id"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "MONTHLY", args["interval"].Value)
	assert.Equal(t, "LAST_DAY_OF_MONTH", args["dayOfMonth"].Value)
	assert.Nil(t, args["dayOfWeek"].Value)

	// Synthetic: disabled is false, and an unreported state is null.
	args = quicksightKnowledgeBaseScheduleArgs("arn:kb", qstypes.KnowledgeBaseRefreshScheduleSummary{State: qstypes.ScheduleStateDisabled})
	assert.Equal(t, false, args["enabled"].Value)
	args = quicksightKnowledgeBaseScheduleArgs("arn:kb", qstypes.KnowledgeBaseRefreshScheduleSummary{})
	assert.Nil(t, args["enabled"].Value)
}

func TestQuicksightTopicScheduleArgs(t *testing.T) {
	// Synthetic: one schedule per dataset, identified by the dataset.
	args := quicksightTopicScheduleArgs("arn:topic", qstypes.TopicRefreshScheduleSummary{
		DatasetId: aws.String("ds1"),
		RefreshSchedule: &qstypes.TopicRefreshSchedule{
			IsEnabled:         aws.Bool(false),
			TopicScheduleType: qstypes.TopicScheduleTypeDaily,
			RepeatAt:          aws.String("07:00"),
		},
	})
	assert.Equal(t, "arn:topic/refreshSchedule/ds1", args["__id"].Value)
	assert.Equal(t, false, args["enabled"].Value)
	assert.Equal(t, false, args["basedOnSpiceSchedule"].Value)
	assert.Equal(t, "DAILY", args["interval"].Value)
	assert.Equal(t, "07:00", args["repeatOn"].Value)
	assert.Nil(t, args["startsAt"].Value)

	// Synthetic: without a definition nothing is claimed about the schedule,
	// and the dataset ARN stands in for a missing ID.
	args = quicksightTopicScheduleArgs("arn:topic", qstypes.TopicRefreshScheduleSummary{DatasetArn: aws.String("arn:ds2")})
	assert.Equal(t, "arn:topic/refreshSchedule/arn:ds2", args["__id"].Value)
	assert.Nil(t, args["enabled"].Value)
	assert.Nil(t, args["basedOnSpiceSchedule"].Value)
}
