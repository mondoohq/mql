// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/polly"
	pollytypes "github.com/aws/aws-sdk-go-v2/service/polly/types"
	"github.com/aws/smithy-go"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsPolly) id() (string, error) {
	return "aws.polly", nil
}

func pollyTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Polly(region).ListTagsForResource(context.Background(), &polly.ListTagsForResourceInput{
		ResourceArn: &resourceArn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("polly:ListTagsForResource"))
		}
		return nil, err
	}
	return toInterfaceMap(out.Tags), nil
}

// pollyLexiconArn returns the lexicon ARN the API reported, or builds it from
// the documented layout arn:aws:polly:<region>:<account>:lexicon/<name> when
// the list response leaves it out.
func pollyLexiconArn(reported *string, region, accountID, name string) string {
	if reported != nil && *reported != "" {
		return *reported
	}
	return fmt.Sprintf("arn:%s:polly:%s:%s:lexicon/%s", kmsPartitionForRegion(region), region, accountID, name)
}

// ---------------------------------------------------------------------------
// lexicons

func (a *mqlAwsPolly) lexicons() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "polly", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Polly(region)
		res := []any{}
		var nextToken *string
		for {
			page, err := svc.ListLexicons(ctx, &polly.ListLexiconsInput{NextToken: nextToken})
			if err != nil {
				return nil, err
			}
			for _, l := range page.Lexicons {
				name := convert.ToValue(l.Name)
				if name == "" {
					continue
				}
				attrs := l.Attributes
				if attrs == nil {
					attrs = &pollytypes.LexiconAttributes{}
				}
				lexiconArn := pollyLexiconArn(attrs.LexiconArn, region, conn.AccountId(), name)
				mqlLexicon, err := CreateResource(a.MqlRuntime, ResourceAwsPollyLexicon, map[string]*llx.RawData{
					"__id":         llx.StringData(lexiconArn),
					"arn":          llx.StringData(lexiconArn),
					"name":         llx.StringData(name),
					"region":       llx.StringData(region),
					"languageCode": llx.StringDataPtr(nonEmptyEnum(attrs.LanguageCode)),
					"alphabet":     llx.StringDataPtr(attrs.Alphabet),
					"lexemesCount": llx.IntData(int64(attrs.LexemesCount)),
					"sizeBytes":    llx.IntData(int64(attrs.Size)),
					"updatedAt":    llx.TimeDataPtr(attrs.LastModified),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlLexicon)
			}
			if page.NextToken == nil || *page.NextToken == "" {
				break
			}
			if nextToken != nil && *nextToken == *page.NextToken {
				return nil, errors.New("polly ListLexicons returned the same page token twice")
			}
			nextToken = page.NextToken
		}
		return res, nil
	})
}

func (a *mqlAwsPollyLexicon) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsPollyLexicon) tags() (map[string]any, error) {
	return pollyTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// custom voices

// pollyCustomVoices keeps the voices the account created, out of a
// DescribeVoices listing that also carries every voice Polly provides.
func pollyCustomVoices(voices []pollytypes.Voice) []pollytypes.Voice {
	res := []pollytypes.Voice{}
	for _, v := range voices {
		if v.Origin == pollytypes.VoiceOriginCustomer {
			res = append(res, v)
		}
	}
	return res
}

func (a *mqlAwsPolly) customVoices() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "polly", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Polly(region)
		res := []any{}
		var nextToken *string
		for {
			page, err := svc.DescribeVoices(ctx, &polly.DescribeVoicesInput{NextToken: nextToken})
			if err != nil {
				return nil, err
			}
			for _, v := range pollyCustomVoices(page.Voices) {
				voiceID := string(v.Id)
				if voiceID == "" {
					continue
				}
				// DescribeVoices leaves out the ARN, key, and recordings of a
				// custom voice; GetVoice returns them. One call per voice is
				// acceptable because an account holds few custom voices, and
				// DescribeVoices has no detail mode.
				voice, detailErr := v, error(nil)
				detail, err := svc.GetVoice(ctx, &polly.GetVoiceInput{VoiceId: &voiceID})
				if err != nil {
					var notFound *pollytypes.ResourceNotFoundException
					if errors.As(err, &notFound) {
						continue
					}
					// A refused or throttled detail read keeps the voice in the
					// list; only the fields GetVoice supplies carry the error.
					detailErr = pollyVoiceDetailError(err)
					if detailErr == nil {
						return nil, err
					}
				} else if detail.Voice != nil {
					voice = *detail.Voice
				}
				mqlVoice, err := newMqlPollyCustomVoice(a.MqlRuntime, region, voice, detailErr)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlVoice)
			}
			if page.NextToken == nil || *page.NextToken == "" {
				break
			}
			if nextToken != nil && *nextToken == *page.NextToken {
				return nil, errors.New("polly DescribeVoices returned the same page token twice")
			}
			nextToken = page.NextToken
		}
		return res, nil
	})
}

// pollyVoiceDetailError classifies a GetVoice failure that should not cost
// the whole region: a refusal or a throttle. Any other failure returns nil,
// and the caller fails the region as usual.
func pollyVoiceDetailError(err error) error {
	if Is400AccessDeniedError(err) {
		return llx.Forbidden(err, llx.WithPermissions("polly:GetVoice"))
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "ThrottlingException", "TooManyRequestsException":
			return llx.TooManyRequests(err)
		}
	}
	return nil
}

// pollyVoiceKey is the cache id of a custom voice. Voice IDs are unique
// within an account and region, and the ARN is only known after GetVoice.
func pollyVoiceKey(region, voiceID string) string {
	return "aws.polly.customVoice/" + region + "/" + voiceID
}

type mqlAwsPollyCustomVoiceInternal struct {
	// cacheDetailErr is the classified GetVoice failure, if any. The fields
	// only GetVoice supplies return it (or null without structured errors).
	cacheDetailErr       error
	cacheKmsKeyArn       *string
	cacheEncryptionCtx   map[string]string
	cacheRecordingUris   []string
	cacheRecordingCount  int64
	cacheRecordingsKnown bool
}

// pollyRecordingSources counts the recordings of a custom voice and returns
// the S3 locations of those that were read from S3. A nil creation data means
// the API did not report the recordings at all.
func pollyRecordingSources(data *pollytypes.VoiceCreationData) (count int64, uris []string, known bool) {
	if data == nil {
		return 0, []string{}, false
	}
	uris = []string{}
	for _, r := range data.Recordings {
		count++
		if r.Data != nil && r.Data.S3Url != nil && *r.Data.S3Url != "" {
			uris = append(uris, *r.Data.S3Url)
		}
	}
	return count, uris, true
}

func newMqlPollyCustomVoice(runtime *plugin.Runtime, region string, v pollytypes.Voice, detailErr error) (*mqlAwsPollyCustomVoice, error) {
	engines := make([]any, 0, len(v.SupportedEngines))
	for _, e := range v.SupportedEngines {
		engines = append(engines, string(e))
	}
	res, err := CreateResource(runtime, ResourceAwsPollyCustomVoice, map[string]*llx.RawData{
		"__id":             llx.StringData(pollyVoiceKey(region, string(v.Id))),
		"arn":              llx.StringDataPtr(v.Arn),
		"id":               llx.StringData(string(v.Id)),
		"name":             llx.StringDataPtr(v.Name),
		"region":           llx.StringData(region),
		"languageCode":     llx.StringDataPtr(nonEmptyEnum(v.LanguageCode)),
		"status":           llx.StringDataPtr(nonEmptyEnum(v.Status)),
		"statusReason":     llx.StringDataPtr(v.StatusReason),
		"supportedEngines": llx.ArrayData(engines, types.String),
		"createdAt":        llx.TimeDataPtr(v.CreationTime),
	})
	if err != nil {
		return nil, err
	}
	mqlVoice := res.(*mqlAwsPollyCustomVoice)
	mqlVoice.cacheDetailErr = detailErr
	if enc := v.CustomerManagedEncryption; enc != nil {
		mqlVoice.cacheKmsKeyArn = enc.KmsKeyArn
		mqlVoice.cacheEncryptionCtx = enc.EncryptionContext
	}
	mqlVoice.cacheRecordingCount, mqlVoice.cacheRecordingUris, mqlVoice.cacheRecordingsKnown = pollyRecordingSources(v.VoiceCreationData)
	return mqlVoice, nil
}

func (a *mqlAwsPollyCustomVoice) id() (string, error) {
	return a.__id, nil
}

// detailMissing reports whether GetVoice failed for this voice. With
// structured errors the field returns the classified error; without them it
// reads null, as an unread value.
func (a *mqlAwsPollyCustomVoice) detailMissing(state *plugin.State) (bool, error) {
	if a.cacheDetailErr == nil {
		return false, nil
	}
	if plugin.StructuredErrors() {
		return true, a.cacheDetailErr
	}
	*state = plugin.StateIsSet | plugin.StateIsNull
	return true, nil
}

func (a *mqlAwsPollyCustomVoice) recordingCount() (int64, error) {
	if missing, err := a.detailMissing(&a.RecordingCount.State); missing {
		return 0, err
	}
	if !a.cacheRecordingsKnown {
		a.RecordingCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return a.cacheRecordingCount, nil
}

func (a *mqlAwsPollyCustomVoice) recordingS3Uris() ([]any, error) {
	if missing, err := a.detailMissing(&a.RecordingS3Uris.State); missing {
		return nil, err
	}
	return convert.SliceAnyToInterface(a.cacheRecordingUris), nil
}

func (a *mqlAwsPollyCustomVoice) recordingBuckets() ([]any, error) {
	if missing, err := a.detailMissing(&a.RecordingBuckets.State); missing {
		return nil, err
	}
	res := []any{}
	seen := map[string]struct{}{}
	for _, uri := range a.cacheRecordingUris {
		name := s3BucketNameFromUri(uri)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		bucket, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, map[string]*llx.RawData{
			"name": llx.StringData(name),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, bucket)
	}
	return res, nil
}

func (a *mqlAwsPollyCustomVoice) kmsKey() (*mqlAwsKmsKey, error) {
	if missing, err := a.detailMissing(&a.KmsKey.State); missing {
		return nil, err
	}
	return resolveKmsKeyRef(a.MqlRuntime, a.cacheKmsKeyArn, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsPollyCustomVoice) kmsEncryptionContext() (map[string]any, error) {
	if missing, err := a.detailMissing(&a.KmsEncryptionContext.State); missing {
		return nil, err
	}
	return toInterfaceMap(a.cacheEncryptionCtx), nil
}

func (a *mqlAwsPollyCustomVoice) tags() (map[string]any, error) {
	if missing, err := a.detailMissing(&a.Tags.State); missing {
		return nil, err
	}
	if a.Arn.Data == "" {
		a.Tags.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return pollyTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}
