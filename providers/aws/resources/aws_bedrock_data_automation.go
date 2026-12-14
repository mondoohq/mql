// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/bedrockdataautomation"
	bdatypes "github.com/aws/aws-sdk-go-v2/service/bedrockdataautomation/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// bdaService is the client key Bedrock Data Automation calls are classified
// and reported under.
const bdaService = "bedrockdataautomation"

// refusedAsForbidden wraps an access-denied error from a per-resource call
// as a classified refusal naming the permission it needed. Other errors pass
// through unchanged.
func refusedAsForbidden(err error, permission string) error {
	if Is400AccessDeniedError(err) {
		return llx.Forbidden(err, llx.WithPermissions(permission))
	}
	return err
}

// bdaEnabled reads a Data Automation State. An unset state is nil, so the
// field reads null rather than claiming the feature is off.
func bdaEnabled(s bdatypes.State) *bool {
	if s == "" {
		return nil
	}
	v := s == bdatypes.StateEnabled
	return &v
}

func bdaStringMap(m map[string]string) map[string]any {
	res := make(map[string]any, len(m))
	for k, v := range m {
		res[k] = v
	}
	return res
}

// bdaBlueprintKey identifies one revision of a blueprint. A blueprint ARN
// exists once per stage and version, so the ARN alone collides.
func bdaBlueprintKey(blueprintArn, stage, version string) string {
	return blueprintArn + "/" + stage + "/" + version
}

// bdaProjectKey identifies one stage of a project.
func bdaProjectKey(projectArn, stage string) string {
	return projectArn + "/" + stage
}

// --- Bedrock root lists ---

func (a *mqlAwsBedrock) dataAutomationProjects() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, bdaService, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockDataAutomation(region)
		res := []any{}
		paginator := bedrockdataautomation.NewListDataAutomationProjectsPaginator(svc, &bedrockdataautomation.ListDataAutomationProjectsInput{
			// The API rejects a stage filter combined with a resource owner
			// filter ("Invalid List filter combination"); without an owner
			// it lists the account's own projects.
			ProjectStageFilter: bdatypes.DataAutomationProjectStageFilterAll,
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.Projects {
				projectArn := convert.ToValue(p.ProjectArn)
				stage := string(p.ProjectStage)
				r, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockDataAutomationProject, map[string]*llx.RawData{
					"__id":        llx.StringData(bdaProjectKey(projectArn, stage)),
					"arn":         llx.StringData(projectArn),
					"name":        llx.StringDataPtr(p.ProjectName),
					"region":      llx.StringData(region),
					"stage":       llx.StringData(stage),
					"projectType": llx.StringData(string(p.ProjectType)),
					"createdAt":   llx.TimeDataPtr(p.CreationTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsBedrock) dataAutomationBlueprints() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, bdaService, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockDataAutomation(region)
		res := []any{}
		paginator := bedrockdataautomation.NewListBlueprintsPaginator(svc, &bedrockdataautomation.ListBlueprintsInput{
			// A stage filter cannot be combined with a resource owner filter;
			// without an owner the API lists the account's own blueprints.
			BlueprintStageFilter: bdatypes.BlueprintStageFilterAll,
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, b := range page.Blueprints {
				r, err := newBdaBlueprint(a.MqlRuntime, region, b.BlueprintArn, b.BlueprintName,
					string(b.BlueprintStage), b.BlueprintVersion, b)
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func newBdaBlueprint(runtime *plugin.Runtime, region string, blueprintArn, name *string, stage string, version *string, summary bdatypes.BlueprintSummary) (*mqlAwsBedrockDataAutomationBlueprint, error) {
	r, err := CreateResource(runtime, ResourceAwsBedrockDataAutomationBlueprint, map[string]*llx.RawData{
		"__id":           llx.StringData(bdaBlueprintKey(convert.ToValue(blueprintArn), stage, convert.ToValue(version))),
		"arn":            llx.StringDataPtr(blueprintArn),
		"name":           llx.StringDataPtr(name),
		"region":         llx.StringData(region),
		"stage":          llx.StringData(stage),
		"version":        llx.StringData(convert.ToValue(version)),
		"createdAt":      llx.TimeDataPtr(summary.CreationTime),
		"lastModifiedAt": llx.TimeDataPtr(summary.LastModifiedTime),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAwsBedrockDataAutomationBlueprint), nil
}

func (a *mqlAwsBedrock) dataAutomationLibraries() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, bdaService, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockDataAutomation(region)
		res := []any{}
		paginator := bedrockdataautomation.NewListDataAutomationLibrariesPaginator(svc, &bedrockdataautomation.ListDataAutomationLibrariesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, l := range page.Libraries {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockDataAutomationLibrary, map[string]*llx.RawData{
					"__id":      llx.StringDataPtr(l.LibraryArn),
					"arn":       llx.StringDataPtr(l.LibraryArn),
					"name":      llx.StringDataPtr(l.LibraryName),
					"region":    llx.StringData(region),
					"createdAt": llx.TimeDataPtr(l.CreationTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

// bedrockRoot returns the cached aws.bedrock resource, whose lists the
// reference accessors resolve against.
func bedrockRoot(runtime *plugin.Runtime) (*mqlAwsBedrock, error) {
	obj, err := CreateResource(runtime, ResourceAwsBedrock, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlAwsBedrock), nil
}

// --- Projects ---

type mqlAwsBedrockDataAutomationProjectInternal struct {
	lazyTags
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *bdatypes.DataAutomationProject
	detailErr error
}

func (a *mqlAwsBedrockDataAutomationProject) fetchDetail() (*bdatypes.DataAutomationProject, error) {
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	projectArn := a.Arn.Data
	resp, err := conn.BedrockDataAutomation(a.Region.Data).GetDataAutomationProject(context.Background(), &bedrockdataautomation.GetDataAutomationProjectInput{
		ProjectArn:   &projectArn,
		ProjectStage: bdatypes.DataAutomationProjectStage(a.Stage.Data),
	})
	if err != nil {
		a.detailErr = refusedAsForbidden(err, "bedrock:GetDataAutomationProject")
	} else if resp == nil || resp.Project == nil {
		a.detailErr = fmt.Errorf("aws.bedrock.dataAutomationProject %q not found", projectArn)
	} else {
		a.detail = resp.Project
	}
	a.fetched.Store(true)
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockDataAutomationProject) lastModifiedAt() (*time.Time, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.LastModifiedTime == nil {
		a.LastModifiedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d.LastModifiedTime, nil
}

func (a *mqlAwsBedrockDataAutomationProject) status() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(d.Status), nil
}

func (a *mqlAwsBedrockDataAutomationProject) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ProjectDescription), nil
}

func (a *mqlAwsBedrockDataAutomationProject) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kmsKeyFromRef(a.MqlRuntime, a.Region.Data, convert.ToValue(d.KmsKeyId), &a.KmsKey.State)
}

func (a *mqlAwsBedrockDataAutomationProject) kmsEncryptionContext() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return bdaStringMap(d.KmsEncryptionContext), nil
}

func (a *mqlAwsBedrockDataAutomationProject) modalityRouting() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var routing *bdatypes.ModalityRoutingConfiguration
	if d.OverrideConfiguration != nil {
		routing = d.OverrideConfiguration.ModalityRouting
	}
	return bdaModalityRouting(routing), nil
}

// bdaModalityRouting lists the file types the project routes to a modality
// other than the default. Unset entries are left out.
func bdaModalityRouting(r *bdatypes.ModalityRoutingConfiguration) map[string]any {
	res := map[string]any{}
	if r == nil {
		return res
	}
	for k, v := range map[string]bdatypes.DesiredModality{"jpeg": r.Jpeg, "png": r.Png, "mp4": r.Mp4, "mov": r.Mov} {
		if v != "" {
			res[k] = string(v)
		}
	}
	return res
}

// bdaBlueprintRefs returns the blueprint references of a project: the custom
// output blueprints, or with fallback set the document fallback blueprints.
func bdaBlueprintRefs(d *bdatypes.DataAutomationProject, fallback bool) []bdatypes.BlueprintItem {
	if d == nil || d.CustomOutputConfiguration == nil {
		return nil
	}
	if !fallback {
		return d.CustomOutputConfiguration.Blueprints
	}
	if d.CustomOutputConfiguration.Document == nil {
		return nil
	}
	return d.CustomOutputConfiguration.Document.FallbackBlueprints
}

func (a *mqlAwsBedrockDataAutomationProject) blueprints() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return resolveBdaBlueprints(a.MqlRuntime, bdaBlueprintRefs(d, false))
}

func (a *mqlAwsBedrockDataAutomationProject) fallbackBlueprints() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return resolveBdaBlueprints(a.MqlRuntime, bdaBlueprintRefs(d, true))
}

// resolveBdaBlueprints resolves blueprint references against the account's
// blueprint list. A reference the list does not hold, such as an AWS-managed
// blueprint, is read on its own.
func resolveBdaBlueprints(runtime *plugin.Runtime, items []bdatypes.BlueprintItem) ([]any, error) {
	res := []any{}
	if len(items) == 0 {
		return res, nil
	}
	root, err := bedrockRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetDataAutomationBlueprints()
	if list.Error != nil {
		return nil, list.Error
	}
	byKey := map[string]*mqlAwsBedrockDataAutomationBlueprint{}
	for _, raw := range list.Data {
		if b, ok := raw.(*mqlAwsBedrockDataAutomationBlueprint); ok {
			byKey[bdaBlueprintKey(b.Arn.Data, b.Stage.Data, b.Version.Data)] = b
		}
	}
	for _, item := range items {
		blueprintArn := convert.ToValue(item.BlueprintArn)
		if blueprintArn == "" {
			continue
		}
		key := bdaBlueprintKey(blueprintArn, string(item.BlueprintStage), convert.ToValue(item.BlueprintVersion))
		if b, ok := byKey[key]; ok {
			res = append(res, b)
			continue
		}
		r, err := NewResource(runtime, ResourceAwsBedrockDataAutomationBlueprint, map[string]*llx.RawData{
			"arn":     llx.StringData(blueprintArn),
			"stage":   llx.StringData(string(item.BlueprintStage)),
			"version": llx.StringData(convert.ToValue(item.BlueprintVersion)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// bdaLibraryArns returns the library ARNs a project uses.
func bdaLibraryArns(d *bdatypes.DataAutomationProject) []string {
	res := []string{}
	if d == nil || d.DataAutomationLibraryConfiguration == nil {
		return res
	}
	for _, l := range d.DataAutomationLibraryConfiguration.Libraries {
		if v := convert.ToValue(l.LibraryArn); v != "" {
			res = append(res, v)
		}
	}
	return res
}

func (a *mqlAwsBedrockDataAutomationProject) libraries() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	want := bdaLibraryArns(d)
	res := []any{}
	if len(want) == 0 {
		return res, nil
	}
	root, err := bedrockRoot(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetDataAutomationLibraries()
	if list.Error != nil {
		return nil, list.Error
	}
	byArn := map[string]any{}
	for _, raw := range list.Data {
		if l, ok := raw.(*mqlAwsBedrockDataAutomationLibrary); ok {
			byArn[l.Arn.Data] = l
		}
	}
	for _, w := range want {
		if l, ok := byArn[w]; ok {
			res = append(res, l)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrockDataAutomationProject) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bdaTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func bdaTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	if resourceArn == "" {
		return nil, errTagsUnreadable
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	resp, err := conn.BedrockDataAutomation(region).ListTagsForResource(context.Background(), &bedrockdataautomation.ListTagsForResourceInput{ResourceARN: &resourceArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("bedrock:ListTagsForResource"))
		}
		return nil, err
	}
	return tagsToMap(resp.Tags, func(t bdatypes.Tag) *string { return t.Key }, func(t bdatypes.Tag) *string { return t.Value }), nil
}

// --- Per-modality settings ---

// bdaModalitySettings is the flattened standard output and override
// configuration of one modality. Nil pointers and nil slices read as null.
type bdaModalitySettings struct {
	modality                    string
	processingEnabled           *bool
	extractionCategoryEnabled   *bool
	extractionCategoryTypes     []string
	extractionGranularityTypes  []string
	boundingBoxEnabled          *bool
	generativeFieldEnabled      *bool
	generativeFieldTypes        []string
	outputTextFormatTypes       []string
	additionalFileFormatEnabled *bool
	speakerLabelingEnabled      *bool
	channelLabelingEnabled      *bool
	splitterEnabled             *bool
	sensitiveDataDetectionMode  *string
	sensitiveDataDetectionScope []string
	piiEntityTypes              []string
	piiRedactionMaskMode        *string
	inputLanguages              []string
	identifyMultipleLanguages   *bool
	generativeOutputLanguage    *string
}

func bdaStrings[T ~string](in []T) []string {
	if in == nil {
		return nil
	}
	res := make([]string, 0, len(in))
	for _, v := range in {
		res = append(res, string(v))
	}
	return res
}

func bdaOptString[T ~string](v T) *string {
	if v == "" {
		return nil
	}
	s := string(v)
	return &s
}

func (m *bdaModalitySettings) applyProcessing(p *bdatypes.ModalityProcessingConfiguration) {
	if p != nil {
		m.processingEnabled = bdaEnabled(p.State)
	}
}

func (m *bdaModalitySettings) applySensitiveData(c *bdatypes.SensitiveDataConfiguration) {
	if c == nil {
		return
	}
	m.sensitiveDataDetectionMode = bdaOptString(c.DetectionMode)
	m.sensitiveDataDetectionScope = bdaStrings(c.DetectionScope)
	if c.PiiEntitiesConfiguration != nil {
		m.piiEntityTypes = bdaStrings(c.PiiEntitiesConfiguration.PiiEntityTypes)
		m.piiRedactionMaskMode = bdaOptString(c.PiiEntitiesConfiguration.RedactionMaskMode)
	}
}

// bdaModalityConfigurations flattens a project's standard output and override
// configuration into one entry per modality either of them configures, in the
// order audio, document, image, video.
func bdaModalityConfigurations(std *bdatypes.StandardOutputConfiguration, ov *bdatypes.OverrideConfiguration) []*bdaModalitySettings {
	if std == nil {
		std = &bdatypes.StandardOutputConfiguration{}
	}
	if ov == nil {
		ov = &bdatypes.OverrideConfiguration{}
	}
	res := []*bdaModalitySettings{}

	if std.Audio != nil || ov.Audio != nil {
		m := &bdaModalitySettings{modality: "AUDIO"}
		if s := std.Audio; s != nil {
			if s.Extraction != nil && s.Extraction.Category != nil {
				c := s.Extraction.Category
				m.extractionCategoryEnabled = bdaEnabled(c.State)
				m.extractionCategoryTypes = bdaStrings(c.Types)
				if c.TypeConfiguration != nil && c.TypeConfiguration.Transcript != nil {
					t := c.TypeConfiguration.Transcript
					if t.SpeakerLabeling != nil {
						m.speakerLabelingEnabled = bdaEnabled(t.SpeakerLabeling.State)
					}
					if t.ChannelLabeling != nil {
						m.channelLabelingEnabled = bdaEnabled(t.ChannelLabeling.State)
					}
				}
			}
			if s.GenerativeField != nil {
				m.generativeFieldEnabled = bdaEnabled(s.GenerativeField.State)
				m.generativeFieldTypes = bdaStrings(s.GenerativeField.Types)
			}
		}
		if o := ov.Audio; o != nil {
			m.applyProcessing(o.ModalityProcessing)
			m.applySensitiveData(o.SensitiveDataConfiguration)
			if l := o.LanguageConfiguration; l != nil {
				m.inputLanguages = bdaStrings(l.InputLanguages)
				m.identifyMultipleLanguages = l.IdentifyMultipleLanguages
				m.generativeOutputLanguage = bdaOptString(l.GenerativeOutputLanguage)
			}
		}
		res = append(res, m)
	}

	if std.Document != nil || ov.Document != nil {
		m := &bdaModalitySettings{modality: "DOCUMENT"}
		if s := std.Document; s != nil {
			if e := s.Extraction; e != nil {
				if e.BoundingBox != nil {
					m.boundingBoxEnabled = bdaEnabled(e.BoundingBox.State)
				}
				if e.Granularity != nil {
					m.extractionGranularityTypes = bdaStrings(e.Granularity.Types)
				}
			}
			if s.GenerativeField != nil {
				m.generativeFieldEnabled = bdaEnabled(s.GenerativeField.State)
			}
			if f := s.OutputFormat; f != nil {
				if f.TextFormat != nil {
					m.outputTextFormatTypes = bdaStrings(f.TextFormat.Types)
				}
				if f.AdditionalFileFormat != nil {
					m.additionalFileFormatEnabled = bdaEnabled(f.AdditionalFileFormat.State)
				}
			}
		}
		if o := ov.Document; o != nil {
			m.applyProcessing(o.ModalityProcessing)
			m.applySensitiveData(o.SensitiveDataConfiguration)
			if o.Splitter != nil {
				m.splitterEnabled = bdaEnabled(o.Splitter.State)
			}
		}
		res = append(res, m)
	}

	if std.Image != nil || ov.Image != nil {
		m := &bdaModalitySettings{modality: "IMAGE"}
		if s := std.Image; s != nil {
			if e := s.Extraction; e != nil {
				if e.BoundingBox != nil {
					m.boundingBoxEnabled = bdaEnabled(e.BoundingBox.State)
				}
				if e.Category != nil {
					m.extractionCategoryEnabled = bdaEnabled(e.Category.State)
					m.extractionCategoryTypes = bdaStrings(e.Category.Types)
				}
			}
			if s.GenerativeField != nil {
				m.generativeFieldEnabled = bdaEnabled(s.GenerativeField.State)
				m.generativeFieldTypes = bdaStrings(s.GenerativeField.Types)
			}
		}
		if o := ov.Image; o != nil {
			m.applyProcessing(o.ModalityProcessing)
			m.applySensitiveData(o.SensitiveDataConfiguration)
		}
		res = append(res, m)
	}

	if std.Video != nil || ov.Video != nil {
		m := &bdaModalitySettings{modality: "VIDEO"}
		if s := std.Video; s != nil {
			if e := s.Extraction; e != nil {
				if e.BoundingBox != nil {
					m.boundingBoxEnabled = bdaEnabled(e.BoundingBox.State)
				}
				if e.Category != nil {
					m.extractionCategoryEnabled = bdaEnabled(e.Category.State)
					m.extractionCategoryTypes = bdaStrings(e.Category.Types)
				}
			}
			if s.GenerativeField != nil {
				m.generativeFieldEnabled = bdaEnabled(s.GenerativeField.State)
				m.generativeFieldTypes = bdaStrings(s.GenerativeField.Types)
			}
		}
		if o := ov.Video; o != nil {
			m.applyProcessing(o.ModalityProcessing)
			m.applySensitiveData(o.SensitiveDataConfiguration)
		}
		res = append(res, m)
	}
	return res
}

// bdaStringList is a string list that stays null when the API left it unset.
func bdaStringList(v []string) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.ArrayData(convert.SliceAnyToInterface(v), types.String)
}

func (a *mqlAwsBedrockDataAutomationProject) modalityConfigurations() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, m := range bdaModalityConfigurations(d.StandardOutputConfiguration, d.OverrideConfiguration) {
		r, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockDataAutomationProjectModalityConfiguration, map[string]*llx.RawData{
			"__id":                        llx.StringData(a.__id + "/" + m.modality),
			"modality":                    llx.StringData(m.modality),
			"processingEnabled":           llx.BoolDataPtr(m.processingEnabled),
			"extractionCategoryEnabled":   llx.BoolDataPtr(m.extractionCategoryEnabled),
			"extractionCategoryTypes":     bdaStringList(m.extractionCategoryTypes),
			"extractionGranularityTypes":  bdaStringList(m.extractionGranularityTypes),
			"boundingBoxEnabled":          llx.BoolDataPtr(m.boundingBoxEnabled),
			"generativeFieldEnabled":      llx.BoolDataPtr(m.generativeFieldEnabled),
			"generativeFieldTypes":        bdaStringList(m.generativeFieldTypes),
			"outputTextFormatTypes":       bdaStringList(m.outputTextFormatTypes),
			"additionalFileFormatEnabled": llx.BoolDataPtr(m.additionalFileFormatEnabled),
			"speakerLabelingEnabled":      llx.BoolDataPtr(m.speakerLabelingEnabled),
			"channelLabelingEnabled":      llx.BoolDataPtr(m.channelLabelingEnabled),
			"splitterEnabled":             llx.BoolDataPtr(m.splitterEnabled),
			"sensitiveDataDetectionMode":  llx.StringDataPtr(m.sensitiveDataDetectionMode),
			"sensitiveDataDetectionScope": bdaStringList(m.sensitiveDataDetectionScope),
			"piiEntityTypes":              bdaStringList(m.piiEntityTypes),
			"piiRedactionMaskMode":        llx.StringDataPtr(m.piiRedactionMaskMode),
			"inputLanguages":              bdaStringList(m.inputLanguages),
			"identifyMultipleLanguages":   llx.BoolDataPtr(m.identifyMultipleLanguages),
			"generativeOutputLanguage":    llx.StringDataPtr(m.generativeOutputLanguage),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// --- Blueprints ---

type mqlAwsBedrockDataAutomationBlueprintInternal struct {
	lazyTags
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *bdatypes.Blueprint
	detailErr error
}

// bdaBlueprintInput builds the GetBlueprint request for one revision. An
// empty stage or version is left out, which asks for the default.
func bdaBlueprintInput(blueprintArn, stage, version string) *bedrockdataautomation.GetBlueprintInput {
	in := &bedrockdataautomation.GetBlueprintInput{
		BlueprintArn:   &blueprintArn,
		BlueprintStage: bdatypes.BlueprintStage(stage),
	}
	if version != "" {
		in.BlueprintVersion = &version
	}
	return in
}

func getBdaBlueprint(conn *connection.AwsConnection, region, blueprintArn, stage, version string) (*bdatypes.Blueprint, error) {
	resp, err := conn.BedrockDataAutomation(region).GetBlueprint(context.Background(), bdaBlueprintInput(blueprintArn, stage, version))
	if err != nil {
		return nil, refusedAsForbidden(err, "bedrock:GetBlueprint")
	}
	if resp == nil || resp.Blueprint == nil {
		return nil, fmt.Errorf("aws.bedrock.dataAutomationBlueprint %q not found", blueprintArn)
	}
	return resp.Blueprint, nil
}

// bdaBlueprintArnInScope checks that a blueprint ARN, which may come from a
// project's configuration, names a blueprint of the scanned account or an
// AWS-managed one, in a region the scan covers. Only then is it read.
func bdaBlueprintArnInScope(parsed arn.ARN, accountID string, regions []string) error {
	if parsed.Service != "bedrock" {
		return fmt.Errorf("aws.bedrock.dataAutomationBlueprint arn %q is not a bedrock arn", parsed.String())
	}
	if parsed.AccountID != accountID && parsed.AccountID != "aws" {
		return fmt.Errorf("aws.bedrock.dataAutomationBlueprint arn %q belongs to another account", parsed.String())
	}
	if !slices.Contains(regions, parsed.Region) {
		return fmt.Errorf("aws.bedrock.dataAutomationBlueprint arn %q is in a region outside the scan", parsed.String())
	}
	return nil
}

func initAwsBedrockDataAutomationBlueprint(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 3 {
		return args, nil, nil
	}
	blueprintArn := rawStringArg(args["arn"])
	if blueprintArn == "" {
		return nil, nil, errors.New("arn required to fetch aws.bedrock.dataAutomationBlueprint")
	}
	parsed, err := arn.Parse(blueprintArn)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid aws.bedrock.dataAutomationBlueprint arn %q: %w", blueprintArn, err)
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, nil, err
	}
	if err := bdaBlueprintArnInScope(parsed, conn.AccountId(), regions); err != nil {
		return nil, nil, err
	}
	stage := rawStringArg(args["stage"])
	version := rawStringArg(args["version"])
	b, err := getBdaBlueprint(conn, parsed.Region, blueprintArn, stage, version)
	if err != nil {
		return nil, nil, err
	}
	if b.BlueprintStage != "" {
		stage = string(b.BlueprintStage)
	}
	if b.BlueprintVersion != nil {
		version = *b.BlueprintVersion
	}
	r, err := newBdaBlueprint(runtime, parsed.Region, b.BlueprintArn, b.BlueprintName, stage, &version, bdatypes.BlueprintSummary{
		CreationTime:     b.CreationTime,
		LastModifiedTime: b.LastModifiedTime,
	})
	if err != nil {
		return nil, nil, err
	}
	if !r.fetched.Load() {
		r.detail = b
		r.fetched.Store(true)
	}
	return nil, r, nil
}

func (a *mqlAwsBedrockDataAutomationBlueprint) fetchDetail() (*bdatypes.Blueprint, error) {
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	a.detail, a.detailErr = getBdaBlueprint(conn, a.Region.Data, a.Arn.Data, a.Stage.Data, a.Version.Data)
	a.fetched.Store(true)
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockDataAutomationBlueprint) compute_type() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(d.Type), nil
}

func (a *mqlAwsBedrockDataAutomationBlueprint) schemaSize() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return int64(len(convert.ToValue(d.Schema))), nil
}

func (a *mqlAwsBedrockDataAutomationBlueprint) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kmsKeyFromRef(a.MqlRuntime, a.Region.Data, convert.ToValue(d.KmsKeyId), &a.KmsKey.State)
}

func (a *mqlAwsBedrockDataAutomationBlueprint) kmsEncryptionContext() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return bdaStringMap(d.KmsEncryptionContext), nil
}

func (a *mqlAwsBedrockDataAutomationBlueprint) optimizationTime() (*time.Time, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.OptimizationTime == nil {
		a.OptimizationTime.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d.OptimizationTime, nil
}

func (a *mqlAwsBedrockDataAutomationBlueprint) optimizationSampleCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return int64(len(d.OptimizationSamples)), nil
}

// bdaOptimizationSampleBuckets returns the distinct S3 buckets the
// optimization samples and their ground truth live in, in first-seen order.
func bdaOptimizationSampleBuckets(samples []bdatypes.BlueprintOptimizationSample) []string {
	seen := map[string]bool{}
	res := []string{}
	add := func(o *bdatypes.S3Object) {
		if o == nil {
			return
		}
		name := s3BucketNameFromUri(convert.ToValue(o.S3Uri))
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		res = append(res, name)
	}
	for _, s := range samples {
		add(s.AssetS3Object)
		add(s.GroundTruthS3Object)
	}
	return res
}

func (a *mqlAwsBedrockDataAutomationBlueprint) optimizationSampleBuckets() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, name := range bdaOptimizationSampleBuckets(d.OptimizationSamples) {
		r, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, map[string]*llx.RawData{"name": llx.StringData(name)})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// bdaProjectUsesBlueprint reports whether a project applies a blueprint
// revision, as custom output or as a document fallback. A reference without
// a stage or version matches any stage or version.
func bdaProjectUsesBlueprint(d *bdatypes.DataAutomationProject, blueprintArn, stage, version string) bool {
	for _, fallback := range []bool{false, true} {
		for _, item := range bdaBlueprintRefs(d, fallback) {
			if convert.ToValue(item.BlueprintArn) != blueprintArn {
				continue
			}
			if item.BlueprintStage != "" && string(item.BlueprintStage) != stage {
				continue
			}
			if v := convert.ToValue(item.BlueprintVersion); v != "" && v != version {
				continue
			}
			return true
		}
	}
	return false
}

// bdaProjectsMatching returns the account's projects for which match holds.
func bdaProjectsMatching(runtime *plugin.Runtime, match func(*bdatypes.DataAutomationProject) bool) ([]any, error) {
	root, err := bedrockRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetDataAutomationProjects()
	if list.Error != nil {
		return nil, list.Error
	}
	res := []any{}
	for _, raw := range list.Data {
		p, ok := raw.(*mqlAwsBedrockDataAutomationProject)
		if !ok {
			continue
		}
		d, err := p.fetchDetail()
		if err != nil {
			return nil, err
		}
		if match(d) {
			res = append(res, p)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrockDataAutomationBlueprint) projects() ([]any, error) {
	return bdaProjectsMatching(a.MqlRuntime, func(d *bdatypes.DataAutomationProject) bool {
		return bdaProjectUsesBlueprint(d, a.Arn.Data, a.Stage.Data, a.Version.Data)
	})
}

func (a *mqlAwsBedrockDataAutomationBlueprint) tags() (map[string]any, error) {
	// AWS-managed blueprints belong to AWS and carry no tags of the account.
	if parsed, err := arn.Parse(a.Arn.Data); err == nil && parsed.AccountID == "aws" {
		return map[string]any{}, nil
	}
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bdaTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

// --- Libraries ---

type mqlAwsBedrockDataAutomationLibraryInternal struct {
	lazyTags
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *bdatypes.DataAutomationLibrary
	detailErr error
}

func (a *mqlAwsBedrockDataAutomationLibrary) fetchDetail() (*bdatypes.DataAutomationLibrary, error) {
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	libraryArn := a.Arn.Data
	resp, err := conn.BedrockDataAutomation(a.Region.Data).GetDataAutomationLibrary(context.Background(), &bedrockdataautomation.GetDataAutomationLibraryInput{
		LibraryArn: &libraryArn,
	})
	if err != nil {
		a.detailErr = refusedAsForbidden(err, "bedrock:GetDataAutomationLibrary")
	} else if resp == nil || resp.Library == nil {
		a.detailErr = fmt.Errorf("aws.bedrock.dataAutomationLibrary %q not found", libraryArn)
	} else {
		a.detail = resp.Library
	}
	a.fetched.Store(true)
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockDataAutomationLibrary) status() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(d.Status), nil
}

func (a *mqlAwsBedrockDataAutomationLibrary) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.LibraryDescription), nil
}

// bdaLibraryEntityTypes lists the entity types a library declares.
func bdaLibraryEntityTypes(d *bdatypes.DataAutomationLibrary) []string {
	res := []string{}
	if d == nil {
		return res
	}
	for _, e := range d.EntityTypes {
		if e.EntityType != "" {
			res = append(res, string(e.EntityType))
		}
	}
	return res
}

func (a *mqlAwsBedrockDataAutomationLibrary) entityTypes() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.SliceAnyToInterface(bdaLibraryEntityTypes(d)), nil
}

func (a *mqlAwsBedrockDataAutomationLibrary) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kmsKeyFromRef(a.MqlRuntime, a.Region.Data, convert.ToValue(d.KmsKeyId), &a.KmsKey.State)
}

func (a *mqlAwsBedrockDataAutomationLibrary) kmsEncryptionContext() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return bdaStringMap(d.KmsEncryptionContext), nil
}

// bdaEntityRecord is the metadata of a library entity, without its phrases.
type bdaEntityRecord struct {
	entityID       string
	description    *string
	language       string
	phraseCount    *int32
	lastModifiedAt *time.Time
}

// bdaEntityFromSummary reads an entity summary union. A member this SDK does
// not know is skipped.
func bdaEntityFromSummary(s bdatypes.DataAutomationLibraryEntitySummary) (bdaEntityRecord, bool) {
	switch v := s.(type) {
	case *bdatypes.DataAutomationLibraryEntitySummaryMemberVocabulary:
		return bdaEntityRecord{
			entityID:       convert.ToValue(v.Value.EntityId),
			description:    v.Value.Description,
			language:       string(v.Value.Language),
			phraseCount:    v.Value.NumOfPhrases,
			lastModifiedAt: v.Value.LastModifiedTime,
		}, true
	}
	return bdaEntityRecord{}, false
}

func (a *mqlAwsBedrockDataAutomationLibrary) entities() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockDataAutomation(a.Region.Data)
	ctx := context.Background()
	libraryArn := a.Arn.Data
	res := []any{}
	for _, entityType := range bdaLibraryEntityTypes(d) {
		paginator := bedrockdataautomation.NewListDataAutomationLibraryEntitiesPaginator(svc, &bedrockdataautomation.ListDataAutomationLibraryEntitiesInput{
			LibraryArn: &libraryArn,
			EntityType: bdatypes.EntityType(entityType),
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, refusedAsForbidden(err, "bedrock:ListDataAutomationLibraryEntities")
			}
			for _, s := range page.Entities {
				e, ok := bdaEntityFromSummary(s)
				if !ok {
					continue
				}
				var phraseCount *int64
				if e.phraseCount != nil {
					n := int64(*e.phraseCount)
					phraseCount = &n
				}
				r, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockDataAutomationLibraryEntity, map[string]*llx.RawData{
					"__id":           llx.StringData(libraryArn + "/" + entityType + "/" + e.entityID),
					"entityId":       llx.StringData(e.entityID),
					"entityType":     llx.StringData(entityType),
					"description":    llx.StringDataPtr(e.description),
					"language":       llx.StringData(e.language),
					"phraseCount":    llx.IntDataPtr(phraseCount),
					"lastModifiedAt": llx.TimeDataPtr(e.lastModifiedAt),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
	}
	return res, nil
}

type mqlAwsBedrockDataAutomationLibraryIngestionJobInternal struct {
	cacheLibraryArn string
	cacheRegion     string
	fetchLock       sync.Mutex
	fetched         atomic.Bool
	detail          *bdatypes.DataAutomationLibraryIngestionJob
	detailErr       error
}

func (a *mqlAwsBedrockDataAutomationLibrary) ingestionJobs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockDataAutomation(a.Region.Data)
	libraryArn := a.Arn.Data
	res := []any{}
	paginator := bedrockdataautomation.NewListDataAutomationLibraryIngestionJobsPaginator(svc, &bedrockdataautomation.ListDataAutomationLibraryIngestionJobsInput{
		LibraryArn: &libraryArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, refusedAsForbidden(err, "bedrock:ListDataAutomationLibraryIngestionJobs")
		}
		for _, j := range page.Jobs {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockDataAutomationLibraryIngestionJob, map[string]*llx.RawData{
				"__id":          llx.StringDataPtr(j.JobArn),
				"arn":           llx.StringDataPtr(j.JobArn),
				"entityType":    llx.StringData(string(j.EntityType)),
				"operationType": llx.StringData(string(j.OperationType)),
				"status":        llx.StringData(string(j.JobStatus)),
				"createdAt":     llx.TimeDataPtr(j.CreationTime),
				"completedAt":   llx.TimeDataPtr(j.CompletionTime),
			})
			if err != nil {
				return nil, err
			}
			job := r.(*mqlAwsBedrockDataAutomationLibraryIngestionJob)
			job.cacheLibraryArn = libraryArn
			job.cacheRegion = a.Region.Data
			res = append(res, job)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrockDataAutomationLibrary) projects() ([]any, error) {
	libraryArn := a.Arn.Data
	return bdaProjectsMatching(a.MqlRuntime, func(d *bdatypes.DataAutomationProject) bool {
		for _, l := range bdaLibraryArns(d) {
			if l == libraryArn {
				return true
			}
		}
		return false
	})
}

func (a *mqlAwsBedrockDataAutomationLibrary) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bdaTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockDataAutomationLibraryIngestionJob) fetchDetail() (*bdatypes.DataAutomationLibraryIngestionJob, error) {
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	jobArn := a.Arn.Data
	libraryArn := a.cacheLibraryArn
	resp, err := conn.BedrockDataAutomation(a.cacheRegion).GetDataAutomationLibraryIngestionJob(context.Background(), &bedrockdataautomation.GetDataAutomationLibraryIngestionJobInput{
		JobArn:     &jobArn,
		LibraryArn: &libraryArn,
	})
	if err != nil {
		a.detailErr = refusedAsForbidden(err, "bedrock:GetDataAutomationLibraryIngestionJob")
	} else if resp == nil || resp.Job == nil {
		a.detailErr = fmt.Errorf("aws.bedrock.dataAutomationLibrary.ingestionJob %q not found", jobArn)
	} else {
		a.detail = resp.Job
	}
	a.fetched.Store(true)
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockDataAutomationLibraryIngestionJob) outputS3Uri() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.OutputConfiguration == nil || d.OutputConfiguration.S3Uri == nil {
		a.OutputS3Uri.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.OutputConfiguration.S3Uri, nil
}

func (a *mqlAwsBedrockDataAutomationLibraryIngestionJob) errorType() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.ErrorType == nil {
		a.ErrorType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.ErrorType, nil
}

func (a *mqlAwsBedrockDataAutomationLibraryIngestionJob) errorMessage() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.ErrorMessage == nil {
		a.ErrorMessage.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.ErrorMessage, nil
}
