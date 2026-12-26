// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	speech "cloud.google.com/go/speech/apiv2"
	"cloud.google.com/go/speech/apiv2/speechpb"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	locationpb "google.golang.org/genproto/googleapis/cloud/location"
	"google.golang.org/grpc/codes"
)

const service_speech = "speech.googleapis.com"

// speechLocations is the location list used when ListLocations cannot be
// read. See https://cloud.google.com/speech-to-text/v2/docs/locations
var speechLocations = []string{
	"global",
	"us",
	"eu",
	"asia-northeast1",
	"asia-southeast1",
	"australia-southeast1",
	"europe-west1",
	"europe-west2",
	"europe-west3",
	"europe-west4",
	"northamerica-northeast1",
	"us-central1",
	"us-east1",
	"us-west1",
}

// isSpeechLocation reports whether a location ID is safe to place in an
// endpoint host: global, a multi-region such as us or eu, or a region.
func isSpeechLocation(location string) bool {
	return checkEndpointLocation("Speech-to-Text", location) == nil
}

// speechEndpoint returns the API endpoint serving a location. Every location
// other than global has its own endpoint, and the global endpoint does not
// serve resources stored elsewhere. A location that is not valid is an error.
func speechEndpoint(location string) (string, error) {
	if err := checkEndpointLocation("Speech-to-Text", location); err != nil {
		return "", err
	}
	if location == "global" {
		return "speech.googleapis.com:443", nil
	}
	return location + "-speech.googleapis.com:443", nil
}

// speechLocationsOrDefault returns the sorted, de-duplicated location IDs, or
// the built-in list when none were read. IDs that are not a valid location
// are dropped.
func speechLocationsOrDefault(ids []string) []string {
	seen := map[string]bool{}
	var res []string
	for _, id := range ids {
		if !isSpeechLocation(id) || seen[id] {
			continue
		}
		seen[id] = true
		res = append(res, id)
	}
	if len(res) == 0 {
		return speechLocations
	}
	sort.Strings(res)
	return res
}

// collectSpeechPages drains a paginated iterator through its Next method.
func collectSpeechPages[T any](next func() (T, error)) ([]T, error) {
	var res []T
	for {
		item, err := next()
		if errors.Is(err, iterator.Done) {
			return res, nil
		}
		if err != nil {
			return nil, err
		}
		res = append(res, item)
	}
}

func speechClientOptions(runtime *plugin.Runtime, location string) ([]option.ClientOption, error) {
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	endpoint, err := speechEndpoint(location)
	if err != nil {
		return nil, err
	}
	creds, err := conn.Credentials(speech.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	return []option.ClientOption{
		option.WithCredentials(creds),
		connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	}, nil
}

func (g *mqlGcpProject) speech() (*mqlGcpProjectSpeechService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.speechService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}

	serviceEnabled, err := g.isServiceEnabled(service_speech)
	if err != nil {
		return nil, err
	}

	svc := res.(*mqlGcpProjectSpeechService)
	svc.recordEnabled(serviceEnabled)
	if !serviceEnabled {
		log.Debug().Str("service", service_speech).Msg("gcp service is not enabled, skipping")
	}
	return svc, nil
}

type mqlGcpProjectSpeechServiceInternal struct {
	serviceGate
	locationsOnce sync.Once
	locations     []string
}

func (g *mqlGcpProjectSpeechService) isEnabled() (bool, error) {
	return g.resolveEnabled(g.MqlRuntime, g.ProjectId, service_speech)
}

func initGcpProjectSpeechService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	args["projectId"] = llx.StringData(conn.ResourceID())
	return args, nil, nil
}

func (g *mqlGcpProjectSpeechService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/speechService", g.ProjectId.Data), nil
}

// speechLocationIds returns the project's Speech-to-Text locations from
// ListLocations on the global endpoint, read once, or the built-in list when
// that call fails.
func (g *mqlGcpProjectSpeechService) speechLocationIds() []string {
	g.locationsOnce.Do(func() {
		g.locations = speechLocationsOrDefault(g.listLocationIds())
	})
	return g.locations
}

func (g *mqlGcpProjectSpeechService) listLocationIds() []string {
	ctx := context.Background()
	opts, err := speechClientOptions(g.MqlRuntime, "global")
	if err != nil {
		log.Debug().Err(err).Msg("speech: could not create client, using the built-in location list")
		return nil
	}
	client, err := speech.NewClient(ctx, opts...)
	if err != nil {
		log.Debug().Err(err).Msg("speech: could not create client, using the built-in location list")
		return nil
	}
	defer client.Close()
	locs, err := collectSpeechPages(client.ListLocations(ctx, &locationpb.ListLocationsRequest{Name: "projects/" + g.ProjectId.Data}).Next)
	if err != nil {
		log.Debug().Err(err).Msg("speech: could not list locations, using the built-in location list")
		return nil
	}
	ids := make([]string, 0, len(locs))
	for _, l := range locs {
		ids = append(ids, l.GetLocationId())
	}
	return ids
}

// acrossLocations runs fn for every location and merges the results. A
// location that fails is logged and skipped so the other locations are still
// reported; the first error is returned only when every location failed.
func (g *mqlGcpProjectSpeechService) acrossLocations(kind string, fn func(location string) ([]any, error)) ([]any, error) {
	locations := g.speechLocationIds()
	var (
		items    = []any{}
		firstErr error
		failed   int
	)
	for i, r := range fanOut(locations, fn) {
		location, locationItems, err := locations[i], r.items, r.err
		if err != nil {
			if classifyRefusal(err) == nil && isInapplicable(err) {
				continue
			}
			failed++
			if firstErr == nil {
				firstErr = err
			}
			log.Warn().Err(err).Str("kind", kind).Str("location", location).
				Msg("speech location listing failed, continuing with the remaining locations")
			continue
		}
		items = append(items, locationItems...)
	}
	if len(locations) > 0 && failed == len(locations) {
		return nil, firstErr
	}
	return items, nil
}

func (g *mqlGcpProjectSpeechService) recognizers() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	projectId := g.ProjectId.Data
	res, err := g.acrossLocations("recognizers", func(location string) ([]any, error) {
		ctx := context.Background()
		opts, err := speechClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := speech.NewClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()
		recognizers, err := collectSpeechPages(client.ListRecognizers(ctx, &speechpb.ListRecognizersRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		}).Next)
		if err != nil {
			return nil, err
		}
		items := make([]any, 0, len(recognizers))
		for _, r := range recognizers {
			mqlR, err := newMqlSpeechRecognizer(g.MqlRuntime, projectId, r)
			if err != nil {
				return nil, err
			}
			items = append(items, mqlR)
		}
		return items, nil
	})
	if err != nil {
		return listRefusal(err, "cannot list speech recognizers", "speech.recognizers.list")
	}
	return res, nil
}

func (g *mqlGcpProjectSpeechService) customClasses() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	projectId := g.ProjectId.Data
	res, err := g.acrossLocations("customClasses", func(location string) ([]any, error) {
		ctx := context.Background()
		opts, err := speechClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := speech.NewClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()
		classes, err := collectSpeechPages(client.ListCustomClasses(ctx, &speechpb.ListCustomClassesRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		}).Next)
		if err != nil {
			return nil, err
		}
		items := make([]any, 0, len(classes))
		for _, c := range classes {
			r, err := CreateResource(g.MqlRuntime, "gcp.project.speechService.customClass", map[string]*llx.RawData{
				"name":        llx.StringData(c.GetName()),
				"uid":         llx.StringData(c.GetUid()),
				"displayName": llx.StringData(c.GetDisplayName()),
				"location":    llx.StringData(parseLocationFromPath(c.GetName())),
				"state":       llx.StringData(enumString(c.GetState())),
				"reconciling": llx.BoolData(c.GetReconciling()),
				"itemCount":   llx.IntData(len(c.GetItems())),
				"annotations": llx.MapData(strMapToAny(c.GetAnnotations()), types.String),
				"createdAt":   llx.TimeDataPtr(timestampAsTimePtr(c.GetCreateTime())),
				"updatedAt":   llx.TimeDataPtr(timestampAsTimePtr(c.GetUpdateTime())),
				"deletedAt":   llx.TimeDataPtr(timestampAsTimePtr(c.GetDeleteTime())),
				"expiresAt":   llx.TimeDataPtr(timestampAsTimePtr(c.GetExpireTime())),
			})
			if err != nil {
				return nil, err
			}
			cc := r.(*mqlGcpProjectSpeechServiceCustomClass)
			cc.cacheKmsKeyName = c.GetKmsKeyName()
			cc.cacheKmsKeyVersionName = c.GetKmsKeyVersionName()
			items = append(items, cc)
		}
		return items, nil
	})
	if err != nil {
		return listRefusal(err, "cannot list speech custom classes", "speech.customClasses.list")
	}
	return res, nil
}

func (g *mqlGcpProjectSpeechService) phraseSets() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	projectId := g.ProjectId.Data
	res, err := g.acrossLocations("phraseSets", func(location string) ([]any, error) {
		ctx := context.Background()
		opts, err := speechClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := speech.NewClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()
		sets, err := collectSpeechPages(client.ListPhraseSets(ctx, &speechpb.ListPhraseSetsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		}).Next)
		if err != nil {
			return nil, err
		}
		items := make([]any, 0, len(sets))
		for _, p := range sets {
			r, err := CreateResource(g.MqlRuntime, "gcp.project.speechService.phraseSet", map[string]*llx.RawData{
				"name":        llx.StringData(p.GetName()),
				"uid":         llx.StringData(p.GetUid()),
				"displayName": llx.StringData(p.GetDisplayName()),
				"location":    llx.StringData(parseLocationFromPath(p.GetName())),
				"state":       llx.StringData(enumString(p.GetState())),
				"reconciling": llx.BoolData(p.GetReconciling()),
				"phraseCount": llx.IntData(len(p.GetPhrases())),
				"boost":       llx.FloatData(float64(p.GetBoost())),
				"annotations": llx.MapData(strMapToAny(p.GetAnnotations()), types.String),
				"createdAt":   llx.TimeDataPtr(timestampAsTimePtr(p.GetCreateTime())),
				"updatedAt":   llx.TimeDataPtr(timestampAsTimePtr(p.GetUpdateTime())),
				"deletedAt":   llx.TimeDataPtr(timestampAsTimePtr(p.GetDeleteTime())),
				"expiresAt":   llx.TimeDataPtr(timestampAsTimePtr(p.GetExpireTime())),
			})
			if err != nil {
				return nil, err
			}
			ps := r.(*mqlGcpProjectSpeechServicePhraseSet)
			ps.cacheKmsKeyName = p.GetKmsKeyName()
			ps.cacheKmsKeyVersionName = p.GetKmsKeyVersionName()
			items = append(items, ps)
		}
		return items, nil
	})
	if err != nil {
		return listRefusal(err, "cannot list speech phrase sets", "speech.phraseSets.list")
	}
	return res, nil
}

func (g *mqlGcpProjectSpeechService) configs() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	projectId := g.ProjectId.Data
	res, err := g.acrossLocations("configs", func(location string) ([]any, error) {
		ctx := context.Background()
		opts, err := speechClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := speech.NewClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()
		cfg, err := client.GetConfig(ctx, &speechpb.GetConfigRequest{
			Name: fmt.Sprintf("projects/%s/locations/%s/config", projectId, location),
		})
		if err != nil {
			return nil, err
		}
		r, err := CreateResource(g.MqlRuntime, "gcp.project.speechService.config", map[string]*llx.RawData{
			"name":      llx.StringData(cfg.GetName()),
			"location":  llx.StringData(location),
			"updatedAt": llx.TimeDataPtr(timestampAsTimePtr(cfg.GetUpdateTime())),
		})
		if err != nil {
			return nil, err
		}
		c := r.(*mqlGcpProjectSpeechServiceConfig)
		c.cacheKmsKeyName = cfg.GetKmsKeyName()
		return []any{c}, nil
	})
	if err != nil {
		return listRefusal(err, "cannot read speech location configurations", "speech.config.get")
	}
	return res, nil
}

// ---------------------------------------------------------------
// Recognizer
// ---------------------------------------------------------------

type speechRecognizerPosture struct {
	model                  string
	languageCodes          []string
	multiChannelMode       string
	diarizationEnabled     bool
	phraseSets             []string
	inlinePhraseSetCount   int
	inlineCustomClassCount int
}

// speechRecognizerPostureOf reads how a recognizer transcribes audio. The
// model and language codes moved into the default recognition config; a
// recognizer created before that carries them only on the deprecated
// top-level fields, which are read when the config sets none.
func speechRecognizerPostureOf(r *speechpb.Recognizer) speechRecognizerPosture {
	cfg := r.GetDefaultRecognitionConfig()
	res := speechRecognizerPosture{
		model:              cfg.GetModel(),
		languageCodes:      cfg.GetLanguageCodes(),
		multiChannelMode:   enumString(cfg.GetFeatures().GetMultiChannelMode()),
		diarizationEnabled: cfg.GetFeatures().GetDiarizationConfig() != nil,
	}
	if res.model == "" {
		res.model = r.GetModel() //nolint:staticcheck
	}
	if len(res.languageCodes) == 0 {
		res.languageCodes = r.GetLanguageCodes() //nolint:staticcheck
	}
	for _, p := range cfg.GetAdaptation().GetPhraseSets() {
		if name := p.GetPhraseSet(); name != "" {
			res.phraseSets = append(res.phraseSets, name)
		} else if p.GetInlinePhraseSet() != nil {
			res.inlinePhraseSetCount++
		}
	}
	res.inlineCustomClassCount = len(cfg.GetAdaptation().GetCustomClasses())
	return res
}

type mqlGcpProjectSpeechServiceRecognizerInternal struct {
	cacheProjectId         string
	cacheKmsKeyName        string
	cacheKmsKeyVersionName string
	cachePhraseSets        []string
}

func newMqlSpeechRecognizer(runtime *plugin.Runtime, projectId string, r *speechpb.Recognizer) (*mqlGcpProjectSpeechServiceRecognizer, error) {
	p := speechRecognizerPostureOf(r)
	cfg := r.GetDefaultRecognitionConfig()
	features := cfg.GetFeatures()
	languageCodes := make([]any, 0, len(p.languageCodes))
	for _, l := range p.languageCodes {
		languageCodes = append(languageCodes, l)
	}
	res, err := CreateResource(runtime, "gcp.project.speechService.recognizer", map[string]*llx.RawData{
		"name":                        llx.StringData(r.GetName()),
		"uid":                         llx.StringData(r.GetUid()),
		"displayName":                 llx.StringData(r.GetDisplayName()),
		"location":                    llx.StringData(parseLocationFromPath(r.GetName())),
		"model":                       llx.StringData(p.model),
		"languageCodes":               llx.ArrayData(languageCodes, types.String),
		"state":                       llx.StringData(enumString(r.GetState())),
		"reconciling":                 llx.BoolData(r.GetReconciling()),
		"createdAt":                   llx.TimeDataPtr(timestampAsTimePtr(r.GetCreateTime())),
		"updatedAt":                   llx.TimeDataPtr(timestampAsTimePtr(r.GetUpdateTime())),
		"deletedAt":                   llx.TimeDataPtr(timestampAsTimePtr(r.GetDeleteTime())),
		"expiresAt":                   llx.TimeDataPtr(timestampAsTimePtr(r.GetExpireTime())),
		"profanityFilterEnabled":      llx.BoolData(features.GetProfanityFilter()),
		"wordTimeOffsetsEnabled":      llx.BoolData(features.GetEnableWordTimeOffsets()),
		"wordConfidenceEnabled":       llx.BoolData(features.GetEnableWordConfidence()),
		"automaticPunctuationEnabled": llx.BoolData(features.GetEnableAutomaticPunctuation()),
		"spokenPunctuationEnabled":    llx.BoolData(features.GetEnableSpokenPunctuation()),
		"spokenEmojisEnabled":         llx.BoolData(features.GetEnableSpokenEmojis()),
		"multiChannelMode":            llx.StringData(p.multiChannelMode),
		"diarizationEnabled":          llx.BoolData(p.diarizationEnabled),
		"maxAlternatives":             llx.IntData(features.GetMaxAlternatives()),
		"translationTargetLanguage":   llx.StringData(cfg.GetTranslationConfig().GetTargetLanguage()),
		"denoiseAudioEnabled":         llx.BoolData(cfg.GetDenoiserConfig().GetDenoiseAudio()),
		"inlinePhraseSetCount":        llx.IntData(p.inlinePhraseSetCount),
		"inlineCustomClassCount":      llx.IntData(p.inlineCustomClassCount),
		"annotations":                 llx.MapData(strMapToAny(r.GetAnnotations()), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlR := res.(*mqlGcpProjectSpeechServiceRecognizer)
	mqlR.cacheProjectId = projectId
	mqlR.cacheKmsKeyName = r.GetKmsKeyName()
	mqlR.cacheKmsKeyVersionName = r.GetKmsKeyVersionName()
	mqlR.cachePhraseSets = p.phraseSets
	return mqlR, nil
}

func (r *mqlGcpProjectSpeechServiceRecognizer) id() (string, error) {
	return r.Name.Data, r.Name.Error
}

func (r *mqlGcpProjectSpeechServiceRecognizer) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(r.MqlRuntime, &r.KmsKey, r.cacheKmsKeyName)
}

func (r *mqlGcpProjectSpeechServiceRecognizer) kmsKeyVersion() (*mqlGcpProjectKmsServiceKeyringCryptokeyVersion, error) {
	return newKmsCryptoKeyVersionRef(r.MqlRuntime, &r.KmsKeyVersion, r.cacheKmsKeyVersionName)
}

func (r *mqlGcpProjectSpeechServiceRecognizer) phraseSets() ([]any, error) {
	res := []any{}
	if len(r.cachePhraseSets) == 0 {
		return res, nil
	}
	svc, err := NewResource(r.MqlRuntime, "gcp.project.speechService", map[string]*llx.RawData{
		"projectId": llx.StringData(r.cacheProjectId),
	})
	if err != nil {
		return nil, err
	}
	sets := svc.(*mqlGcpProjectSpeechService).GetPhraseSets()
	if sets.Error != nil {
		return nil, sets.Error
	}
	projectNumber := projectNumberOf(r.MqlRuntime, r.cacheProjectId)
	for _, name := range r.cachePhraseSets {
		for _, s := range sets.Data {
			ps := s.(*mqlGcpProjectSpeechServicePhraseSet)
			if sameLocationScopedName(ps.Name.Data, name, r.cacheProjectId, projectNumber) {
				res = append(res, ps)
				break
			}
		}
	}
	return res, nil
}

// ---------------------------------------------------------------
// Custom class, phrase set, and config
// ---------------------------------------------------------------

type mqlGcpProjectSpeechServiceCustomClassInternal struct {
	cacheKmsKeyName        string
	cacheKmsKeyVersionName string
}

func (c *mqlGcpProjectSpeechServiceCustomClass) id() (string, error) {
	return c.Name.Data, c.Name.Error
}

func (c *mqlGcpProjectSpeechServiceCustomClass) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(c.MqlRuntime, &c.KmsKey, c.cacheKmsKeyName)
}

func (c *mqlGcpProjectSpeechServiceCustomClass) kmsKeyVersion() (*mqlGcpProjectKmsServiceKeyringCryptokeyVersion, error) {
	return newKmsCryptoKeyVersionRef(c.MqlRuntime, &c.KmsKeyVersion, c.cacheKmsKeyVersionName)
}

type mqlGcpProjectSpeechServicePhraseSetInternal struct {
	cacheKmsKeyName        string
	cacheKmsKeyVersionName string
}

func (p *mqlGcpProjectSpeechServicePhraseSet) id() (string, error) {
	return p.Name.Data, p.Name.Error
}

func (p *mqlGcpProjectSpeechServicePhraseSet) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(p.MqlRuntime, &p.KmsKey, p.cacheKmsKeyName)
}

func (p *mqlGcpProjectSpeechServicePhraseSet) kmsKeyVersion() (*mqlGcpProjectKmsServiceKeyringCryptokeyVersion, error) {
	return newKmsCryptoKeyVersionRef(p.MqlRuntime, &p.KmsKeyVersion, p.cacheKmsKeyVersionName)
}

type mqlGcpProjectSpeechServiceConfigInternal struct {
	cacheKmsKeyName string
}

func (c *mqlGcpProjectSpeechServiceConfig) id() (string, error) {
	return c.Name.Data, c.Name.Error
}

func (c *mqlGcpProjectSpeechServiceConfig) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(c.MqlRuntime, &c.KmsKey, c.cacheKmsKeyName)
}

// kmsCryptoKeyOfVersion returns the crypto key that owns a crypto key version
// name of the form .../cryptoKeys/{key}/cryptoKeyVersions/{version}, or ""
// for any other name.
func kmsCryptoKeyOfVersion(versionName string) string {
	key, version, ok := strings.Cut(versionName, "/cryptoKeyVersions/")
	if !ok || version == "" || strings.Contains(version, "/") || !strings.Contains(key, "/cryptoKeys/") {
		return ""
	}
	return key
}

// newKmsCryptoKeyVersionRef resolves a crypto key version through the
// versions of the key that owns it. A version that is not listed reads as
// null.
func newKmsCryptoKeyVersionRef(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectKmsServiceKeyringCryptokeyVersion], versionName string) (*mqlGcpProjectKmsServiceKeyringCryptokeyVersion, error) {
	keyName := kmsCryptoKeyOfVersion(versionName)
	if keyName == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, "gcp.project.kmsService.keyring.cryptokey", map[string]*llx.RawData{
		"resourcePath": llx.StringData(keyName),
	})
	if err != nil {
		return nil, err
	}
	versions := res.(*mqlGcpProjectKmsServiceKeyringCryptokey).GetVersions()
	if versions.Error != nil {
		if s, ok := grpcStatusOf(versions.Error); ok && s.Code() == codes.NotFound {
			field.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, versions.Error
	}
	for _, v := range versions.Data {
		version := v.(*mqlGcpProjectKmsServiceKeyringCryptokeyVersion)
		if version.ResourcePath.Data == versionName {
			return version, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
