// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"
	"sync"
	"time"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// sasPropertyScheduleTypes are the asset fingerprint kinds Security Center
// collects. GetPropertyScheduleConfig answers for one kind per request, so the
// schedule for the account is assembled by walking the documented set, the same
// way DescribeGroupedVul is walked per vulnerability type.
var sasPropertyScheduleTypes = []string{
	"scheduler_software_period",
	"scheduler_cron_period",
	"scheduler_sca_period",
	"scheduler_autorun_period",
	"scheduler_lkm_period",
	"scheduler_sca_proxy_period",
}

// sasNoticeChannels decodes the notification route bit field into channel
// names. The API reports a single integer where 1 is text message, 2 is email
// and 4 is internal message, so 7 means all three and 0 means the event type
// raises no notification anywhere.
func sasNoticeChannels(route *int32) []any {
	v := tea.Int32Value(route)
	res := []any{}
	if v&1 != 0 {
		res = append(res, "sms")
	}
	if v&2 != 0 {
		res = append(res, "email")
	}
	if v&4 != 0 {
		res = append(res, "internal")
	}
	return res
}

// sasSwitchEnabled reads the on/off switch the vulnerability scan settings use.
// Only "on" counts; an absent or unrecognised value reads as off so a type
// nobody could read fails a "scanning is enabled" check rather than passing it.
func sasSwitchEnabled(value *string) bool {
	return strings.EqualFold(strings.TrimSpace(tea.StringValue(value)), "on")
}

// sasScheduleHours converts the fingerprint collection interval, which the API
// returns as a string, to hours. An absent or unparseable value is 0, which
// reads as "not scheduled" rather than as an invented frequency.
func sasScheduleHours(value *string) int64 {
	v := strings.TrimSpace(tea.StringValue(value))
	if v == "" {
		return 0
	}
	hours, err := strconv.Atoi(v)
	if err != nil || hours < 0 {
		return 0
	}
	return int64(hours)
}

// mqlAlicloudSasConfigInternal memoizes each settings call, so a query touching
// several fields backed by one API pays for it once.
type mqlAlicloudSasConfigInternal struct {
	client *sasclient.Client

	virusLock sync.Mutex
	virusDone bool
	virus     *sasclient.GetVirusScanConfigResponseBodyData

	checkLock sync.Mutex
	checkDone bool
	check     *sasclient.GetCheckConfigResponseBody

	autoFixLock sync.Mutex
	autoFixDone bool
	autoFix     *sasclient.DescribeAutoFixConfigResponseBodyData
	autoFixErr  error
}

// config exposes the account's Security Center settings. It is reached through
// the center that owns the account, which the service resource has already
// probed.
func (r *mqlAlicloudSas) config() (*mqlAlicloudSasConfig, error) {
	client, ok, err := r.sasClient()
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Config.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.config", map[string]*llx.RawData{
		"__id": llx.StringData("alicloud.sas.config"),
	})
	if err != nil {
		return nil, err
	}
	cfg := resource.(*mqlAlicloudSasConfig)
	cfg.client = client
	return cfg, nil
}

func (r *mqlAlicloudSasConfig) id() (string, error) {
	return "alicloud.sas.config", nil
}

// virusScanConfig lazily reads the scheduled antivirus scan settings and
// memoizes them, so the five virus scan fields share one call.
func (r *mqlAlicloudSasConfig) virusScanConfig() *sasclient.GetVirusScanConfigResponseBodyData {
	r.virusLock.Lock()
	defer r.virusLock.Unlock()
	if r.virusDone {
		return r.virus
	}
	r.virusDone = true

	if r.client == nil {
		return nil
	}
	resp, err := r.client.GetVirusScanConfig(&sasclient.GetVirusScanConfigRequest{})
	if err != nil || resp == nil || resp.Body == nil {
		return nil
	}
	r.virus = resp.Body.Data
	return r.virus
}

func (r *mqlAlicloudSasConfig) virusScanEnabled() (bool, error) {
	cfg := r.virusScanConfig()
	if cfg == nil {
		return false, nil
	}
	return tea.Int32Value(cfg.Enable) == 1, nil
}

func (r *mqlAlicloudSasConfig) virusScanInterval() (int64, error) {
	cfg := r.virusScanConfig()
	if cfg == nil {
		return 0, nil
	}
	return int64(tea.Int32Value(cfg.IntervalPeriod)), nil
}

func (r *mqlAlicloudSasConfig) virusScanPeriodUnit() (string, error) {
	cfg := r.virusScanConfig()
	if cfg == nil {
		return "", nil
	}
	return tea.StringValue(cfg.PeriodUnit), nil
}

func (r *mqlAlicloudSasConfig) virusScanPaths() ([]any, error) {
	cfg := r.virusScanConfig()
	if cfg == nil {
		return []any{}, nil
	}
	return sasStrings(cfg.ScanPath), nil
}

func (r *mqlAlicloudSasConfig) virusScanType() (string, error) {
	cfg := r.virusScanConfig()
	if cfg == nil {
		return "", nil
	}
	return tea.StringValue(cfg.ScanType), nil
}

// checkConfig lazily reads the configuration assessment schedule and memoizes
// it, so the four assessment fields share one call.
func (r *mqlAlicloudSasConfig) checkConfig() *sasclient.GetCheckConfigResponseBody {
	r.checkLock.Lock()
	defer r.checkLock.Unlock()
	if r.checkDone {
		return r.check
	}
	r.checkDone = true

	if r.client == nil {
		return nil
	}
	resp, err := r.client.GetCheckConfig(&sasclient.GetCheckConfigRequest{})
	if err != nil || resp == nil || resp.Body == nil {
		return nil
	}
	r.check = resp.Body
	return r.check
}

func (r *mqlAlicloudSasConfig) configAssessmentEnabled() (bool, error) {
	cfg := r.checkConfig()
	if cfg == nil {
		return false, nil
	}
	return tea.BoolValue(cfg.EnableAutoCheck), nil
}

func (r *mqlAlicloudSasConfig) configAssessmentAutoAddEnabled() (bool, error) {
	cfg := r.checkConfig()
	if cfg == nil {
		return false, nil
	}
	return tea.BoolValue(cfg.EnableAddCheck), nil
}

func (r *mqlAlicloudSasConfig) configAssessmentCycleDays() ([]any, error) {
	cfg := r.checkConfig()
	if cfg == nil {
		return []any{}, nil
	}
	res := []any{}
	for _, day := range cfg.CycleDays {
		if day == nil {
			continue
		}
		res = append(res, int64(*day))
	}
	return res, nil
}

func (r *mqlAlicloudSasConfig) configAssessmentFrequency() (string, error) {
	cfg := r.checkConfig()
	if cfg == nil || tea.StringValue(cfg.Frequency) == "" {
		r.ConfigAssessmentFrequency.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *cfg.Frequency, nil
}

func (r *mqlAlicloudSasConfig) configAssessmentDaysOfMonth() ([]any, error) {
	cfg := r.checkConfig()
	if cfg == nil {
		return []any{}, nil
	}
	return int32PtrsToInts(cfg.DaysOfMonth), nil
}

// int32PtrsToInts converts an SDK list of *int32 to MQL ints, skipping nils.
func int32PtrsToInts(in []*int32) []any {
	res := []any{}
	for _, v := range in {
		if v != nil {
			res = append(res, int64(*v))
		}
	}
	return res
}

func (r *mqlAlicloudSasConfig) configAssessmentStandards() ([]any, error) {
	cfg := r.checkConfig()
	if cfg == nil {
		return []any{}, nil
	}
	res := []any{}
	for _, standard := range cfg.Standards {
		if standard == nil {
			continue
		}
		name := tea.StringValue(standard.ShowName)
		if name == "" {
			continue
		}
		res = append(res, name)
	}
	return res, nil
}

// webPaths lists the directories webshell detection covers. The listing is
// page-numbered, so it is walked to the end rather than reporting the first
// page as the whole scope.
func (r *mqlAlicloudSasConfig) webPaths() ([]any, error) {
	if r.client == nil {
		return []any{}, nil
	}

	res := []any{}
	currentPage := int32(1)
	for {
		resp, err := r.client.DescribeWebPath(&sasclient.DescribeWebPathRequest{
			CurrentPage: new(currentPage),
			PageSize:    new(sasPageSize),
		})
		if err != nil {
			return nil, err
		}
		if resp == nil || resp.Body == nil {
			break
		}

		items := resp.Body.ConfigList
		for _, item := range items {
			if item == nil {
				continue
			}
			path := tea.StringValue(item.WebPath)
			if path == "" {
				// the path is the cache key; an entry without one would collide
				// with every other unnamed entry and report the first's values
				log.Debug().Msg("alicloud> skipping Security Center web path with no path")
				continue
			}
			targets := map[string]any{}
			for _, target := range item.TargetList {
				if target == nil || target.Target == nil || *target.Target == "" {
					continue
				}
				targets[*target.Target] = tea.StringValue(target.TargetType)
			}
			resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.webPath", map[string]*llx.RawData{
				"__id":        llx.StringData(path),
				"webPath":     llx.StringData(path),
				"webPathType": llx.StringDataPtr(item.WebPathType),
				"targets":     llx.MapData(targets, types.String),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, resource)
		}

		if len(items) < int(sasPageSize) {
			break
		}
		currentPage++
	}
	return res, nil
}

// noticeConfigs lists where each kind of Security Center event is notified.
func (r *mqlAlicloudSasConfig) noticeConfigs() ([]any, error) {
	if r.client == nil {
		return []any{}, nil
	}

	resp, err := r.client.DescribeNoticeConfig(&sasclient.DescribeNoticeConfigRequest{})
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return []any{}, nil
	}

	res := []any{}
	for _, notice := range resp.Body.NoticeConfigList {
		if notice == nil {
			continue
		}
		project := tea.StringValue(notice.Project)
		if project == "" {
			log.Debug().Msg("alicloud> skipping Security Center notice config with no project")
			continue
		}
		resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.noticeConfig", map[string]*llx.RawData{
			"__id":      llx.StringData(project),
			"project":   llx.StringData(project),
			"category":  llx.StringDataPtr(notice.Category),
			"channels":  llx.ArrayData(sasNoticeChannels(notice.Route), types.String),
			"route":     llx.IntData(int64(tea.Int32Value(notice.Route))),
			"timeLimit": llx.IntData(int64(tea.Int32Value(notice.TimeLimit))),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}
	return res, nil
}

// vulnerabilityConfigs lists the scan setting for each vulnerability type.
func (r *mqlAlicloudSasConfig) vulnerabilityConfigs() ([]any, error) {
	if r.client == nil {
		return []any{}, nil
	}

	resp, err := r.client.DescribeVulConfig(&sasclient.DescribeVulConfigRequest{})
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return []any{}, nil
	}

	res := []any{}
	for _, target := range resp.Body.TargetConfigs {
		if target == nil {
			continue
		}
		vulType := tea.StringValue(target.Type)
		if vulType == "" {
			log.Debug().Msg("alicloud> skipping Security Center vulnerability config with no type")
			continue
		}
		resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.vulnerabilityConfig", map[string]*llx.RawData{
			"__id":    llx.StringData(vulType),
			"type":    llx.StringData(vulType),
			"enabled": llx.BoolData(sasSwitchEnabled(target.OverAllConfig)),
			"config":  llx.StringDataPtr(target.Config),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}
	return res, nil
}

// propertySchedules lists how often each kind of asset fingerprint is
// collected. GetPropertyScheduleConfig answers for one kind per request, so the
// documented set is walked; a kind the account has not configured is skipped
// rather than reported with an invented frequency.
func (r *mqlAlicloudSasConfig) propertySchedules() ([]any, error) {
	if r.client == nil {
		return []any{}, nil
	}

	res := []any{}
	for _, scheduleType := range sasPropertyScheduleTypes {
		resp, err := r.client.GetPropertyScheduleConfig(&sasclient.GetPropertyScheduleConfigRequest{
			Type: new(scheduleType),
		})
		if err != nil {
			// one fingerprint kind that cannot be read must not drop the rest
			log.Debug().Err(err).Str("type", scheduleType).
				Msg("alicloud> could not read Security Center fingerprint schedule")
			continue
		}
		if resp == nil || resp.Body == nil || resp.Body.PropertyScheduleConfig == nil {
			continue
		}
		cfg := resp.Body.PropertyScheduleConfig

		var nextSchedule *time.Time
		if next := tea.Int64Value(cfg.NextScheduleTime); next > 0 {
			t := time.UnixMilli(next).UTC()
			nextSchedule = &t
		}

		resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.propertySchedule", map[string]*llx.RawData{
			"__id":             llx.StringData(scheduleType),
			"type":             llx.StringData(scheduleType),
			"scheduleHours":    llx.IntData(sasScheduleHours(cfg.ScheduleTime)),
			"nextScheduleTime": llx.TimeDataPtr(nextSchedule),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}
	return res, nil
}

func (r *mqlAlicloudSasWebPath) id() (string, error) {
	return r.WebPath.Data, nil
}

func (r *mqlAlicloudSasNoticeConfig) id() (string, error) {
	return r.Project.Data, nil
}

func (r *mqlAlicloudSasVulnerabilityConfig) id() (string, error) {
	return r.Type.Data, nil
}

func (r *mqlAlicloudSasPropertySchedule) id() (string, error) {
	return r.Type.Data, nil
}

// sasStrings flattens a pointer-string slice, dropping nil and empty entries so
// a blank does not surface as a configured path.
func sasStrings(in []*string) []any {
	res := []any{}
	for _, v := range in {
		if v == nil || *v == "" {
			continue
		}
		res = append(res, *v)
	}
	return res
}

// ---------------------------------------------------------------------------
// automatic vulnerability fixing
// ---------------------------------------------------------------------------

// autoFixConfig reads the automatic vulnerability fix configuration once and
// memoizes it, so every autoFix field shares one call. The request carries no
// ConfigId, which asks for the account's configuration. A nil result without
// an error means automatic fixing was never configured.
func (r *mqlAlicloudSasConfig) autoFixConfig() (*sasclient.DescribeAutoFixConfigResponseBodyData, error) {
	r.autoFixLock.Lock()
	defer r.autoFixLock.Unlock()
	if r.autoFixDone {
		return r.autoFix, r.autoFixErr
	}
	r.autoFixDone = true

	if r.client == nil {
		return nil, nil
	}
	resp, err := r.client.DescribeAutoFixConfig(&sasclient.DescribeAutoFixConfigRequest{})
	if err != nil {
		r.autoFixErr = classifyAlicloudError(err, "yundun-sas:DescribeAutoFixConfig")
		return nil, r.autoFixErr
	}
	if resp != nil && resp.Body != nil {
		r.autoFix = resp.Body.Data
	}
	return r.autoFix, nil
}

// sasAutoFixFlag reads the 0/1 switches of the auto-fix configuration. Only 1
// is on, so an absent or unknown value fails an "is on" check.
func sasAutoFixFlag(v *int32) bool {
	return tea.Int32Value(v) == 1
}

// sasAutoFixIntervalDays converts the auto-fix interval to days. The API
// gives the interval with a unit of day or week; any other unit, or a missing
// or non-positive interval, is nil rather than a guessed number of days.
func sasAutoFixIntervalDays(interval *int32, unit *string) *int64 {
	if interval == nil || *interval <= 0 {
		return nil
	}
	n := int64(*interval)
	switch strings.ToLower(strings.TrimSpace(tea.StringValue(unit))) {
	case "day":
		return &n
	case "week":
		days := n * 7
		return &days
	}
	return nil
}

// sasAutoFixPriorities splits the comma-separated fix priorities, for example
// "asap,later,nntf".
func sasAutoFixPriorities(necessity *string) []any {
	res := []any{}
	for _, p := range strings.Split(tea.StringValue(necessity), ",") {
		if p = strings.TrimSpace(p); p != "" {
			res = append(res, p)
		}
	}
	return res
}

func (r *mqlAlicloudSasConfig) autoFixEnabled() (bool, error) {
	cfg, err := r.autoFixConfig()
	if err != nil || cfg == nil {
		return false, err
	}
	return sasAutoFixFlag(cfg.Enable), nil
}

func (r *mqlAlicloudSasConfig) autoFixType() (string, error) {
	cfg, err := r.autoFixConfig()
	if err != nil {
		return "", err
	}
	if cfg == nil || tea.StringValue(cfg.Type) == "" {
		r.AutoFixType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *cfg.Type, nil
}

func (r *mqlAlicloudSasConfig) autoFixIntervalDays() (int64, error) {
	cfg, err := r.autoFixConfig()
	if err != nil {
		return 0, err
	}
	var days *int64
	if cfg != nil {
		days = sasAutoFixIntervalDays(cfg.FixInterval, cfg.PeriodUnit)
	}
	if days == nil {
		r.AutoFixIntervalDays.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *days, nil
}

func (r *mqlAlicloudSasConfig) autoFixSnapshotEnabled() (bool, error) {
	cfg, err := r.autoFixConfig()
	if err != nil || cfg == nil {
		return false, err
	}
	return sasAutoFixFlag(cfg.NeedSnapshot), nil
}

func (r *mqlAlicloudSasConfig) autoFixSnapshotRetentionDays() (int64, error) {
	cfg, err := r.autoFixConfig()
	if err != nil {
		return 0, err
	}
	if cfg == nil || cfg.SnapshotTime == nil {
		r.AutoFixSnapshotRetentionDays.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*cfg.SnapshotTime), nil
}

func (r *mqlAlicloudSasConfig) autoFixAllMachines() (bool, error) {
	cfg, err := r.autoFixConfig()
	if err != nil || cfg == nil {
		return false, err
	}
	return sasAutoFixFlag(cfg.AllUuid), nil
}

func (r *mqlAlicloudSasConfig) autoFixAllVulnerabilities() (bool, error) {
	cfg, err := r.autoFixConfig()
	if err != nil || cfg == nil {
		return false, err
	}
	return sasAutoFixFlag(cfg.AllRule), nil
}

func (r *mqlAlicloudSasConfig) autoFixPriorities() ([]any, error) {
	cfg, err := r.autoFixConfig()
	if err != nil || cfg == nil {
		return []any{}, err
	}
	return sasAutoFixPriorities(cfg.Necessity), nil
}

// sasService returns the Security Center service resource, whose machine and
// vulnerability lists the auto-fix references are resolved against.
func (r *mqlAlicloudSasConfig) sasService() (*mqlAlicloudSas, error) {
	svc, err := CreateResource(r.MqlRuntime, "alicloud.sas", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return svc.(*mqlAlicloudSas), nil
}

// autoFixMachines resolves the configured machine UUIDs against the machine
// listing, which is fetched once and shared. A UUID with no listed machine is
// left out: the machine has left the inventory.
func (r *mqlAlicloudSasConfig) autoFixMachines() ([]any, error) {
	cfg, err := r.autoFixConfig()
	if err != nil || cfg == nil || len(cfg.Uuids) == 0 {
		return []any{}, err
	}
	svc, err := r.sasService()
	if err != nil {
		return nil, err
	}
	machines := svc.GetMachines()
	if machines.Error != nil {
		return nil, machines.Error
	}
	return sasMatchByKey(machines.Data, strPtrsToStrings(cfg.Uuids), func(x any) string {
		if m, ok := x.(*mqlAlicloudSasMachine); ok {
			return m.Uuid.Data
		}
		return ""
	}), nil
}

// autoFixVulnerabilities resolves the configured fix rules against the
// vulnerability listing by type and name, the vulnerability's identity.
func (r *mqlAlicloudSasConfig) autoFixVulnerabilities() ([]any, error) {
	cfg, err := r.autoFixConfig()
	if err != nil || cfg == nil || len(cfg.Rules) == 0 {
		return []any{}, err
	}
	keys := []string{}
	for _, rule := range cfg.Rules {
		if rule == nil || tea.StringValue(rule.Name) == "" {
			continue
		}
		keys = append(keys, tea.StringValue(rule.Type)+"/"+tea.StringValue(rule.Name))
	}
	if len(keys) == 0 {
		return []any{}, nil
	}
	svc, err := r.sasService()
	if err != nil {
		return nil, err
	}
	vulns := svc.GetVulnerabilities()
	if vulns.Error != nil {
		return nil, vulns.Error
	}
	return sasMatchByKey(vulns.Data, keys, func(x any) string {
		if v, ok := x.(*mqlAlicloudSasVulnerability); ok {
			return v.Type.Data + "/" + v.Name.Data
		}
		return ""
	}), nil
}

// sasMatchByKey returns the items whose key is in keys, in the order of keys,
// each at most once. Keys with no matching item are dropped.
func sasMatchByKey(items []any, keys []string, key func(any) string) []any {
	byKey := make(map[string]any, len(items))
	for _, item := range items {
		if k := key(item); k != "" {
			byKey[k] = item
		}
	}
	res := []any{}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k] {
			continue
		}
		seen[k] = true
		if item, ok := byKey[k]; ok {
			res = append(res, item)
		}
	}
	return res
}
