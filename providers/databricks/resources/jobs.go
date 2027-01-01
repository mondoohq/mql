// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"

	databricks "github.com/databricks/databricks-sdk-go"
	"github.com/databricks/databricks-sdk-go/service/compute"
	"github.com/databricks/databricks-sdk-go/service/jobs"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// mqlDatabricksJobTriggerInternal keeps the upstream jobs a job completion
// trigger monitors, so upstreamJobs resolves them without re-reading the job.
type mqlDatabricksJobTriggerInternal struct {
	upstream []jobs.JobCompletionTriggerConfigurationMonitoredJob
}

// mqlDatabricksJobInternal keeps the settings the job was built from so tasks
// and job clusters map without re-listing. The list response truncates both
// collections for large jobs and reports that through hasMore, in which case the
// full settings are read once from the job detail.
type mqlDatabricksJobInternal struct {
	settings      jobs.JobSettings
	hasMore       bool
	detailFetched atomic.Bool
	detail        *jobs.Job
	detailLock    sync.Mutex

	// policyCompliant and policyViolations come from one call, fetched at most
	// once per job.
	policyComplianceOnce sync.Once
	policyCompliance     jobCompliance
}

// runAsOf resolves the identity a job executes as. Exactly one of the three name
// fields is set, and a job that sets none runs as its creator.
func runAsOf(runAs *jobs.JobRunAs, creator string) (name string, kind string) {
	if runAs != nil {
		switch {
		case runAs.UserName != "":
			return runAs.UserName, principalKindUser
		case runAs.ServicePrincipalName != "":
			return runAs.ServicePrincipalName, principalKindServicePrincipal
		case runAs.GroupName != "":
			return runAs.GroupName, principalKindGroup
		}
	}
	if creator == "" {
		return "", ""
	}
	return creator, principalKindUser
}

// notificationEmailsOf collects every address a job notifies, about a run
// outcome or about platform maintenance of a continuous job. The API groups
// addresses by event, but for review what matters is the full set of
// recipients, so the events are unioned with duplicates removed.
func notificationEmailsOf(n *jobs.JobEmailNotifications) []string {
	if n == nil {
		return nil
	}
	seen := map[string]struct{}{}
	out := []string{}
	for _, group := range [][]string{
		n.OnStart, n.OnSuccess, n.OnFailure,
		n.OnDurationWarningThresholdExceeded, n.OnStreamingBacklogExceeded,
		n.OnMaintenanceStart, n.OnMaintenanceComplete,
	} {
		for _, addr := range group {
			if addr == "" {
				continue
			}
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}
	return out
}

// webhookNotificationIdsOf collects the notification destinations webhooks are
// sent to, unioned across run and maintenance events for the same reason as the
// email addresses.
func webhookNotificationIdsOf(n *jobs.WebhookNotifications) []string {
	if n == nil {
		return nil
	}
	seen := map[string]struct{}{}
	out := []string{}
	for _, group := range [][]jobs.Webhook{
		n.OnStart, n.OnSuccess, n.OnFailure,
		n.OnDurationWarningThresholdExceeded, n.OnStreamingBacklogExceeded,
		n.OnMaintenanceStart, n.OnMaintenanceComplete,
	} {
		for i := range group {
			id := group[i].Id
			if id == "" {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

// jobLibrariesToDict flattens each task library to its type and the coordinate
// or path it resolves to, matching the shape pipelineLibraryToDict produces so
// both collections are queried the same way. The library is a union in which
// exactly one source field is set, and only JSON-native values are used, as llx
// dicts accept nothing else.
func jobLibrariesToDict(libs []compute.Library) []any {
	out := make([]any, 0, len(libs))
	for i := range libs {
		l := libs[i]
		var entry map[string]any
		switch {
		case l.Maven != nil:
			entry = map[string]any{
				"type":       "maven",
				"coordinate": l.Maven.Coordinates,
				"repository": l.Maven.Repo,
			}
		case l.Pypi != nil:
			entry = map[string]any{
				"type":       "pypi",
				"coordinate": l.Pypi.Package,
				"repository": l.Pypi.Repo,
			}
		case l.Cran != nil:
			entry = map[string]any{
				"type":       "cran",
				"coordinate": l.Cran.Package,
				"repository": l.Cran.Repo,
			}
		case l.Jar != "":
			entry = map[string]any{"type": "jar", "path": l.Jar}
		case l.Whl != "":
			entry = map[string]any{"type": "whl", "path": l.Whl}
		case l.Egg != "":
			entry = map[string]any{"type": "egg", "path": l.Egg}
		case l.Requirements != "":
			entry = map[string]any{"type": "requirements", "path": l.Requirements}
		default:
			// A library whose source this SDK version does not model still needs
			// to appear, otherwise the list silently under-reports.
			entry = map[string]any{"type": "", "path": ""}
		}
		out = append(out, entry)
	}
	return out
}

func (r *mqlDatabricks) jobs() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	// ExpandTasks makes the list return each job's tasks and job clusters, which
	// avoids a Get per job. Jobs above the expansion limit still need the detail
	// call, and flag that through HasMore.
	list, err := ws.Jobs.ListAll(context.Background(), jobs.ListJobsRequest{ExpandTasks: true})
	if err != nil {
		return nil, err
	}

	out := []any{}
	for i := range list {
		res, err := newMqlDatabricksJob(r.MqlRuntime, list[i])
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func newMqlDatabricksJob(runtime *plugin.Runtime, job jobs.BaseJob) (*mqlDatabricksJob, error) {
	settings := jobs.JobSettings{}
	if job.Settings != nil {
		settings = *job.Settings
	}

	runAs, runAsType := runAsOf(settings.RunAs, job.CreatorUserName)

	scheduleCron := ""
	scheduleTimezone := ""
	schedulePause := ""
	if settings.Schedule != nil {
		scheduleCron = settings.Schedule.QuartzCronExpression
		scheduleTimezone = settings.Schedule.TimezoneId
		schedulePause = string(settings.Schedule.PauseStatus)
	}

	continuousPause := ""
	// A job with no maintenance window reports the three window fields as null
	// rather than as ""/0: start hour 0 is a legitimate window (midnight), so a
	// zero value would report a real window on every job that sets none.
	maintenanceDayOfWeek := llx.NilData
	maintenanceStartHour := llx.NilData
	maintenanceTimezoneId := llx.NilData
	if settings.Continuous != nil {
		continuousPause = string(settings.Continuous.PauseStatus)
		if w := settings.Continuous.MaintenanceWindow; w != nil {
			maintenanceDayOfWeek = llx.StringData(string(w.DayOfWeek))
			maintenanceStartHour = llx.IntData(int64(w.StartHour))
			maintenanceTimezoneId = llx.StringData(w.TimezoneId)
		}
	}

	deploymentKind := ""
	deploymentId := ""
	if settings.Deployment != nil {
		deploymentKind = string(settings.Deployment.Kind)
		deploymentId = settings.Deployment.DeploymentId
	}

	gitUrl := ""
	gitProvider := ""
	gitBranch := ""
	gitTag := ""
	gitCommit := ""
	if settings.GitSource != nil {
		gitUrl = settings.GitSource.GitUrl
		gitProvider = string(settings.GitSource.GitProvider)
		gitBranch = settings.GitSource.GitBranch
		gitTag = settings.GitSource.GitTag
		gitCommit = settings.GitSource.GitCommit
	}

	jobId := strconv.FormatInt(job.JobId, 10)
	res, err := CreateResource(runtime, "databricks.job", map[string]*llx.RawData{
		"__id":                                  llx.StringData("databricks.job/" + jobId),
		"id":                                    llx.IntData(job.JobId),
		"name":                                  llx.StringData(settings.Name),
		"description":                           llx.StringData(settings.Description),
		"createdTime":                           llx.TimeDataPtr(epochMsTime(job.CreatedTime)),
		"creatorUserName":                       llx.StringData(job.CreatorUserName),
		"runAs":                                 llx.StringData(runAs),
		"runAsType":                             llx.StringData(runAsType),
		"format":                                llx.StringData(string(settings.Format)),
		"editMode":                              llx.StringData(string(settings.EditMode)),
		"maxConcurrentRuns":                     llx.IntData(int64(settings.MaxConcurrentRuns)),
		"timeoutSeconds":                        llx.IntData(int64(settings.TimeoutSeconds)),
		"tags":                                  llx.MapData(strMap(settings.Tags), types.String),
		"scheduleCronExpression":                llx.StringData(scheduleCron),
		"scheduleTimezoneId":                    llx.StringData(scheduleTimezone),
		"schedulePauseStatus":                   llx.StringData(schedulePause),
		"continuousPauseStatus":                 llx.StringData(continuousPause),
		"continuousMaintenanceWindowDayOfWeek":  maintenanceDayOfWeek,
		"continuousMaintenanceWindowStartHour":  maintenanceStartHour,
		"continuousMaintenanceWindowTimezoneId": maintenanceTimezoneId,
		"performanceTarget":                     llx.StringData(string(settings.PerformanceTarget)),
		"durationTarget":                        nonEmptyString(settings.DurationTarget),
		"deploymentKind":                        llx.StringData(deploymentKind),
		"deploymentId":                          llx.StringData(deploymentId),
		"parentPath":                            llx.StringData(settings.ParentPath),
		"gitUrl":                                llx.StringData(gitUrl),
		"gitProvider":                           llx.StringData(gitProvider),
		"gitBranch":                             llx.StringData(gitBranch),
		"gitTag":                                llx.StringData(gitTag),
		"gitCommit":                             llx.StringData(gitCommit),
		"notificationEmails":                    llx.ArrayData(strSlice(notificationEmailsOf(settings.EmailNotifications)), types.String),
		"webhookNotificationIds":                llx.ArrayData(strSlice(webhookNotificationIdsOf(settings.WebhookNotifications)), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlJob := res.(*mqlDatabricksJob)
	mqlJob.settings = settings
	mqlJob.hasMore = job.HasMore
	return mqlJob, nil
}

// jobSettings returns the settings to read tasks and job clusters from. The list
// response is authoritative unless it reported truncation, in which case the
// full settings are fetched once and memoized.
func (r *mqlDatabricksJob) jobSettings() (jobs.JobSettings, error) {
	if !r.hasMore {
		return r.settings, nil
	}
	detail, err := r.jobDetail()
	if err != nil {
		return jobs.JobSettings{}, err
	}
	return settingsOf(detail, r.settings), nil
}

// jobDetail reads the job through the get endpoint once and memoizes it.
func (r *mqlDatabricksJob) jobDetail() (*jobs.Job, error) {
	if r.detailFetched.Load() {
		return r.detail, nil
	}
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailFetched.Load() {
		return r.detail, nil
	}

	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	detail, err := ws.Jobs.GetByJobId(context.Background(), r.Id.Data)
	if err != nil {
		return nil, err
	}
	r.detail = detail
	r.detailFetched.Store(true)
	return r.detail, nil
}

// jobEnvironmentVariables returns the job's named environment variable
// entries.
func (r *mqlDatabricksJob) jobEnvironmentVariables() ([]jobs.JobEnvironmentVariables, error) {
	settings, err := r.jobSettings()
	if err != nil {
		return nil, err
	}
	return environmentVariablesOf(settings, r.jobDetail)
}

// environmentVariablesOf picks the environment variable entries out of the
// settings the job was listed with. The list endpoint is not documented to
// carry this block, so an empty block is confirmed against the job detail
// rather than reported as "none": a job whose entries were left out of the list
// would otherwise read as defining no variables at all.
func environmentVariablesOf(settings jobs.JobSettings, detail func() (*jobs.Job, error)) ([]jobs.JobEnvironmentVariables, error) {
	if len(settings.EnvironmentVariables) > 0 {
		return settings.EnvironmentVariables, nil
	}
	d, err := detail()
	if err != nil {
		return nil, err
	}
	return settingsOf(d, settings).EnvironmentVariables, nil
}

// environmentVariableNamesOf collects the names of the variables a job sets
// inline, across all of its entries, sorted and with duplicates removed. Values
// are never read: they are free-form strings that may hold credentials.
func environmentVariableNamesOf(entries []jobs.JobEnvironmentVariables) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for i := range entries {
		if entries[i].Spec == nil {
			continue
		}
		for name := range entries[i].Spec.Variables {
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// environmentVariableFilesOf collects the paths of the .env files a job loads,
// across all of its entries, in declaration order with duplicates removed.
func environmentVariableFilesOf(entries []jobs.JobEnvironmentVariables) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for i := range entries {
		if entries[i].Spec == nil {
			continue
		}
		for _, path := range entries[i].Spec.Files {
			if path == "" {
				continue
			}
			if _, ok := seen[path]; ok {
				continue
			}
			seen[path] = struct{}{}
			out = append(out, path)
		}
	}
	return out
}

func (r *mqlDatabricksJob) environmentVariableNames() ([]any, error) {
	entries, err := r.jobEnvironmentVariables()
	if err != nil {
		return nil, err
	}
	return strSlice(environmentVariableNamesOf(entries)), nil
}

func (r *mqlDatabricksJob) environmentVariableFiles() ([]any, error) {
	entries, err := r.jobEnvironmentVariables()
	if err != nil {
		return nil, err
	}
	return strSlice(environmentVariableFilesOf(entries)), nil
}

// settingsOf prefers the detail settings, falling back to the truncated list
// settings when the detail carries none.
func settingsOf(detail *jobs.Job, fallback jobs.JobSettings) jobs.JobSettings {
	if detail != nil && detail.Settings != nil {
		return *detail.Settings
	}
	return fallback
}

func (r *mqlDatabricksJob) jobClusters() ([]any, error) {
	settings, err := r.jobSettings()
	if err != nil {
		return nil, err
	}

	idPrefix := "databricks.job/" + strconv.FormatInt(r.Id.Data, 10)
	out := []any{}
	for i := range settings.JobClusters {
		jc := settings.JobClusters[i]

		// NewCluster became a pointer in SDK v0.172. The API requires it
		// alongside the key, so nil means a shape we do not understand: report
		// the cluster with its key and an empty spec rather than dropping it
		// from the list, which would read as a job with fewer clusters.
		spec := compute.ClusterSpec{}
		if jc.NewCluster != nil {
			spec = *jc.NewCluster
		}

		res, err := newMqlDatabricksClusterSpec(r.MqlRuntime, idPrefix, jobClusterSpecFields(jc.JobClusterKey, spec))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// triggerTypeOf names the kind of source that starts a run. A trigger
// configuration is a union in which exactly one kind member is populated, and
// the populated member is the discriminator. The default branch reports unknown
// so a kind the SDK models but this provider does not classify still appears in
// the list rather than vanishing from it.
func triggerTypeOf(t jobs.TriggerConfiguration) string {
	switch {
	case t.Schedule != nil:
		return "schedule"
	case t.Periodic != nil:
		return "periodic"
	case t.FileArrival != nil:
		return "file_arrival"
	case t.TableUpdate != nil:
		return "table_update"
	case t.Model != nil:
		return "model"
	case t.Continuous != nil:
		return "continuous"
	case t.JobCompletion != nil:
		return "job_completion"
	default:
		return "unknown"
	}
}

func (r *mqlDatabricksJob) triggers() ([]any, error) {
	settings, err := r.jobSettings()
	if err != nil {
		return nil, err
	}

	jobId := strconv.FormatInt(r.Id.Data, 10)
	out := []any{}
	for i := range settings.Triggers {
		t := settings.Triggers[i]

		// Only the members belonging to the trigger's own kind carry values.
		// The rest stay at their zero value, which is what the schema documents
		// for a field that does not apply to this kind.
		args := map[string]*llx.RawData{
			// A trigger carries no key of its own, so the cache id is the job
			// plus the position in the list. That is the order the API returns
			// and the order TriggerDetails is aligned to.
			"__id":                          llx.StringData("databricks.job/" + jobId + "/trigger/" + strconv.Itoa(i)),
			"triggerType":                   llx.StringData(triggerTypeOf(t)),
			"pauseStatus":                   llx.StringData(string(t.PauseStatus)),
			"cronExpression":                llx.StringData(""),
			"timezoneId":                    llx.StringData(""),
			"periodicInterval":              llx.IntData(0),
			"periodicUnit":                  llx.StringData(""),
			"fileArrivalUrl":                llx.StringData(""),
			"tableNames":                    llx.ArrayData([]any{}, types.String),
			"tableUpdateCondition":          llx.StringData(""),
			"modelSecurableName":            llx.StringData(""),
			"modelCondition":                llx.StringData(""),
			"modelAliases":                  llx.ArrayData([]any{}, types.String),
			"continuousTaskRetryMode":       llx.StringData(""),
			"minTimeBetweenTriggersSeconds": llx.IntData(0),
			"waitAfterLastChangeSeconds":    llx.IntData(0),
			"sqlConditionQueryId":           llx.StringData(""),
			"sqlConditionWarehouseId":       llx.StringData(""),
			"sqlConditionTriggerMode":       llx.StringData(""),
			"sqlConditionFilePath":          llx.StringData(""),
			"sqlConditionFileSource":        llx.StringData(""),
			"jobCompletionIfStatus":         llx.StringData(""),
			"upstreamWorkspaceIds":          llx.ArrayData([]any{}, types.String),
		}
		var upstream []jobs.JobCompletionTriggerConfigurationMonitoredJob

		switch {
		case t.Schedule != nil:
			args["cronExpression"] = llx.StringData(t.Schedule.QuartzCronExpression)
			args["timezoneId"] = llx.StringData(t.Schedule.TimezoneId)
		case t.Periodic != nil:
			args["periodicInterval"] = llx.IntData(int64(t.Periodic.Interval))
			args["periodicUnit"] = llx.StringData(string(t.Periodic.Unit))
		case t.FileArrival != nil:
			args["fileArrivalUrl"] = llx.StringData(t.FileArrival.Url)
			args["minTimeBetweenTriggersSeconds"] = llx.IntData(int64(t.FileArrival.MinTimeBetweenTriggersSeconds))
			args["waitAfterLastChangeSeconds"] = llx.IntData(int64(t.FileArrival.WaitAfterLastChangeSeconds))
		case t.TableUpdate != nil:
			args["tableNames"] = llx.ArrayData(strSlice(t.TableUpdate.TableNames), types.String)
			args["tableUpdateCondition"] = llx.StringData(string(t.TableUpdate.Condition))
			args["minTimeBetweenTriggersSeconds"] = llx.IntData(int64(t.TableUpdate.MinTimeBetweenTriggersSeconds))
			args["waitAfterLastChangeSeconds"] = llx.IntData(int64(t.TableUpdate.WaitAfterLastChangeSeconds))
		case t.Model != nil:
			args["modelSecurableName"] = llx.StringData(t.Model.SecurableName)
			args["modelCondition"] = llx.StringData(string(t.Model.Condition))
			args["modelAliases"] = llx.ArrayData(strSlice(t.Model.Aliases), types.String)
			args["minTimeBetweenTriggersSeconds"] = llx.IntData(int64(t.Model.MinTimeBetweenTriggersSeconds))
		case t.Continuous != nil:
			args["continuousTaskRetryMode"] = llx.StringData(string(t.Continuous.TaskRetryMode))
		case t.JobCompletion != nil:
			upstream = t.JobCompletion.Jobs
			args["jobCompletionIfStatus"] = llx.StringData(jobCompletionIfStatusOf(*t.JobCompletion))
			args["upstreamWorkspaceIds"] = llx.ArrayData(strSlice(upstreamWorkspaceIdsOf(upstream)), types.String)
		}

		if c := t.SqlCondition; c != nil {
			args["sqlConditionQueryId"] = llx.StringData(c.SqlQueryId)
			args["sqlConditionWarehouseId"] = llx.StringData(c.WarehouseId)
			args["sqlConditionTriggerMode"] = llx.StringData(string(c.TriggerMode))
			path, source := sqlConditionFileOf(*c)
			args["sqlConditionFilePath"] = llx.StringData(path)
			args["sqlConditionFileSource"] = llx.StringData(source)
		}

		res, err := CreateResource(r.MqlRuntime, "databricks.job.trigger", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlDatabricksJobTrigger).upstream = upstream
		out = append(out, res)
	}
	return out, nil
}

// sqlConditionFileOf reports the SQL file gating a trigger and where it is
// stored. The API treats a file with no source as a workspace file, so that is
// what is reported for it. A condition gated by a saved query has no file.
func sqlConditionFileOf(c jobs.SqlConditionConfiguration) (string, string) {
	if c.File == nil {
		return "", ""
	}
	source := string(c.File.Source)
	if source == "" {
		source = string(jobs.SourceWorkspace)
	}
	return c.File.Path, source
}

// taskTypeOf names the kind of work a task performs. The task is a union in
// which exactly one work field is set, so the set field is the discriminator. An
// empty result means the task uses a kind this SDK version does not model, which
// is reported as empty rather than guessed at.
func taskTypeOf(t jobs.Task) string {
	switch {
	case t.NotebookTask != nil:
		return "notebook"
	case t.SparkJarTask != nil:
		return "spark_jar"
	case t.SparkPythonTask != nil:
		return "spark_python"
	case t.SparkSubmitTask != nil:
		return "spark_submit"
	case t.PipelineTask != nil:
		return "pipeline"
	case t.SqlTask != nil:
		return "sql"
	case t.DbtTask != nil:
		return "dbt"
	case t.DbtCloudTask != nil:
		return "dbt_cloud"
	case t.DbtPlatformTask != nil:
		return "dbt_platform"
	case t.PythonWheelTask != nil:
		return "python_wheel"
	case t.PythonOperatorTask != nil:
		return "python_operator"
	case t.RunJobTask != nil:
		return "run_job"
	case t.ConditionTask != nil:
		return "condition"
	case t.ForEachTask != nil:
		return "for_each"
	case t.DashboardTask != nil:
		return "dashboard"
	case t.PowerBiTask != nil:
		return "power_bi"
	case t.AlertTask != nil:
		return "alert"
	case t.CleanRoomsNotebookTask != nil:
		return "clean_rooms_notebook"
	case t.AiRuntimeTask != nil:
		return "ai_runtime"
	case t.GenAiComputeTask != nil:
		return "gen_ai_compute"
	case t.AiFunctionTask != nil:
		return "ai_function"
	}
	return ""
}

func (r *mqlDatabricksJob) tasks() ([]any, error) {
	settings, err := r.jobSettings()
	if err != nil {
		return nil, err
	}

	jobId := strconv.FormatInt(r.Id.Data, 10)
	out := []any{}
	for i := range settings.Tasks {
		t := settings.Tasks[i]

		notebookPath := ""
		notebookSource := ""
		if t.NotebookTask != nil {
			notebookPath = t.NotebookTask.NotebookPath
			notebookSource = string(t.NotebookTask.Source)
		}

		sparkJarMainClass := ""
		if t.SparkJarTask != nil {
			sparkJarMainClass = t.SparkJarTask.MainClassName
		}

		sparkPythonFile := ""
		if t.SparkPythonTask != nil {
			sparkPythonFile = t.SparkPythonTask.PythonFile
		}

		var sparkSubmitParameters []string
		if t.SparkSubmitTask != nil {
			sparkSubmitParameters = t.SparkSubmitTask.Parameters
		}

		var dbtCommands []string
		if t.DbtTask != nil {
			dbtCommands = t.DbtTask.Commands
		}

		alertParameters := map[string]any{}
		if t.AlertTask != nil {
			for k, v := range t.AlertTask.Parameters {
				alertParameters[k] = v
			}
		}

		dependsOn := make([]string, 0, len(t.DependsOn))
		for j := range t.DependsOn {
			dependsOn = append(dependsOn, t.DependsOn[j].TaskKey)
		}

		res, err := CreateResource(r.MqlRuntime, "databricks.job.task", map[string]*llx.RawData{
			"__id":                    llx.StringData("databricks.job/" + jobId + "/task/" + t.TaskKey),
			"taskKey":                 llx.StringData(t.TaskKey),
			"description":             llx.StringData(t.Description),
			"taskType":                llx.StringData(taskTypeOf(t)),
			"disabled":                llx.BoolData(t.Disabled),
			"notebookPath":            llx.StringData(notebookPath),
			"notebookSource":          llx.StringData(notebookSource),
			"sparkJarMainClass":       llx.StringData(sparkJarMainClass),
			"sparkPythonFile":         llx.StringData(sparkPythonFile),
			"sparkSubmitParameters":   llx.ArrayData(strSlice(sparkSubmitParameters), types.String),
			"alertParameters":         llx.MapData(alertParameters, types.String),
			"dbtCommands":             llx.ArrayData(strSlice(dbtCommands), types.String),
			"libraries":               llx.ArrayData(jobLibrariesToDict(t.Libraries), types.Dict),
			"dependsOn":               llx.ArrayData(strSlice(dependsOn), types.String),
			"maxRetries":              llx.IntData(int64(t.MaxRetries)),
			"timeoutSeconds":          llx.IntData(int64(t.TimeoutSeconds)),
			"jobClusterKey":           llx.StringData(t.JobClusterKey),
			"acceleratorPoolId":       llx.StringData(acceleratorPoolIdOf(t)),
			"environmentVariablesKey": llx.StringData(t.EnvironmentVariablesKey),
		})
		if err != nil {
			return nil, err
		}
		mqlTask := res.(*mqlDatabricksJobTask)
		mqlTask.jobId = jobId
		mqlTask.cacheExistingClusterId = t.ExistingClusterId
		mqlTask.newClusterSpec = t.NewCluster
		if t.PipelineTask != nil {
			mqlTask.cachePipelineId = t.PipelineTask.PipelineId
		}
		out = append(out, mqlTask)
	}
	return out, nil
}

// acceleratorPoolIdOf returns the GPU pool a task asks for, empty when the task
// has no compute block or leaves the pool unset.
func acceleratorPoolIdOf(t jobs.Task) string {
	if t.Compute == nil {
		return ""
	}
	return t.Compute.AcceleratorPoolId
}

// jobCompletionIfStatusOf reports the status the upstream jobs must finish with.
// The API documents SUCCESS as the default for a trigger that sets none, so an
// unset status is reported as SUCCESS rather than empty: a policy matching on
// SUCCESS would otherwise miss every trigger that relies on the default.
func jobCompletionIfStatusOf(c jobs.JobCompletionTriggerConfiguration) string {
	if c.IfStatus == "" {
		return string(jobs.JobCompletionTriggerConfigurationIfStatusSuccess)
	}
	return string(c.IfStatus)
}

// upstreamWorkspaceIdsOf lists the workspaces the monitored jobs live in,
// sorted and deduplicated.
func upstreamWorkspaceIdsOf(monitored []jobs.JobCompletionTriggerConfigurationMonitoredJob) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for i := range monitored {
		id := monitored[i].WorkspaceId
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// upstreamJobIdsIn returns the ids of the monitored jobs that live in the given
// workspace, in configured order. Job ids are only unique within a workspace, so
// a monitored job in another workspace is never matched against this
// workspace's jobs, even when the numeric id happens to coincide.
func upstreamJobIdsIn(monitored []jobs.JobCompletionTriggerConfigurationMonitoredJob, workspaceId string) []string {
	out := []string{}
	for i := range monitored {
		if monitored[i].WorkspaceId == workspaceId && monitored[i].JobId != "" {
			out = append(out, monitored[i].JobId)
		}
	}
	return out
}

// upstreamJobs resolves the monitored jobs that live in the scanned workspace
// against the workspace job list, so a trigger costs no request beyond the list
// already read for databricks.jobs. A monitored job missing from the list
// (deleted, or not visible to the scanning identity) is left out.
func (r *mqlDatabricksJobTrigger) upstreamJobs() ([]any, error) {
	if len(r.upstream) == 0 {
		return []any{}, nil
	}
	workspaceId, err := currentWorkspaceId(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ids := upstreamJobIdsIn(r.upstream, workspaceId)
	if len(ids) == 0 {
		return []any{}, nil
	}

	rootRes, err := NewResource(r.MqlRuntime, "databricks", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := rootRes.(*mqlDatabricks).GetJobs()
	if list.Error != nil {
		return nil, list.Error
	}
	byId := make(map[string]*mqlDatabricksJob, len(list.Data))
	for i := range list.Data {
		job := list.Data[i].(*mqlDatabricksJob)
		byId[strconv.FormatInt(job.Id.Data, 10)] = job
	}

	out := []any{}
	for _, id := range ids {
		if job, ok := byId[id]; ok {
			out = append(out, job)
		}
	}
	return out, nil
}

func (r *mqlDatabricksJob) createdByUser() (*mqlDatabricksUser, error) {
	return userField(r.MqlRuntime, r.CreatorUserName.Data, &r.CreatedByUser)
}

func (r *mqlDatabricksJob) createdByServicePrincipal() (*mqlDatabricksServicePrincipal, error) {
	return servicePrincipalField(r.MqlRuntime, r.CreatorUserName.Data, &r.CreatedByServicePrincipal)
}

// effectiveRunAsOf returns the user name or application id a job executes as.
// An explicit identity in the settings wins, and one that names a group is
// neither a user nor a service principal. Without one the job runs as its
// owner, whom only the job detail reports.
func effectiveRunAsOf(runAs *jobs.JobRunAs, detail func() (*jobs.Job, error)) (string, error) {
	if name, kind := runAsOf(runAs, ""); kind != "" {
		if kind == principalKindGroup {
			return "", nil
		}
		return name, nil
	}
	job, err := detail()
	if err != nil || job == nil {
		return "", classifyDatabricksError(err)
	}
	return job.RunAsUserName, nil
}

func (r *mqlDatabricksJob) runAsUser() (*mqlDatabricksUser, error) {
	name, err := effectiveRunAsOf(r.settings.RunAs, r.jobDetail)
	if err != nil {
		return nil, err
	}
	return userField(r.MqlRuntime, name, &r.RunAsUser)
}

func (r *mqlDatabricksJob) runAsServicePrincipal() (*mqlDatabricksServicePrincipal, error) {
	name, err := effectiveRunAsOf(r.settings.RunAs, r.jobDetail)
	if err != nil {
		return nil, err
	}
	return servicePrincipalField(r.MqlRuntime, name, &r.RunAsServicePrincipal)
}

const (
	// maxJobRuns caps databricks.job.runs. The schema documents the number.
	maxJobRuns = 100
	// jobRunsPageSize is the largest page the runs listing accepts.
	jobRunsPageSize = 25
)

// recentJobRuns lists the most recent runs of a job, newest first, and stops
// requesting pages once it holds maxJobRuns of them.
func recentJobRuns(ctx context.Context, ws *databricks.WorkspaceClient, jobId int64) ([]jobs.BaseRun, error) {
	it := ws.Jobs.ListRuns(ctx, jobs.ListRunsRequest{JobId: jobId, Limit: jobRunsPageSize})
	out := []jobs.BaseRun{}
	// The length is checked before HasNext, because HasNext requests the next
	// page when the current one is used up.
	for len(out) < maxJobRuns && it.HasNext(ctx) {
		run, err := it.Next(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, nil
}

// jobRunFields maps a run to its resource arguments. The parameters, messages
// and task details a run also carries can hold secrets and are left out.
func jobRunFields(run jobs.BaseRun) map[string]*llx.RawData {
	state, terminationCode := "", ""
	if run.Status != nil {
		state = string(run.Status.State)
		if run.Status.TerminationDetails != nil {
			terminationCode = string(run.Status.TerminationDetails.Code)
		}
	}
	return map[string]*llx.RawData{
		// A run id is unique across all runs of all jobs in the workspace.
		"__id":            llx.StringData("databricks.job.run/" + strconv.FormatInt(run.RunId, 10)),
		"id":              llx.IntData(run.RunId),
		"name":            llx.StringData(run.RunName),
		"creatorUserName": nonEmptyString(run.CreatorUserName),
		"triggerType":     nonEmptyString(string(run.Trigger)),
		"runType":         nonEmptyString(string(run.RunType)),
		"state":           nonEmptyString(state),
		"terminationCode": nonEmptyString(terminationCode),
		"startedAt":       llx.TimeDataPtr(epochMsTime(run.StartTime)),
		"endedAt":         llx.TimeDataPtr(epochMsTime(run.EndTime)),
	}
}

func (r *mqlDatabricksJob) runs() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	runs, err := recentJobRuns(context.Background(), ws, r.Id.Data)
	if err != nil {
		return nil, classifyDatabricksError(err)
	}
	out := make([]any, 0, len(runs))
	for i := range runs {
		res, err := CreateResource(r.MqlRuntime, "databricks.job.run", jobRunFields(runs[i]))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDatabricksJobRun) createdByUser() (*mqlDatabricksUser, error) {
	return userField(r.MqlRuntime, r.CreatorUserName.Data, &r.CreatedByUser)
}

func (r *mqlDatabricksJobRun) createdByServicePrincipal() (*mqlDatabricksServicePrincipal, error) {
	return servicePrincipalField(r.MqlRuntime, r.CreatorUserName.Data, &r.CreatedByServicePrincipal)
}
