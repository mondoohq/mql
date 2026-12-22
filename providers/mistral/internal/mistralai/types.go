// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mistralai

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

type ModelList struct {
	Object string  `json:"object"`
	Data   []Model `json:"data"`
}

type Model struct {
	ID                          string            `json:"id"`
	Object                      string            `json:"object"`
	Created                     int64             `json:"created"`
	OwnedBy                     string            `json:"owned_by"`
	Capabilities                ModelCapabilities `json:"capabilities"`
	Name                        *string           `json:"name"`
	Description                 *string           `json:"description"`
	MaxContextLength            int64             `json:"max_context_length"`
	Aliases                     []string          `json:"aliases"`
	Deprecation                 *string           `json:"deprecation"`
	DeprecationReplacementModel *string           `json:"deprecation_replacement_model"`
	DefaultModelTemperature     *float64          `json:"default_model_temperature"`
	Type                        string            `json:"type"`
	// Fine-tuned model fields
	Job      string `json:"job"`
	Root     string `json:"root"`
	Archived bool   `json:"archived"`
}

type ModelCapabilities struct {
	CompletionChat     bool `json:"completion_chat"`
	FunctionCalling    bool `json:"function_calling"`
	CompletionFim      bool `json:"completion_fim"`
	FineTuning         bool `json:"fine_tuning"`
	Vision             bool `json:"vision"`
	OCR                bool `json:"ocr"`
	Classification     bool `json:"classification"`
	Moderation         bool `json:"moderation"`
	Audio              bool `json:"audio"`
	AudioTranscription bool `json:"audio_transcription"`
}

type FineTuningJob struct {
	ID              string                    `json:"id"`
	AutoStart       bool                      `json:"auto_start"`
	Model           string                    `json:"model"`
	Status          string                    `json:"status"`
	CreatedAt       int64                     `json:"created_at"`
	ModifiedAt      int64                     `json:"modified_at"`
	TrainingFiles   []string                  `json:"training_files"`
	ValidationFiles []string                  `json:"validation_files"`
	FineTunedModel  *string                   `json:"fine_tuned_model"`
	Suffix          *string                   `json:"suffix"`
	TrainedTokens   *int64                    `json:"trained_tokens"`
	Metadata        *FineTuningJobMetadata    `json:"metadata"`
	JobType         string                    `json:"job_type"`
	Hyperparameters FineTuningHyperparameters `json:"hyperparameters"`
	Integrations    []WandbIntegration        `json:"integrations"`
}

type FineTuningHyperparameters struct {
	TrainingSteps  *int64   `json:"training_steps"`
	LearningRate   float64  `json:"learning_rate"`
	WeightDecay    *float64 `json:"weight_decay"`
	WarmupFraction *float64 `json:"warmup_fraction"`
	Epochs         *float64 `json:"epochs"`
	SeqLen         *int64   `json:"seq_len"`
	FimRatio       *float64 `json:"fim_ratio"`
}

type FineTuningJobMetadata struct {
	ExpectedDurationSeconds *int64   `json:"expected_duration_seconds"`
	Cost                    *float64 `json:"cost"`
	CostCurrency            *string  `json:"cost_currency"`
	TrainTokensPerStep      *int64   `json:"train_tokens_per_step"`
	TrainTokens             *int64   `json:"train_tokens"`
	DataTokens              *int64   `json:"data_tokens"`
	EstimatedStartTime      *int64   `json:"estimated_start_time"`
}

type WandbIntegration struct {
	Type    string  `json:"type"`
	Project string  `json:"project"`
	Name    *string `json:"name"`
	RunName *string `json:"run_name"`
	URL     *string `json:"url"`
}

type File struct {
	ID         string  `json:"id"`
	Object     string  `json:"object"`
	Bytes      int64   `json:"bytes"`
	CreatedAt  int64   `json:"created_at"`
	Filename   string  `json:"filename"`
	Purpose    string  `json:"purpose"`
	SampleType string  `json:"sample_type"`
	Source     string  `json:"source"`
	NumLines   *int64  `json:"num_lines"`
	MimeType   *string `json:"mimetype"`
	Visibility *string `json:"visibility"`
	ExpiresAt  *int64  `json:"expires_at"`
}

type BatchJob struct {
	ID                string            `json:"id"`
	Object            string            `json:"object"`
	InputFiles        []string          `json:"input_files"`
	Endpoint          string            `json:"endpoint"`
	Model             *string           `json:"model"`
	AgentID           *string           `json:"agent_id"`
	OutputFile        *string           `json:"output_file"`
	ErrorFile         *string           `json:"error_file"`
	Errors            []BatchError      `json:"errors"`
	Status            string            `json:"status"`
	CreatedAt         int64             `json:"created_at"`
	TotalRequests     int64             `json:"total_requests"`
	CompletedRequests int64             `json:"completed_requests"`
	SucceededRequests int64             `json:"succeeded_requests"`
	FailedRequests    int64             `json:"failed_requests"`
	StartedAt         *int64            `json:"started_at"`
	CompletedAt       *int64            `json:"completed_at"`
	Metadata          map[string]string `json:"metadata"`
}

type BatchError struct {
	Message string `json:"message"`
	Count   int    `json:"count"`
}

// Connector is a remote server registered in the workspace that models are
// allowed to call.
//
// The API's connector payload also carries connection_credentials and, on each
// supported authentication method, header names and connector-wide header
// values. Those are credential-shaped (a connector-wide header value is
// plaintext that the API redacts only on serialization), so nothing beyond the
// authentication method name is decoded here.
type Connector struct {
	ID                    string                 `json:"id"`
	Name                  string                 `json:"name"`
	Title                 *string                `json:"title"`
	Description           string                 `json:"description"`
	Server                *string                `json:"server"`
	Protocol              string                 `json:"protocol"`
	Visibility            string                 `json:"visibility"`
	OwnerType             string                 `json:"owner_type"`
	OwnerID               *string                `json:"owner_id"`
	CreatorID             *string                `json:"creator_id"`
	BlockedBy             []string               `json:"blocked_by"`
	ConnectionPreferences []ConnectionPreference `json:"connection_preferences"`
	PrivateToolExecution  bool                   `json:"private_tool_execution"`
	SupportedAuthMethods  []ConnectorAuthMethod  `json:"supported_auth_methods"`
	CreatedAt             *time.Time             `json:"created_at"`
	ModifiedAt            *time.Time             `json:"modified_at"`
	// Tools is nil when the payload does not carry the tool list, which is
	// distinct from a connector with no tools.
	Tools *[]ConnectorTool `json:"tools"`
}

// ConnectorTool is a tool a connector exposes, as the connector payload
// reports it. Its JSON schema is left undecoded.
type ConnectorTool struct {
	ID              string                  `json:"id"`
	Name            string                  `json:"name"`
	Description     string                  `json:"description"`
	Visibility      string                  `json:"visibility"`
	Active          *bool                   `json:"active"`
	SystemPrompt    *string                 `json:"system_prompt"`
	ExecutionConfig *ConnectorToolExecution `json:"execution_config"`
	CreatedAt       *time.Time              `json:"created_at"`
	ModifiedAt      *time.Time              `json:"modified_at"`
}

// ConnectorToolExecution decodes only the execution type; the rest of the
// execution configuration is untyped in the API.
type ConnectorToolExecution struct {
	Type string `json:"type"`
}

// ExecutionType returns how the tool is executed, or nil when the tool
// reports no execution configuration.
func (t ConnectorTool) ExecutionType() *string {
	if t.ExecutionConfig == nil || t.ExecutionConfig.Type == "" {
		return nil
	}
	return &t.ExecutionConfig.Type
}

// ConnectorCredential describes a set of credentials configured on a
// connector. Only metadata is decoded: the API does not return credential
// values here and none would be read.
type ConnectorCredential struct {
	Name               string            `json:"name"`
	Title              *string           `json:"title"`
	AuthenticationType string            `json:"authentication_type"`
	Scope              string            `json:"scope"`
	IsDefault          bool              `json:"is_default"`
	CreatorID          *string           `json:"creator_id"`
	Status             *CredentialStatus `json:"status"`
}

// CredentialStatus is the result of the last check of a credential.
type CredentialStatus struct {
	StatusType    string     `json:"status_type"`
	LastCheckedAt *time.Time `json:"last_checked_at"`
	ErrorMessage  *string    `json:"error_message"`
}

type connectorCredentialList struct {
	Credentials []ConnectorCredential `json:"credentials"`
}

// ConnectionPreference is one level's preference on a connector. Only the
// raw-HTTP switch is decoded; the tool configuration is left undecoded.
type ConnectionPreference struct {
	ConsumerType     *string `json:"consumer_type"`
	HTTPProxyEnabled *bool   `json:"http_proxy_enabled"`
}

// HTTPProxyEnabled folds the per-level raw-HTTP switches into one answer. A
// false at any level switches raw HTTP calls off, so any false wins; otherwise
// any true allows them. Nil means no level states an opinion, which is always
// the case for connectors that do not speak http.
func (c Connector) HTTPProxyEnabled() *bool {
	var res *bool
	for _, p := range c.ConnectionPreferences {
		if p.HTTPProxyEnabled == nil {
			continue
		}
		if !*p.HTTPProxyEnabled {
			off := false
			return &off
		}
		on := true
		res = &on
	}
	return res
}

// ConnectorAuthMethod decodes only the name of an authentication method a
// connector accepts. The surrounding payload carries header names and values;
// they are deliberately left undecoded.
type ConnectorAuthMethod struct {
	MethodType string `json:"method_type"`
}

// AuthMethodNames returns the authentication method names the connector
// accepts, in the order the API reported them, skipping entries that name no
// method.
func (c Connector) AuthMethodNames() []string {
	names := make([]string, 0, len(c.SupportedAuthMethods))
	for _, m := range c.SupportedAuthMethods {
		if m.MethodType == "" {
			continue
		}
		names = append(names, m.MethodType)
	}
	return names
}

// connectorPage is the keyset-paginated envelope GET /v1/connectors returns.
type connectorPage struct {
	Items      []Connector         `json:"items"`
	Pagination connectorPageCursor `json:"pagination"`
}

type connectorPageCursor struct {
	NextCursor *string `json:"next_cursor"`
	PageSize   int     `json:"page_size"`
}

// Library is a collection of documents uploaded to the workspace.
type Library struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description *string    `json:"description"`
	CreatedAt   *time.Time `json:"created_at"`
	UpdatedAt   *time.Time `json:"updated_at"`
	OwnerID     *string    `json:"owner_id"`
	OwnerType   string     `json:"owner_type"`
	TotalSize   int64      `json:"total_size"`
	NbDocuments int64      `json:"nb_documents"`
}

// libraryPage is the envelope GET /v1/libraries returns. The endpoint also
// reports a deprecated offset "pagination" block, populated only for callers
// using the deprecated page parameter, so it is left undecoded.
type libraryPage struct {
	Data          []Library `json:"data"`
	NextPageToken *string   `json:"next_page_token"`
}

// LibraryAccess is one share entry on a library: an entity and the role it
// holds. ShareWithUUID is absent when a library is shared with the whole
// organization.
type LibraryAccess struct {
	LibraryID     string  `json:"library_id"`
	Role          string  `json:"role"`
	ShareWithType string  `json:"share_with_type"`
	ShareWithUUID *string `json:"share_with_uuid"`
}

type libraryAccessList struct {
	Data []LibraryAccess `json:"data"`
}

// Agent is an agent configured in the workspace, as GET /v1/agents/pages
// reports it.
type Agent struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Description  *string           `json:"description"`
	Version      int64             `json:"version"`
	Model        string            `json:"model"`
	Instructions *string           `json:"instructions"`
	Tools        []AgentTool       `json:"tools"`
	Guardrails   []GuardrailConfig `json:"guardrails"`
	Handoffs     []string          `json:"handoffs"`
	CreatedAt    *time.Time        `json:"created_at"`
	UpdatedAt    *time.Time        `json:"updated_at"`

	CompletionArgs *CompletionArgs `json:"completion_args"`
	DeploymentChat bool            `json:"deployment_chat"`
	Source         string          `json:"source"`
	OwnerID        *string         `json:"owner_id"`
	Metadata       map[string]any  `json:"metadata"`
	Versions       []int64         `json:"versions"`
	VersionMessage *string         `json:"version_message"`
}

// CompletionArgs decodes the sampling settings an agent fixes for its
// completions. Stop sequences, prediction, and response format are left
// undecoded.
type CompletionArgs struct {
	Temperature     *float64 `json:"temperature"`
	MaxTokens       *int64   `json:"max_tokens"`
	ToolChoice      *string  `json:"tool_choice"`
	ReasoningEffort *string  `json:"reasoning_effort"`
}

// Args returns the agent's completion arguments, never nil, so a caller can
// read each setting as null when the agent sets none.
func (a Agent) Args() CompletionArgs {
	if a.CompletionArgs == nil {
		return CompletionArgs{}
	}
	return *a.CompletionArgs
}

// AgentAlias names a version of an agent.
type AgentAlias struct {
	Alias     string     `json:"alias"`
	Version   int64      `json:"version"`
	CreatedAt *time.Time `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at"`
}

// AgentTool is one entry of an agent's tool list. The API returns a union
// discriminated by type; the fields of every member that matter are decoded
// side by side. A connector tool's per-request authorization block carries
// credentials and is deliberately left undecoded.
type AgentTool struct {
	Type              string             `json:"type"`
	Function          *AgentFunction     `json:"function"`
	LibraryIDs        []string           `json:"library_ids"`
	ConnectorID       *string            `json:"connector_id"`
	ToolConfiguration *ToolConfiguration `json:"tool_configuration"`
}

// AgentFunction decodes only the name of a function tool. The parameter schema
// is left undecoded.
type AgentFunction struct {
	Name string `json:"name"`
}

type ToolConfiguration struct {
	Include              []string `json:"include"`
	Exclude              []string `json:"exclude"`
	RequiresConfirmation []string `json:"requires_confirmation"`
}

// GuardrailConfig decodes only whether a guardrail blocks the request when it
// fails on a server-side error.
type GuardrailConfig struct {
	BlockOnError bool `json:"block_on_error"`
}

// GuardrailsBlockOnError reports whether every guardrail on the agent blocks a
// request on a server-side error. Nil means the agent has no guardrails.
func (a Agent) GuardrailsBlockOnError() *bool {
	if len(a.Guardrails) == 0 {
		return nil
	}
	all := true
	for _, g := range a.Guardrails {
		if !g.BlockOnError {
			all = false
			break
		}
	}
	return &all
}

// LibraryIDs returns the ids of every document library the agent's tools
// search, in tool order, without duplicates.
func (a Agent) LibraryIDs() []string {
	var ids []string
	seen := map[string]bool{}
	for _, t := range a.Tools {
		for _, id := range t.LibraryIDs {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// ConnectorIDs returns the ids of every connector the agent's tools call, in
// tool order, without duplicates.
func (a Agent) ConnectorIDs() []string {
	var ids []string
	seen := map[string]bool{}
	for _, t := range a.Tools {
		if t.ConnectorID == nil || *t.ConnectorID == "" || seen[*t.ConnectorID] {
			continue
		}
		seen[*t.ConnectorID] = true
		ids = append(ids, *t.ConnectorID)
	}
	return ids
}

// agentPage is the envelope GET /v1/agents/pages returns.
type agentPage struct {
	Data          []Agent `json:"data"`
	NextPageToken *string `json:"next_page_token"`
}

// Webhook is an endpoint that receives events from a third-party service. The
// API payload also carries url_verification_token, the token the provider
// echoes back during URL verification; it is deliberately left undecoded.
type Webhook struct {
	ID                     string     `json:"id"`
	Name                   string     `json:"name"`
	Provider               string     `json:"provider"`
	URL                    string     `json:"url"`
	URLVerified            *bool      `json:"url_verified"`
	SignatureHashAlgorithm *string    `json:"signature_hash_algorithm"`
	ValidityPeriodSecond   *int64     `json:"validity_period_second"`
	OwnerType              string     `json:"owner_type"`
	CreatorID              *string    `json:"creator_id"`
	ExpiresAt              *time.Time `json:"expires_at"`
	CreatedAt              *time.Time `json:"created_at"`
	UpdatedAt              *time.Time `json:"updated_at"`
}

// Trigger starts a workflow, agent, or app when its webhook receives an event.
// The free-form metadata callers attach is not decoded.
type Trigger struct {
	ID            string        `json:"id"`
	Title         string        `json:"title"`
	Description   *string       `json:"description"`
	OwnerType     string        `json:"owner_type"`
	CreatorID     *string       `json:"creator_id"`
	EventSource   *Webhook      `json:"event_source"`
	Handler       string        `json:"handler"`
	Action        TriggerAction `json:"action"`
	Filters       *string       `json:"filters"`
	State         *string       `json:"state"`
	DeactivatedAt *time.Time    `json:"deactivated_at"`
}

type TriggerAction struct {
	PrimitiveID string `json:"primitive_id"`
	Type        string `json:"type"`
}

// TriggerActionStartAgentSession is the action type whose primitive id names an
// agent.
const TriggerActionStartAgentSession = "start_agent_session"

// Skill is a reusable set of instructions registered in the workspace. The
// API reports its fields in camel case. The skill body and assets are content
// and are not decoded; only the model-facing description is. The per-version
// notes and aliases the listing also carries come from the versions endpoint.
type Skill struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	Definition    *SkillDefinition `json:"definition"`
	LatestVersion *int64           `json:"latestVersion"`
	SharingScope  *string          `json:"sharingScope"`
	CreatedAt     *time.Time       `json:"createdAt"`
	UpdatedAt     *time.Time       `json:"updatedAt"`
}

// SkillDefinition decodes only the description models read to decide when to
// use a skill.
type SkillDefinition struct {
	Description *string `json:"description"`
}

// DefinitionDescription returns the skill's model-facing description, or nil
// when the listing did not carry one.
func (s Skill) DefinitionDescription() *string {
	if s.Definition == nil {
		return nil
	}
	return s.Definition.Description
}

type skillPage struct {
	Data          []Skill `json:"data"`
	NextPageToken *string `json:"nextPageToken"`
}

// SkillVersion is one published version of a skill.
type SkillVersion struct {
	Version   int64      `json:"version"`
	Notes     *string    `json:"notes"`
	Aliases   []string   `json:"aliases"`
	CreatedAt *time.Time `json:"createdAt"`
}

type skillVersionList struct {
	Data []SkillVersion `json:"data"`
}

// Workflow is a workflow registered in the workspace.
type Workflow struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name"`
	Description *string           `json:"description"`
	Archived    bool              `json:"archived"`
	Tags        []string          `json:"tags"`
	Metadata    *WorkflowMetadata `json:"metadata"`
}

type WorkflowMetadata struct {
	SharedNamespace *string `json:"shared_namespace"`
}

// SharedNamespace returns the namespace a shared workflow lives in, or nil for
// a workflow the workspace owns.
func (w Workflow) SharedNamespace() *string {
	if w.Metadata == nil || w.Metadata.SharedNamespace == nil || *w.Metadata.SharedNamespace == "" {
		return nil
	}
	return w.Metadata.SharedNamespace
}

type workflowPage struct {
	Workflows  []Workflow `json:"workflows"`
	NextCursor *string    `json:"next_cursor"`
}

// WorkflowDeployment is a set of workers that runs workflows. The deprecated
// updated_at and location fields are not decoded.
type WorkflowDeployment struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	IsActive          bool       `json:"is_active"`
	IsHardened        bool       `json:"is_hardened"`
	Owner             *string    `json:"owner"`
	WorkerCount       int64      `json:"worker_count"`
	ActiveWorkerCount int64      `json:"active_worker_count"`
	Locations         []string   `json:"locations"`
	CreatedAt         *time.Time `json:"created_at"`
	LastHeartbeat     *time.Time `json:"last_heartbeat"`
	// Managed is nil for a deployment Mistral does not host, and when the
	// managed service could not be read.
	Managed *ManagedDeployment `json:"managed"`
}

// ManagedDeployment is the service behind a deployment Mistral hosts. Its
// spec, which names the secrets bound to the workers, is not decoded.
type ManagedDeployment struct {
	CreatedBy           *string    `json:"created_by"`
	UpdatedBy           *string    `json:"updated_by"`
	DeployedBy          *string    `json:"deployed_by"`
	DeployedAt          *time.Time `json:"deployed_at"`
	RuntimeCredentialID *string    `json:"runtime_credential_id"`
}

// ManagedService returns the deployment's managed service, never nil, so a
// caller can read each field as null when there is none.
func (d WorkflowDeployment) ManagedService() ManagedDeployment {
	if d.Managed == nil {
		return ManagedDeployment{}
	}
	return *d.Managed
}

type workflowDeploymentPage struct {
	Deployments []WorkflowDeployment `json:"deployments"`
	NextCursor  *string              `json:"next_cursor"`
}

// WorkflowSchedule starts a workflow on a timetable. The input it passes to
// the workflow is content and is not decoded.
type WorkflowSchedule struct {
	ScheduleID          string     `json:"schedule_id"`
	WorkflowName        string     `json:"workflow_name"`
	DeploymentName      *string    `json:"deployment_name"`
	Paused              bool       `json:"paused"`
	CronExpressions     []string   `json:"cron_expressions"`
	StartAt             *time.Time `json:"start_at"`
	EndAt               *time.Time `json:"end_at"`
	TimeZoneName        *string    `json:"time_zone_name"`
	RemainingExecutions *int64     `json:"remaining_executions"`
	UserID              *string    `json:"user_id"`
	Note                *string    `json:"note"`

	// Intervals and Calendars set run times the way CronExpressions does. A
	// schedule can use any of the three.
	Intervals []ScheduleInterval `json:"intervals"`
	Calendars []ScheduleCalendar `json:"calendars"`
	Skip      []ScheduleCalendar `json:"skip"`

	// FutureExecutions and RecentExecutions hold at most 10 entries each,
	// earliest first.
	FutureExecutions []ScheduleExecution `json:"future_executions"`
	RecentExecutions []ScheduleExecution `json:"recent_executions"`
}

// ScheduleInterval runs a workflow at a fixed distance, given as an ISO 8601
// duration such as PT15M.
type ScheduleInterval struct {
	Every string `json:"every"`
}

// IntervalSeconds returns the distance between runs of each of the schedule's
// intervals. It reports false when one of them is not a duration it can read.
func (s WorkflowSchedule) IntervalSeconds() ([]int64, bool) {
	res := make([]int64, 0, len(s.Intervals))
	for _, i := range s.Intervals {
		secs, ok := parseDurationSeconds(i.Every)
		if !ok {
			return nil, false
		}
		res = append(res, secs)
	}
	return res, true
}

// durationPattern matches an ISO 8601 duration of weeks, days, hours, minutes,
// and seconds. Years and months have no fixed length and are not accepted.
var durationPattern = regexp.MustCompile(`^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.\d+)?S)?)?$`)

// parseDurationSeconds reads an ISO 8601 duration as whole seconds. A fraction
// of a second is dropped.
func parseDurationSeconds(s string) (int64, bool) {
	m := durationPattern.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	var total int64
	set := false
	for i, unit := range []int64{7 * 86400, 86400, 3600, 60, 1} {
		if m[i+1] == "" {
			continue
		}
		// 32 bits, so that n * unit cannot overflow int64
		n, err := strconv.ParseInt(m[i+1], 10, 32)
		if err != nil {
			return 0, false
		}
		set = true
		total += n * unit
	}
	return total, set
}

// ScheduleCalendar runs a workflow at every time its ranges all match.
type ScheduleCalendar struct {
	Second     []ScheduleRange `json:"second"`
	Minute     []ScheduleRange `json:"minute"`
	Hour       []ScheduleRange `json:"hour"`
	DayOfMonth []ScheduleRange `json:"day_of_month"`
	Month      []ScheduleRange `json:"month"`
	Year       []ScheduleRange `json:"year"`
	DayOfWeek  []ScheduleRange `json:"day_of_week"`
	Comment    *string         `json:"comment"`
}

type ScheduleRange struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
	Step  int64 `json:"step"`
}

// ScheduleExecution is a run a schedule started or will start. Only a run it
// started has an execution id and a start time.
type ScheduleExecution struct {
	ExecutionID string     `json:"execution_id"`
	ScheduledAt *time.Time `json:"scheduled_at"`
	StartedAt   *time.Time `json:"started_at"`
}

// WorkflowRun is one run of a workflow, as the run listing reports it. The
// listing carries neither the input nor the result.
type WorkflowRun struct {
	ExecutionID    string     `json:"execution_id"`
	RunID          *string    `json:"run_id"`
	DeploymentName *string    `json:"deployment_name"`
	UserID         *string    `json:"user_id"`
	Status         *string    `json:"status"`
	StartTime      *time.Time `json:"start_time"`
	EndTime        *time.Time `json:"end_time"`
}

type workflowRunPage struct {
	Executions []WorkflowRun `json:"executions"`
}

type workflowSchedulePage struct {
	Schedules     []WorkflowSchedule `json:"schedules"`
	NextPageToken *string            `json:"next_page_token"`
}

// itemsPage is the envelope of endpoints that return their results under
// "items".
type itemsPage[T any] struct {
	Items []T `json:"items"`
}

// ServiceAccount is a non-human principal of the organization. The payload
// also carries the billing customer id, which is left undecoded.
type ServiceAccount struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Description    *string    `json:"description"`
	OrganizationID string     `json:"organization_id"`
	WorkspaceID    string     `json:"workspace_id"`
	Kind           *string    `json:"kind"`
	OwnerID        *string    `json:"owner_id"`
	OwnerType      *string    `json:"owner_type"`
	SuspendedAt    *time.Time `json:"suspended_at"`
	CreatedAt      *time.Time `json:"created_at"`
	UpdatedAt      *time.Time `json:"updated_at"`
}

// PrincipalTypeServiceAccount is the owner type of a service account that
// another service account sponsored.
const PrincipalTypeServiceAccount = "service_account"

// ServiceAccountRole is one workspace-role binding of a service account.
type ServiceAccountRole struct {
	RoleID string `json:"role_id"`
}

// WorkspaceRole is a role that can be held in a workspace.
type WorkspaceRole struct {
	UUID         string `json:"uuid"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	IsCustomRole bool   `json:"is_custom_role"`
}

type APIError struct {
	Message string `json:"message"`
	// Detail carries validation-style error payloads (HTTP 422), which Mistral
	// returns under "detail" instead of "message" (either a string or an array
	// of objects). Kept raw so Error() can surface something meaningful rather
	// than an empty string.
	Detail     json.RawMessage `json:"detail"`
	StatusCode int             `json:"-"`
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if len(e.Detail) > 0 {
		var s string
		if err := json.Unmarshal(e.Detail, &s); err == nil {
			return s
		}
		return string(e.Detail)
	}
	return fmt.Sprintf("mistral API error (status %d)", e.StatusCode)
}
