// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	hfmodels "go.mondoo.com/mql/providers/huggingface/internal/huggingface-hub-go/models"
	"go.mondoo.com/mql/types"
)

// Initiator types the Hub reports on a job.
const (
	jobInitiatorUser          = "user"
	jobInitiatorOrg           = "org"
	jobInitiatorScheduledJob  = "scheduled-job"
	jobInitiatorDuplicatedJob = "duplicated-job"
	jobInitiatorWebhook       = "webhook"
)

func (r *mqlHuggingface) jobs() ([]any, error) {
	ns, err := r.resolveNamespace()
	if err != nil {
		return nil, err
	}
	jobs, err := hfConn(r.MqlRuntime).Client().ListJobs(context.Background(), ns)
	if err != nil {
		return nil, classifyHFError(err)
	}

	res := make([]any, 0, len(jobs))
	for _, j := range jobs {
		jres, err := CreateResource(r.MqlRuntime, "huggingface.job", jobArgs(j))
		if err != nil {
			return nil, err
		}
		job := jres.(*mqlHuggingfaceJob)
		job.namespace = j.Owner
		job.creatorID = j.CreatedBy.ID
		job.token = j.HFToken
		job.spaceID = j.SpaceID
		if j.Initiator != nil {
			job.initiatorType = j.Initiator.Type
			job.initiatorID = j.Initiator.ID
		}
		res = append(res, job)
	}
	return res, nil
}

func (r *mqlHuggingface) scheduledJobs() ([]any, error) {
	ns, err := r.resolveNamespace()
	if err != nil {
		return nil, err
	}
	scheduled, err := hfConn(r.MqlRuntime).Client().ListScheduledJobs(context.Background(), ns)
	if err != nil {
		return nil, classifyHFError(err)
	}

	res := make([]any, 0, len(scheduled))
	for _, s := range scheduled {
		sres, err := CreateResource(r.MqlRuntime, "huggingface.scheduledJob", scheduledJobArgs(s))
		if err != nil {
			return nil, err
		}
		sj := sres.(*mqlHuggingfaceScheduledJob)
		sj.namespace = s.Owner
		sj.token = s.JobSpec.HFToken
		if s.Initiator != nil && s.Initiator.Type == jobInitiatorUser {
			sj.creatorID = s.Initiator.ID
		}
		sj.spaceID = s.JobSpec.SpaceID
		if s.Status.LastJob != nil {
			sj.lastJobID = s.Status.LastJob.ID
		}
		res = append(res, sj)
	}
	return res, nil
}

// jobArgs maps a job onto resource arguments. The environment, the command
// and its arguments are not part of the decoded job, so they cannot leak here.
func jobArgs(j hfmodels.Job) map[string]*llx.RawData {
	var initiatorType, initiatorName *string
	if j.Initiator != nil {
		if j.Initiator.Type != "" {
			initiatorType = &j.Initiator.Type
		}
		// Only a user or an organization initiator carries a name; the other
		// kinds are reached through their accessors.
		if (j.Initiator.Type == jobInitiatorUser || j.Initiator.Type == jobInitiatorOrg) && j.Initiator.Name != "" {
			initiatorName = &j.Initiator.Name
		}
	}
	exposed, public := exposedPortArgs(j.Expose)
	return map[string]*llx.RawData{
		"__id":          llx.StringData("huggingface.job/" + j.ID),
		"id":            llx.StringData(j.ID),
		"createdAt":     llx.TimeDataPtr(parseHFTime(j.CreatedAt)),
		"startedAt":     llx.TimeDataPtr(parseHFTime(j.StartedAt)),
		"finishedAt":    llx.TimeDataPtr(parseHFTime(j.FinishedAt)),
		"dockerImage":   optionalString(j.DockerImage),
		"spaceId":       optionalString(j.SpaceID),
		"flavor":        optionalString(j.Flavor),
		"owner":         optionalString(j.Owner.Name),
		"createdBy":     optionalString(j.CreatedBy.Name),
		"initiatorType": llx.StringDataPtr(initiatorType),
		"initiatorName": llx.StringDataPtr(initiatorName),
		"labels":        labelArgs(j.Labels),
		"secretNames":   secretNameArgs(j.Secrets),
		"exposedPorts":  exposed,
		"publicPorts":   public,
		"sshUrl":        optionalString(j.Status.SSHURL),
		"timeout":       secondsArg(j.Timeout),
		"stage":         optionalString(j.Status.Stage),
		"statusMessage": llx.StringDataPtr(j.Status.Message),
	}
}

func scheduledJobArgs(s hfmodels.ScheduledJob) map[string]*llx.RawData {
	var lastJobAt *string
	if s.Status.LastJob != nil {
		lastJobAt = &s.Status.LastJob.At
	}
	var initiatorType, initiatorName string
	if s.Initiator != nil {
		initiatorType, initiatorName = s.Initiator.Type, s.Initiator.Name
	}
	spec := s.JobSpec
	exposed, public := exposedPortArgs(spec.Expose)
	return map[string]*llx.RawData{
		"__id":          llx.StringData("huggingface.scheduledJob/" + s.ID),
		"id":            llx.StringData(s.ID),
		"createdAt":     llx.TimeDataPtr(parseHFTime(s.CreatedAt)),
		"schedule":      optionalString(s.Schedule),
		"suspend":       llx.BoolDataPtr(s.Suspend),
		"concurrency":   llx.BoolDataPtr(s.Concurrency),
		"lastJobAt":     llx.TimeDataPtr(parseHFTimePtr(lastJobAt)),
		"nextJobRunAt":  llx.TimeDataPtr(parseHFTime(s.Status.NextJobRunAt)),
		"owner":         optionalString(s.Owner.Name),
		"dockerImage":   optionalString(spec.DockerImage),
		"spaceId":       optionalString(spec.SpaceID),
		"flavor":        optionalString(spec.Flavor),
		"labels":        labelArgs(spec.Labels),
		"secretNames":   secretNameArgs(spec.Secrets),
		"exposedPorts":  exposed,
		"publicPorts":   public,
		"timeout":       secondsArg(spec.Timeout),
		"suspendReason": optionalString(s.SuspendReason),
		"initiatorType": optionalString(initiatorType),
		"initiatorName": optionalString(initiatorName),
	}
}

// labelArgs reads absent labels as none: the Hub leaves the field out of a job
// created without labels.
func labelArgs(labels map[string]string) *llx.RawData {
	m := make(map[string]any, len(labels))
	for k, v := range labels {
		m[k] = v
	}
	return llx.MapData(m, types.String)
}

// secretNameArgs reads absent secrets as none, for the same reason.
func secretNameArgs(names hfmodels.JobSecretNames) *llx.RawData {
	return llx.ArrayData(stringsToInterface(names), types.String)
}

// exposedPortArgs returns the exposed and the public ports. A job created
// without exposed ports carries no expose block, which means it serves none.
func exposedPortArgs(e *hfmodels.JobExpose) (*llx.RawData, *llx.RawData) {
	var ports, public []int64
	if e != nil {
		ports, public = e.Ports, e.PortsPublic
	}
	return intList(ports), intList(public)
}

func intList(v []int64) *llx.RawData {
	res := make([]any, len(v))
	for i, n := range v {
		res[i] = n
	}
	return llx.ArrayData(res, types.Int)
}

// secondsArg keeps a missing limit null: a zero would claim the job stops
// immediately.
func secondsArg(v *float64) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.IntData(int64(*v))
}

type mqlHuggingfaceJobInternal struct {
	spaceID       string
	initiatorType string
	initiatorID   string
	namespace     hfmodels.JobAccount
	creatorID     string
	token         *hfmodels.JobToken
}

func (r *mqlHuggingfaceJob) id() (string, error) {
	return "huggingface.job/" + r.Id.Data, nil
}

func (r *mqlHuggingfaceJob) space() (*mqlHuggingfaceSpace, error) {
	sp, err := findListedSpace(r.MqlRuntime, r.spaceID)
	if err != nil {
		return nil, err
	}
	if sp == nil {
		r.Space.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sp, nil
}

func (r *mqlHuggingfaceJob) scheduledJob() (*mqlHuggingfaceScheduledJob, error) {
	if r.initiatorType != jobInitiatorScheduledJob {
		r.ScheduledJob.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	sj, err := findListedScheduledJob(r.MqlRuntime, r.initiatorID)
	if err != nil {
		return nil, err
	}
	if sj == nil {
		r.ScheduledJob.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sj, nil
}

func (r *mqlHuggingfaceJob) webhook() (*mqlHuggingfaceWebhook, error) {
	if r.initiatorType != jobInitiatorWebhook || r.initiatorID == "" {
		r.Webhook.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := hfRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	hooks := root.GetWebhooks()
	if hooks.Error != nil {
		return nil, hooks.Error
	}
	for _, h := range hooks.Data {
		if wh, ok := h.(*mqlHuggingfaceWebhook); ok && wh.Id.Data == r.initiatorID {
			return wh, nil
		}
	}
	r.Webhook.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlHuggingfaceJob) duplicatedFrom() (*mqlHuggingfaceJob, error) {
	if r.initiatorType != jobInitiatorDuplicatedJob {
		r.DuplicatedFrom.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	j, err := findListedJob(r.MqlRuntime, r.initiatorID)
	if err != nil {
		return nil, err
	}
	if j == nil {
		r.DuplicatedFrom.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return j, nil
}

type mqlHuggingfaceScheduledJobInternal struct {
	spaceID   string
	lastJobID string
	namespace hfmodels.JobAccount
	creatorID string
	token     *hfmodels.JobToken
}

func (r *mqlHuggingfaceScheduledJob) id() (string, error) {
	return "huggingface.scheduledJob/" + r.Id.Data, nil
}

func (r *mqlHuggingfaceScheduledJob) space() (*mqlHuggingfaceSpace, error) {
	sp, err := findListedSpace(r.MqlRuntime, r.spaceID)
	if err != nil {
		return nil, err
	}
	if sp == nil {
		r.Space.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sp, nil
}

func (r *mqlHuggingfaceScheduledJob) lastJob() (*mqlHuggingfaceJob, error) {
	j, err := findListedJob(r.MqlRuntime, r.lastJobID)
	if err != nil {
		return nil, err
	}
	if j == nil {
		r.LastJob.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return j, nil
}

func (r *mqlHuggingfaceJob) creator() (*mqlHuggingfaceOrganizationMember, error) {
	return jobCreator(r.MqlRuntime, r.namespace, r.creatorID, &r.Creator)
}

func (r *mqlHuggingfaceScheduledJob) creator() (*mqlHuggingfaceOrganizationMember, error) {
	return jobCreator(r.MqlRuntime, r.namespace, r.creatorID, &r.Creator)
}

// jobCreator resolves the Hub user ID of a job's creator against the members
// of the organization that owns the job.
func jobCreator(runtime *plugin.Runtime, namespace hfmodels.JobAccount, id string, field *plugin.TValue[*mqlHuggingfaceOrganizationMember]) (*mqlHuggingfaceOrganizationMember, error) {
	var member *mqlHuggingfaceOrganizationMember
	if id != "" {
		org, err := jobOrganization(runtime, namespace)
		if err != nil {
			return nil, err
		}
		if org != nil {
			member, err = org.findMember(func(m *mqlHuggingfaceOrganizationMember) bool { return m.Id.Data == id })
			if err != nil {
				return nil, err
			}
		}
	}
	if member == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return member, nil
}

// jobOrganization returns the organization that owns a job, or nil when a user
// owns it or the credential's account does not belong to the organization.
func jobOrganization(runtime *plugin.Runtime, namespace hfmodels.JobAccount) (*mqlHuggingfaceOrganization, error) {
	if namespace.Type != jobInitiatorOrg {
		return nil, nil
	}
	root, err := hfRoot(runtime)
	if err != nil {
		return nil, err
	}
	orgs := root.GetOrganizations()
	if orgs.Error != nil {
		return nil, orgs.Error
	}
	return findListed(orgs.Data, nil, func(o *mqlHuggingfaceOrganization) bool { return o.Name.Data == namespace.Name })
}

type mqlHuggingfaceJobAccessTokenInternal struct {
	namespace hfmodels.JobAccount
}

func (r *mqlHuggingfaceJob) accessToken() (*mqlHuggingfaceJobAccessToken, error) {
	return newJobAccessToken(r.MqlRuntime, r.__id, r.namespace, r.token, &r.AccessToken)
}

func (r *mqlHuggingfaceScheduledJob) accessToken() (*mqlHuggingfaceJobAccessToken, error) {
	return newJobAccessToken(r.MqlRuntime, r.__id, r.namespace, r.token, &r.AccessToken)
}

func newJobAccessToken(runtime *plugin.Runtime, jobID string, namespace hfmodels.JobAccount, t *hfmodels.JobToken, field *plugin.TValue[*mqlHuggingfaceJobAccessToken]) (*mqlHuggingfaceJobAccessToken, error) {
	if t == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(runtime, "huggingface.jobAccessToken", jobAccessTokenArgs(jobID, *t))
	if err != nil {
		return nil, err
	}
	token := res.(*mqlHuggingfaceJobAccessToken)
	token.namespace = namespace
	return token, nil
}

// jobAccessTokenArgs maps a job's token onto resource arguments. The Hub can
// leave the token ID out, and one token serves many jobs, so the job names the
// resource.
func jobAccessTokenArgs(jobID string, t hfmodels.JobToken) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":             llx.StringData(jobID + "/accessToken"),
		"id":               optionalString(t.TokenID),
		"ownerName":        optionalString(t.OwnerName),
		"organizationName": optionalString(t.OrgName),
		"role":             optionalString(t.TokenRole),
	}
}

func (r *mqlHuggingfaceJobAccessToken) id() (string, error) {
	return r.__id, nil
}

func (r *mqlHuggingfaceJobAccessToken) owner() (*mqlHuggingfaceOrganizationMember, error) {
	org, err := jobOrganization(r.MqlRuntime, r.namespace)
	if err != nil {
		return nil, err
	}
	var member *mqlHuggingfaceOrganizationMember
	if name := r.OwnerName.Data; org != nil && name != "" {
		member, err = org.findMember(func(m *mqlHuggingfaceOrganizationMember) bool { return m.Name.Data == name })
		if err != nil {
			return nil, err
		}
	}
	if member == nil {
		r.Owner.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return member, nil
}

func (r *mqlHuggingfaceJobAccessToken) serviceAccount() (*mqlHuggingfaceOrganizationServiceAccount, error) {
	org, err := jobOrganization(r.MqlRuntime, r.namespace)
	if err != nil {
		return nil, err
	}
	var account *mqlHuggingfaceOrganizationServiceAccount
	if name := r.OwnerName.Data; org != nil && name != "" {
		list := org.GetServiceAccounts()
		if list.Error != nil {
			return nil, list.Error
		}
		account, err = findListed(list.Data, nil, func(a *mqlHuggingfaceOrganizationServiceAccount) bool { return a.Username.Data == name })
		if err != nil {
			return nil, err
		}
	}
	if account == nil {
		r.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return account, nil
}

func (r *mqlHuggingfaceJobAccessToken) memberToken() (*mqlHuggingfaceOrganizationMemberToken, error) {
	org, err := jobOrganization(r.MqlRuntime, r.namespace)
	if err != nil {
		return nil, err
	}
	var token *mqlHuggingfaceOrganizationMemberToken
	if id := r.Id.Data; org != nil && id != "" {
		token, err = org.findMemberToken(id)
		if err != nil {
			return nil, err
		}
	}
	if token == nil {
		r.MemberToken.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return token, nil
}

// The lookups below resolve a reference against the lists already read for
// the namespace, so a reference costs no request per job.

func findListedSpace(runtime *plugin.Runtime, id string) (*mqlHuggingfaceSpace, error) {
	if id == "" {
		return nil, nil
	}
	root, err := hfRoot(runtime)
	if err != nil {
		return nil, err
	}
	spaces := root.GetSpaces()
	if spaces.Error != nil {
		return nil, spaces.Error
	}
	for _, s := range spaces.Data {
		if sp, ok := s.(*mqlHuggingfaceSpace); ok && sp.Id.Data == id {
			return sp, nil
		}
	}
	return nil, nil
}

func findListedJob(runtime *plugin.Runtime, id string) (*mqlHuggingfaceJob, error) {
	if id == "" {
		return nil, nil
	}
	root, err := hfRoot(runtime)
	if err != nil {
		return nil, err
	}
	jobs := root.GetJobs()
	if jobs.Error != nil {
		return nil, jobs.Error
	}
	for _, j := range jobs.Data {
		if job, ok := j.(*mqlHuggingfaceJob); ok && job.Id.Data == id {
			return job, nil
		}
	}
	return nil, nil
}

func findListedScheduledJob(runtime *plugin.Runtime, id string) (*mqlHuggingfaceScheduledJob, error) {
	if id == "" {
		return nil, nil
	}
	root, err := hfRoot(runtime)
	if err != nil {
		return nil, err
	}
	scheduled := root.GetScheduledJobs()
	if scheduled.Error != nil {
		return nil, scheduled.Error
	}
	for _, s := range scheduled.Data {
		if sj, ok := s.(*mqlHuggingfaceScheduledJob); ok && sj.Id.Data == id {
			return sj, nil
		}
	}
	return nil, nil
}
