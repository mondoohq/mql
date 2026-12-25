// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"time"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/workers"
	"github.com/cloudflare/cloudflare-go/v7/workflows"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

const (
	// workersScriptsReadPermission is the token permission the schedules,
	// deployments, and workflows endpoints need.
	workersScriptsReadPermission = "Workers Scripts Read"

	// maxWorkerDeployments is the largest page of deployments the API returns.
	// One page is read per Worker. The schema documents the number.
	maxWorkerDeployments = 100
)

// cronTriggers lists the schedules that start the Worker without a request.
func (c *mqlCloudflareWorkersWorker) cronTriggers() ([]any, error) {
	if c.accountID == "" {
		return nil, errNoAccountBound
	}
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)
	resp, err := conn.Cf.Workers.Scripts.Schedules.Get(context.TODO(), c.Id.Data, workers.ScriptScheduleGetParams{
		AccountID: cloudflare.F(c.accountID),
	})
	if err != nil {
		return nil, classifyRefusal(err, workersScriptsReadPermission)
	}

	result := make([]any, 0, len(resp.Schedules))
	for i := range resp.Schedules {
		s := resp.Schedules[i]
		res, err := CreateResource(c.MqlRuntime, "cloudflare.workers.worker.cronTrigger", map[string]*llx.RawData{
			"__id":      llx.StringData("cloudflare.workers.worker.cronTrigger@" + c.accountID + "/" + c.Id.Data + "/" + s.Cron),
			"cron":      llx.StringData(s.Cron),
			"createdAt": cfTimeString(s.CreatedOn),
			"updatedAt": cfTimeString(s.ModifiedOn),
		})
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}
	return result, nil
}

// workerDeployment mirrors a deployment record, decoded via the client's generic
// Get: the typed list method expects the records under `items`, while the API
// returns them under `deployments`. The deployment message is not declared,
// because it is free text the deployer wrote.
type workerDeployment struct {
	ID          string    `json:"id"`
	CreatedOn   time.Time `json:"created_on"`
	Source      string    `json:"source"`
	AuthorEmail string    `json:"author_email"`
	Annotations struct {
		TriggeredBy string `json:"workers/triggered_by"`
	} `json:"annotations"`
}

type mqlCloudflareWorkersWorkerDeploymentInternal struct {
	accountID string
}

// deployments lists the Worker's most recent deployments, one page of them.
func (c *mqlCloudflareWorkersWorker) deployments() ([]any, error) {
	if c.accountID == "" {
		return nil, errNoAccountBound
	}
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)
	var env struct {
		Result struct {
			Deployments []workerDeployment `json:"deployments"`
		} `json:"result"`
	}
	uri := fmt.Sprintf("accounts/%s/workers/scripts/%s/deployments?per_page=%d", c.accountID, c.Id.Data, maxWorkerDeployments)
	if err := conn.Cf.Get(context.TODO(), uri, nil, &env); err != nil {
		return nil, classifyRefusal(err, workersScriptsReadPermission)
	}

	deployments := env.Result.Deployments
	result := make([]any, 0, len(deployments))
	for i := range deployments {
		d := deployments[i]
		triggeredBy := d.Annotations.TriggeredBy
		res, err := CreateResource(c.MqlRuntime, "cloudflare.workers.worker.deployment", map[string]*llx.RawData{
			"__id":        llx.StringData("cloudflare.workers.worker.deployment@" + c.accountID + "/" + c.Id.Data + "/" + d.ID),
			"id":          llx.StringData(d.ID),
			"source":      llx.StringData(d.Source),
			"authorEmail": stringOrNil(d.AuthorEmail, d.AuthorEmail == ""),
			"createdAt":   timeOrNil(d.CreatedOn),
			"triggeredBy": stringOrNil(triggeredBy, triggeredBy == ""),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlCloudflareWorkersWorkerDeployment).accountID = c.accountID
		result = append(result, res)
	}
	return result, nil
}

// author resolves the deployment's author among the account's members.
func (c *mqlCloudflareWorkersWorkerDeployment) author() (*mqlCloudflareAccountMember, error) {
	if c.AuthorEmail.Data == "" {
		c.Author.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	account, err := accountByID(c.MqlRuntime, c.accountID)
	if err != nil {
		return nil, err
	}
	member, err := account.memberByEmail(c.AuthorEmail.Data)
	if err != nil {
		return nil, err
	}
	if member == nil {
		c.Author.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return member, nil
}

type mqlCloudflareAccountWorkflowInternal struct {
	accountID string
}

// workflows lists the account's Workflows with their cron schedules.
func (c *mqlCloudflareAccount) workflows() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	result := []any{}
	iter := conn.Cf.Workflows.ListAutoPaging(context.TODO(), workflows.WorkflowListParams{
		AccountID: cloudflare.F(c.Id.Data),
		PerPage:   cloudflare.F(float64(100)),
	})
	for iter.Next() {
		w := iter.Current()
		id := "cloudflare.account.workflow@" + c.Id.Data + "/" + w.ID

		schedules := make([]any, 0, len(w.Schedules))
		for i := range w.Schedules {
			s := w.Schedules[i]
			schedule, err := CreateResource(c.MqlRuntime, "cloudflare.account.workflow.schedule", map[string]*llx.RawData{
				"__id":      llx.StringData(id + "/schedule/" + s.Cron),
				"cron":      llx.StringData(s.Cron),
				"nextRunAt": cfTimeString(s.NextInstance),
			})
			if err != nil {
				return nil, err
			}
			schedules = append(schedules, schedule)
		}

		res, err := CreateResource(c.MqlRuntime, "cloudflare.account.workflow", map[string]*llx.RawData{
			"__id":            llx.StringData(id),
			"id":              llx.StringData(w.ID),
			"name":            llx.StringData(w.Name),
			"className":       llx.StringData(w.ClassName),
			"scriptName":      llx.StringData(w.ScriptName),
			"scriptDeleted":   boolOrNil(w.ScriptDeleted, w.JSON.ScriptDeleted.IsNull()),
			"jurisdiction":    stringOrNil(string(w.Jurisdiction), w.Jurisdiction == ""),
			"schedules":       llx.ArrayData(schedules, types.Resource("cloudflare.account.workflow.schedule")),
			"createdAt":       timeOrNil(w.CreatedOn),
			"updatedAt":       timeOrNil(w.ModifiedOn),
			"lastTriggeredAt": timeOrNil(w.TriggeredOn),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlCloudflareAccountWorkflow).accountID = c.Id.Data
		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return nil, classifyRefusal(err, workersScriptsReadPermission)
	}
	return result, nil
}

// worker resolves the script that defines the Workflow.
func (c *mqlCloudflareAccountWorkflow) worker() (*mqlCloudflareWorkersWorker, error) {
	if c.ScriptName.Data == "" {
		c.Worker.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	worker, err := workerByScriptName(c.MqlRuntime, c.accountID, c.ScriptName.Data)
	if err != nil {
		return nil, classifyRefusal(err, workersScriptsReadPermission)
	}
	if worker == nil {
		c.Worker.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return worker, nil
}
