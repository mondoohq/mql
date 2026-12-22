// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/Snowflake-Labs/terraform-provider-snowflake/pkg/sdk"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/snowflake/connection"
)

type mqlSnowflakeNotebookInternal struct {
	cacheOwner          string
	cacheQueryWarehouse string
	cacheCodeWarehouse  string
}

func (r *mqlSnowflakeAccount) notebooks() ([]any, error) {
	return listSnowflakeNotebooks(r.MqlRuntime, sdk.In{Account: new(true)})
}

func (r *mqlSnowflakeDatabase) notebooks() ([]any, error) {
	return listSnowflakeNotebooks(r.MqlRuntime, sdk.In{Database: sdk.NewAccountObjectIdentifier(r.Name.Data)})
}

// listSnowflakeNotebooks fetches notebooks within the given scope (account-wide
// or a single database) and maps them to resources.
func listSnowflakeNotebooks(runtime *plugin.Runtime, in sdk.In) ([]any, error) {
	conn := runtime.Connection.(*connection.SnowflakeConnection)
	notebooks, err := conn.Client().Notebooks.Show(context.Background(),
		sdk.NewShowNotebookRequest().WithIn(in))
	if err != nil {
		return nil, classifySnowflakeError(err)
	}

	list := make([]any, 0, len(notebooks))
	for i := range notebooks {
		mqlNotebook, err := newMqlSnowflakeNotebook(runtime, notebooks[i])
		if err != nil {
			return nil, err
		}
		list = append(list, mqlNotebook)
	}
	return list, nil
}

// notebookWarehouseNames returns the names of the warehouses a notebook's
// queries and its own code run on, each "" when not set.
func notebookWarehouseNames(notebook sdk.Notebook) (query, code string) {
	if notebook.QueryWarehouse != nil {
		query = notebook.QueryWarehouse.Name()
	}
	return query, notebook.CodeWarehouse.Name()
}

func newMqlSnowflakeNotebook(runtime *plugin.Runtime, notebook sdk.Notebook) (*mqlSnowflakeNotebook, error) {
	comment := ""
	if notebook.Comment != nil {
		comment = *notebook.Comment
	}
	r, err := CreateResource(runtime, "snowflake.notebook", map[string]*llx.RawData{
		"__id":          llx.StringData(snowflakeSchemaObjectID(notebook.DatabaseName, notebook.SchemaName, notebook.Name)),
		"name":          llx.StringData(notebook.Name),
		"databaseName":  llx.StringData(notebook.DatabaseName),
		"schemaName":    llx.StringData(notebook.SchemaName),
		"ownerRoleType": llx.StringData(notebook.OwnerRoleType),
		"urlId":         llx.StringData(notebook.UrlId),
		"comment":       llx.StringData(comment),
		"createdAt":     snowflakeTime(notebook.CreatedOn),
	})
	if err != nil {
		return nil, err
	}
	mqlNotebook := r.(*mqlSnowflakeNotebook)
	mqlNotebook.cacheOwner = notebook.Owner
	mqlNotebook.cacheQueryWarehouse, mqlNotebook.cacheCodeWarehouse = notebookWarehouseNames(notebook)
	return mqlNotebook, nil
}

func (r *mqlSnowflakeNotebook) database() (*mqlSnowflakeDatabase, error) {
	return resolveDatabaseRef(r.MqlRuntime, r.DatabaseName.Data, &r.Database)
}

func (r *mqlSnowflakeNotebook) schema() (*mqlSnowflakeSchema, error) {
	return resolveSchemaRef(r.MqlRuntime, r.DatabaseName.Data, r.SchemaName.Data, &r.Schema)
}

func (r *mqlSnowflakeNotebook) ownerRole() (*mqlSnowflakeRole, error) {
	return resolveOwnerRole(r.MqlRuntime, r.cacheOwner, &r.OwnerRole)
}

func (r *mqlSnowflakeNotebook) queryWarehouse() (*mqlSnowflakeWarehouse, error) {
	return resolveWarehouseRef(r.MqlRuntime, r.cacheQueryWarehouse, &r.QueryWarehouse)
}

func (r *mqlSnowflakeNotebook) codeWarehouse() (*mqlSnowflakeWarehouse, error) {
	return resolveWarehouseRef(r.MqlRuntime, r.cacheCodeWarehouse, &r.CodeWarehouse)
}

// mainFile reads the notebook's entry file, which only DESCRIBE NOTEBOOK
// reports.
func (r *mqlSnowflakeNotebook) mainFile() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.SnowflakeConnection)
	details, err := conn.Client().Notebooks.Describe(context.Background(),
		sdk.NewSchemaObjectIdentifier(r.DatabaseName.Data, r.SchemaName.Data, r.Name.Data))
	if err != nil {
		return "", classifySnowflakeError(err)
	}
	return details.MainFile, nil
}
