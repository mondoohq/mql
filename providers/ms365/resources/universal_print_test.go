// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a printer whose device releases held jobs by badge or PIN; no
// target showed this. Field names follow the SDK deserializers of printer and
// printerProvidedReleaseSupport.
func TestNewPrinterArgs(t *testing.T) {
	p := parseGraph(t, `{
	  "id": "prn-1",
	  "displayName": "Floor 2",
	  "manufacturer": "Contoso",
	  "model": "X100",
	  "isShared": true,
	  "isAcceptingJobs": true,
	  "hasPhysicalDevice": true,
	  "registeredDateTime": "2026-10-01T00:00:00Z",
	  "printerProvidedReleaseSupport": {"isPullPrintEnabled": true, "jobReleaseMethods": "badge,usernamePassword"}
	}`, models.CreatePrinterFromDiscriminatorValue).(models.Printerable)
	args := newPrinterArgs(p)

	assert.Equal(t, "Floor 2", rawString(t, args, "displayName"))
	assert.Equal(t, true, args["isShared"].Value)
	assert.Equal(t, true, args["isPullPrintEnabled"].Value)
	assert.Equal(t, []any{"badge", "usernamePassword"}, args["jobReleaseMethods"].Value)
	assert.Nil(t, args["lastSeenDateTime"].Value)

	bare := newPrinterArgs(parseGraph(t, `{"id": "prn-2"}`, models.CreatePrinterFromDiscriminatorValue).(models.Printerable))
	assert.Nil(t, bare["isPullPrintEnabled"].Value, "no release support reported reads null, not false")
	assert.Nil(t, bare["jobReleaseMethods"].Value)
	assert.Nil(t, bare["isShared"].Value)
}

func TestJobReleaseMethods(t *testing.T) {
	assert.Nil(t, jobReleaseMethods(nil))
	parsed, err := models.ParsePrintJobReleaseMethods("none")
	require.NoError(t, err)
	assert.Equal(t, []any{"none"}, jobReleaseMethods(parsed.(*models.PrintJobReleaseMethods)))
}

// Synthetic: a share that holds jobs for secure release; no target showed
// this.
func TestNewPrinterShareArgs(t *testing.T) {
	s := parseGraph(t, `{
	  "id": "share-1",
	  "displayName": "Secure",
	  "allowAllUsers": false,
	  "holdJobsForSecureRelease": true,
	  "createdDateTime": "2026-10-02T00:00:00Z"
	}`, models.CreatePrinterShareFromDiscriminatorValue).(models.PrinterShareable)
	args := newPrinterShareArgs(s)
	assert.Equal(t, true, args["holdJobsForSecureRelease"].Value)
	assert.Equal(t, false, args["allowAllUsers"].Value)
	assert.NotNil(t, args["createdDateTime"].Value)

	bare := newPrinterShareArgs(parseGraph(t, `{"id": "share-2"}`, models.CreatePrinterShareFromDiscriminatorValue).(models.PrinterShareable))
	assert.Nil(t, bare["holdJobsForSecureRelease"].Value, "an unreported setting reads null, not false")
}
