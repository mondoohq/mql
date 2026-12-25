// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rds_types "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

// mqlAwsRdsInternal holds the major versions of each engine and region, so
// that every instance and cluster of an engine is answered from one call.
type mqlAwsRdsInternal struct {
	majorVersionsLock sync.Mutex
	majorVersions     map[string]func() ([]rds_types.DBMajorEngineVersion, error)
}

func (a *mqlAwsRds) majorEngineVersions(region, engine string) ([]rds_types.DBMajorEngineVersion, error) {
	a.majorVersionsLock.Lock()
	key := region + "/" + engine
	read, ok := a.majorVersions[key]
	if !ok {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		read = sync.OnceValues(func() ([]rds_types.DBMajorEngineVersion, error) {
			res := []rds_types.DBMajorEngineVersion{}
			paginator := rds.NewDescribeDBMajorEngineVersionsPaginator(conn.Rds(region), &rds.DescribeDBMajorEngineVersionsInput{Engine: aws.String(engine)})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(context.Background())
				if err != nil {
					return nil, err
				}
				res = append(res, page.DBMajorEngineVersions...)
			}
			return res, nil
		})
		if a.majorVersions == nil {
			a.majorVersions = map[string]func() ([]rds_types.DBMajorEngineVersion, error){}
		}
		a.majorVersions[key] = read
	}
	a.majorVersionsLock.Unlock()
	return read()
}

// rdsEngineHasSupportDates reports whether AWS publishes support dates for the
// engine. DescribeDBMajorEngineVersions documents them for these five only.
func rdsEngineHasSupportDates(engine string) bool {
	switch engine {
	case "mariadb", "mysql", "postgres", "aurora-mysql", "aurora-postgresql":
		return true
	}
	return false
}

// rdsStandardSupportEnd finds the end of standard support of the major version
// that engineVersion belongs to, or nil when there is none. An engine version
// is its major version followed by a dot and the rest: 8.0.35 and
// 8.0.mysql_aurora.3.05.2 are 8.0, 16.4 is 16.
func rdsStandardSupportEnd(versions []rds_types.DBMajorEngineVersion, engineVersion string) *time.Time {
	for _, v := range versions {
		major := aws.ToString(v.MajorEngineVersion)
		if major == "" || (engineVersion != major && !strings.HasPrefix(engineVersion, major+".")) {
			continue
		}
		for _, lifecycle := range v.SupportedEngineLifecycles {
			if lifecycle.LifecycleSupportName == rds_types.LifecycleSupportNameOpenSourceRdsStandardSupport {
				return lifecycle.LifecycleSupportEndDate
			}
		}
	}
	return nil
}

func rdsEngineStandardSupportEndsAt(runtime *plugin.Runtime, region, engine, engineVersion string, field *plugin.TValue[*time.Time]) (*time.Time, error) {
	if engineVersion != "" && rdsEngineHasSupportDates(engine) {
		obj, err := CreateResource(runtime, ResourceAwsRds, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		versions, err := obj.(*mqlAwsRds).majorEngineVersions(region, engine)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return refusedRead(err, "rds:DescribeDBMajorEngineVersions", field)
			}
			return nil, err
		}
		if end := rdsStandardSupportEnd(versions, engineVersion); end != nil {
			return end, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsRdsDbinstance) engineStandardSupportEndsAt() (*time.Time, error) {
	return rdsEngineStandardSupportEndsAt(a.MqlRuntime, a.Region.Data, a.Engine.Data, a.EngineVersion.Data, &a.EngineStandardSupportEndsAt)
}

func (a *mqlAwsRdsDbcluster) engineStandardSupportEndsAt() (*time.Time, error) {
	return rdsEngineStandardSupportEndsAt(a.MqlRuntime, a.Region.Data, a.Engine.Data, a.EngineVersion.Data, &a.EngineStandardSupportEndsAt)
}
