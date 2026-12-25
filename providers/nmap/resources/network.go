// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"
	"time"

	"github.com/Ullaakut/nmap/v3"
	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

type mqlNmapNetworkInternal struct {
	lock sync.Mutex
}

func (r *mqlNmapNetwork) id() (string, error) {
	return "nmap.target/" + r.Target.Data, nil
}

func (r *mqlNmapNetwork) scan() error {
	r.lock.Lock()
	defer r.lock.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// set default values
	r.Hosts = plugin.TValue[[]any]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.Warnings = plugin.TValue[[]any]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}

	setError := func(err error) error {
		r.Hosts = plugin.TValue[[]any]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.Warnings = plugin.TValue[[]any]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		return err
	}

	target, err := targetOptions(r.Target.Data)
	if err != nil {
		return setError(err)
	}

	// nmap -sn -n --min-parallelism 100 -T4 192.168.1.0/24
	scanOpts := append([]nmap.Option{
		nmap.WithPingScan(),              // -sn
		nmap.WithDisabledDNSResolution(), // -n
		nmap.WithMinParallelism(100),
		nmap.WithTimingTemplate(nmap.TimingAggressive),
	}, target...)
	scanner, err := nmap.NewScanner(ctx, scanOpts...)
	if err != nil {
		return setError(errors.Wrap(err, "unable to create nmap scanner"))
	}

	result, warnings, err := scanner.Run()
	if err != nil {
		return setError(errors.Wrap(err, "unable to run nmap"))
	}

	warningList := []any{}
	if warnings != nil {
		warningList = convert.SliceAnyToInterface(*warnings)
	}
	r.Warnings = plugin.TValue[[]any]{Data: warningList, Error: nil, State: plugin.StateIsSet}

	hosts := []any{}
	for _, host := range result.Hosts {
		r, err := newMqlNmapHost(r.MqlRuntime, host)
		if err != nil {
			return setError(err)
		}
		hosts = append(hosts, r)
	}

	r.Hosts = plugin.TValue[[]any]{Data: hosts, Error: nil, State: plugin.StateIsSet}

	return nil
}

func (r *mqlNmapNetwork) hosts() ([]any, error) {
	return nil, r.scan()
}

func (r *mqlNmapNetwork) warnings() ([]any, error) {
	return nil, r.scan()
}
