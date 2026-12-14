// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vsimulator

import (
	"encoding/json"
	"net/http"

	"github.com/vmware/govmomi/simulator"
)

// Values the simulated appliance management API returns for the endpoints
// govmomi's simulator does not implement.
const (
	ApplianceTimeSync      = "NTP"
	ApplianceNtpServer     = "time.example.com"
	ApplianceMaxDays       = 90
	ApplianceMinDays       = 1
	ApplianceWarnDays      = 7
	applianceTimeSyncPath  = "/api/appliance/timesync"
	applianceNtpPath       = "/api/appliance/ntp"
	applianceLocalAccounts = "/api/appliance/local-accounts/global-policy"
)

func init() {
	simulator.RegisterEndpoint(func(s *simulator.Service, _ *simulator.Registry) {
		s.HandleFunc(applianceTimeSyncPath, applianceGet(ApplianceTimeSync))
		s.HandleFunc(applianceNtpPath, applianceGet([]string{ApplianceNtpServer}))
		s.HandleFunc(applianceLocalAccounts, applianceGet(map[string]int{
			"max_days":  ApplianceMaxDays,
			"min_days":  ApplianceMinDays,
			"warn_days": ApplianceWarnDays,
		}))
	})
}

func applianceGet(body any) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}
}
