// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Command gen writes platforms.json: the platform lists of all the providers
// in ../providers. Run it with `go generate ./platforms`.
package main

import (
	"encoding/json"
	"log"
	"os"

	"go.mondoo.com/mql/platforms"
)

func main() {
	lists, err := platforms.Read("../providers")
	if err != nil {
		log.Fatal(err)
	}

	data, err := json.MarshalIndent(lists, "", "  ")
	if err != nil {
		log.Fatal(err)
	}

	if err := os.WriteFile("platforms.json", append(data, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}
