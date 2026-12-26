// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logger

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hokaccha/go-prettyjson"
	"github.com/rs/zerolog/log"
	"sigs.k8s.io/yaml"
)

var DumpLocal string

// DebugJSON prints a prettified JSON of the data to CLI on debug mode
func DebugJSON(obj any) {
	if !log.Debug().Enabled() {
		return
	}

	fmt.Fprintln(LogOutputWriter, PrettyJSON(obj))
}

func TraceJSON(obj any) {
	if !log.Trace().Enabled() {
		return
	}

	fmt.Fprintln(LogOutputWriter, PrettyJSON(obj))
}

// PrettyJSON turns any object into its prettified json representation
func PrettyJSON(obj any) string {
	s, _ := prettyjson.Marshal(obj)
	return string(s)
}

// DebugDumpJSON will write a JSON dump if the Debug or Trace mode is active and
// the DumpLocal prefix is defined.
func DebugDumpJSON(name string, obj any) {
	if !log.Debug().Enabled() {
		return
	}

	if DumpLocal == "" {
		if val, ok := os.LookupEnv("DEBUG"); ok && (val == "1" || val == "true") {
			DumpLocal = "./mondoo-debug-"
		} else if val, ok := os.LookupEnv("TRACE"); ok && (val == "1" || val == "true") {
			DumpLocal = "./mondoo-debug-"
		} else {
			return
		}
	}

	raw, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		log.Error().Err(err).Msg("failed to dump JSON")
	}

	err = writeDump(DumpLocal+name+".json", raw)
	if err != nil {
		log.Error().Err(err).Msg("failed to dump JSON")
	}
}

// DebugDumpYAML will write a YAML dump if the Debug or Trace mode is active and
// the DumpLocal prefix is defined.
func DebugDumpYAML(name string, obj any) {
	if !log.Debug().Enabled() {
		return
	}

	if DumpLocal == "" {
		if val, ok := os.LookupEnv("DEBUG"); ok && (val == "1" || val == "true") {
			DumpLocal = "./mondoo-debug-"
		} else if val, ok := os.LookupEnv("TRACE"); ok && (val == "1" || val == "true") {
			DumpLocal = "./mondoo-debug-"
		} else {
			return
		}
	}

	raw, err := yaml.Marshal(obj)
	if err != nil {
		log.Error().Err(err).Msg("failed to dump YAML")
	}

	err = writeDump(DumpLocal+name+".yaml", raw)
	if err != nil {
		log.Error().Err(err).Msg("failed to dump JSON")
	}
}

// writeDump replaces the file at path with data, readable and writable by its
// owner only. It writes a new file and renames it into place, so a dump left by
// an earlier run does not pass its mode on, and a link at path is replaced
// rather than followed.
func writeDump(path string, data []byte) error {
	// os.CreateTemp creates the file with mode 0600.
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
