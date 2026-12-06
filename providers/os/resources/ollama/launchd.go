// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ollama

import "path"

// LaunchdDirs are the directories macOS loads system-wide launchd jobs from,
// daemons before agents. Each user's own agents are in
// ~/Library/LaunchAgents (UserLaunchAgentsDir). Homebrew's `brew services`
// installs the server as a user agent, or as a daemon under sudo.
var LaunchdDirs = []string{
	"/Library/LaunchDaemons",
	"/Library/LaunchAgents",
}

// UserLaunchAgentsDir is a user's launchd agent directory, relative to the
// home directory.
const UserLaunchAgentsDir = "Library/LaunchAgents"

// LaunchdServer is a launchd job that starts the Ollama server.
type LaunchdServer struct {
	// Binary is the program the job runs.
	Binary string
	// Env is the job's EnvironmentVariables, the environment launchd starts
	// the server with on top of its own.
	Env map[string]string
	// UserName is the job's UserName, the account a daemon runs as; empty
	// for an agent, which runs as the user it belongs to, and for a daemon
	// that runs as root.
	UserName string
}

// ParseLaunchdServer reads a decoded launchd job property list and returns
// the server it starts, or false when the job does not run `ollama serve` or
// is disabled. Program, when set, is the binary and ProgramArguments only
// the arguments, argv[0] included (launchd.plist(5)).
func ParseLaunchdServer(job map[string]any) (*LaunchdServer, bool) {
	if disabled, _ := job["Disabled"].(bool); disabled {
		return nil, false
	}
	var argv []string
	if list, ok := job["ProgramArguments"].([]any); ok {
		for _, a := range list {
			s, ok := a.(string)
			if !ok {
				return nil, false
			}
			argv = append(argv, s)
		}
	}
	binary := ""
	if len(argv) > 0 {
		binary = argv[0]
	}
	if program, ok := job["Program"].(string); ok && program != "" {
		binary = program
	}
	if path.Base(binary) != "ollama" || len(argv) < 2 || argv[1] != "serve" {
		return nil, false
	}

	srv := &LaunchdServer{Binary: binary, Env: map[string]string{}}
	if env, ok := job["EnvironmentVariables"].(map[string]any); ok {
		for k, v := range env {
			if s, ok := v.(string); ok {
				srv.Env[k] = s
			}
		}
	}
	srv.UserName, _ = job["UserName"].(string)
	return srv, true
}
