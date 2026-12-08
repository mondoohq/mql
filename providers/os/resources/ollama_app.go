// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/ollama"
)

// ollamaAppDBMaxSize bounds the app database copied off the target. It also
// holds the app's chats, so it is allowed to be large.
const ollamaAppDBMaxSize int64 = 256 << 20

// ollamaApp is the Ollama app for macOS as the server's launcher: the user
// whose settings it runs with, and the environment it gives the server.
type ollamaApp struct {
	user    targetUser
	dbPath  string
	vars    map[string]string
	sources map[string]string
}

// findOllamaApp returns the app's server when the app is installed and a user
// has run it, or nil. Only one server is reported, so with several such users
// the one logged in is preferred, then the first.
func (c *mqlOllamaConfig) findOllamaApp(afs *afero.Afero) *ollamaApp {
	if ok, err := afs.Exists(ollama.AppBinary); err != nil || !ok {
		return nil
	}
	users, err := targetUserHomes(c.MqlRuntime)
	if err != nil {
		return nil
	}
	loggedIn, _ := loggedInUsers(c.MqlRuntime, c.MqlRuntime.Connection.(shared.Connection))

	var app *ollamaApp
	for _, u := range users {
		dbPath := path.Join(u.home, ollama.AppDatabase)
		if ok, err := afs.Exists(dbPath); err != nil || !ok {
			continue
		}
		if app == nil || (loggedIn[u.name] && !loggedIn[app.user.name]) {
			app = &ollamaApp{user: u, dbPath: dbPath}
		}
	}
	if app == nil {
		return nil
	}

	// The app starts the server with its own environment, which holds the
	// user's launchctl setenv variables, and sets its settings over it.
	app.vars = c.launchctlEnv(app.user)
	app.sources = map[string]string{}
	for k := range app.vars {
		app.sources[k] = "launchctl getenv (" + app.user.name + ")"
	}

	settings, err := readOllamaAppSettings(afs, app.dbPath)
	if err != nil {
		log.Debug().Err(err).Str("path", app.dbPath).Msg("mql[ollama.config]> cannot read the Ollama app's settings")
		app.dbPath = ""
		return app
	}
	exists := func(p string) bool {
		ok, err := afs.Exists(p)
		return err == nil && ok
	}
	for k, v := range settings.Env(exists) {
		app.vars[k] = v
		app.sources[k] = app.dbPath
	}
	return app
}

// launchctlEnv reads the variables Ollama uses from a user's launchd session,
// where `launchctl setenv` stores them. Only a scan running as that user, or
// as root, can reach the session; anything else reads nothing.
func (c *mqlOllamaConfig) launchctlEnv(u targetUser) map[string]string {
	conn, ok := c.MqlRuntime.Connection.(shared.Connection)
	if !ok || !conn.Capabilities().Has(shared.Capability_RunCommand) || u.uid < 0 {
		return map[string]string{}
	}
	uid, ok := scanUID(c.MqlRuntime)
	if !ok {
		return map[string]string{}
	}
	cmd := "/bin/sh -c '" + ollama.LaunchctlGetenvScript() + "'"
	switch {
	case uid == u.uid:
	case uid == 0:
		cmd = "launchctl asuser " + strconv.FormatInt(u.uid, 10) + " " + cmd
	default:
		return map[string]string{}
	}
	out, ok := runCommandQuiet(c.MqlRuntime, cmd)
	if !ok {
		return map[string]string{}
	}
	return ollama.ParseLaunchctlEnv(out)
}

// readOllamaAppSettings reads the settings row of the app's database. A
// column an older app release does not have keeps its default.
func readOllamaAppSettings(afs *afero.Afero, dbPath string) (*ollama.AppSettings, error) {
	tmpDir, err := os.MkdirTemp("", "ollama-app-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	localDB := filepath.Join(tmpDir, "db.sqlite")
	hasWAL, err := copySQLiteOffTarget(afs, dbPath, localDB, ollamaAppDBMaxSize)
	if err != nil {
		return nil, err
	}
	db, err := openUntrustedSQLite(localDB, hasWAL)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	ok, err := untrustedSQLiteHasTable(db, "settings")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("no settings table")
	}

	ctx, cancel := untrustedSQLiteContext()
	defer cancel()
	rows, err := db.QueryContext(ctx, "SELECT name FROM pragma_table_info('settings')")
	if err != nil {
		return nil, err
	}
	present := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		present[name] = true
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	// Each column is read on its own, so an absent one is simply not asked for.
	cols := []string{"expose", "browser", "context_length", "models"}
	exprs := make([]string, len(cols))
	for i, col := range cols {
		switch {
		case !present[col]:
			exprs[i] = "NULL"
		case col == "models":
			exprs[i] = "CASE WHEN length(models) <= " + strconv.Itoa(untrustedSQLiteMaxValue) + " THEN models END"
		default:
			exprs[i] = col
		}
	}
	var expose, browser, contextLength sql.NullInt64
	var models sql.NullString
	err = db.QueryRowContext(ctx, "SELECT "+strings.Join(exprs, ", ")+" FROM settings LIMIT 1").
		Scan(&expose, &browser, &contextLength, &models)
	if errors.Is(err, sql.ErrNoRows) {
		return &ollama.AppSettings{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read settings: %w", err)
	}
	return &ollama.AppSettings{
		Expose:        expose.Int64 != 0,
		Browser:       browser.Int64 != 0,
		ContextLength: contextLength.Int64,
		Models:        models.String,
	}, nil
}
