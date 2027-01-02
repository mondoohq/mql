// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

// Package prof is responsible for setting up the go profiler for commands
package prof

import (
	"bufio"
	"bytes"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"runtime/pprof"
	"runtime/trace"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
)

// InitProfiler sets up the go profiler based on the MONDOO_PROF environment
// variable.
// MONDOO_PROF is a list of comma separated key or key=value pairs.
// Allowed keys:
//   - `enable`:          Enables the profiler if no value is provided, or the value of
//     `true` is provided
//
// - `enabled`:        Alias for `enable`
//
//   - `listen`:         Sets the listen address for the profiler http server.
//     The same endpoints as net/http/pprof are served on a private mux, for
//     example /debug/pprof/heap and /debug/pprof/profile
//
// - `memprofilerate`: Sets runtime.MemProfileRate to the provided value
//
// Example:
// MONDOO_PROF='enable,listen=localhost:7474,memprofilerate=1'
func InitProfiler() {
	InitProfilerFor("MONDOO_PROF")
}

// InitProfilerFor sets up the go profiler from the named environment variable.
// It takes the same value format as MONDOO_PROF.
//
// Provider plugins run as their own processes and inherit the environment of
// the parent, so they read their own variable. Two processes that share one
// variable would try to bind the same port, and only the first one would win.
func InitProfilerFor(envVar string) {
	_ = setupProfilerFromEnv(envVar)
}

// setupProfilerFromEnv parses envVar and starts the profiler when enabled. It
// returns the listener so callers (and tests) can close it, or nil when the
// variable is unset or the profiler could not start.
func setupProfilerFromEnv(envVar string) net.Listener {
	profVal := os.Getenv(envVar)
	if profVal == "" {
		return nil
	}
	opts, err := parseProf(profVal)
	if err != nil {
		log.Warn().Err(err).Str("env", envVar).Msg("failed to parse profiler settings")
		return nil
	}
	return setupProfiler(opts)
}

type profilerOpts struct {
	Enabled        bool
	Listen         string
	MemProfileRate *int
}

var defaultOpts = profilerOpts{
	Enabled:        false,
	Listen:         "localhost:6060",
	MemProfileRate: nil,
}

func parseProf(profVal string) (profilerOpts, error) {
	opts := defaultOpts

	sOpts := strings.SplitSeq(profVal, ",")
	for sOpt := range sOpts {
		keyval := strings.SplitN(sOpt, "=", 2)
		key := ""
		val := ""

		if len(keyval) == 0 {
			continue
		}

		key = strings.TrimSpace(keyval[0])
		if len(keyval) == 2 {
			val = strings.TrimSpace(keyval[1])
		}

		switch key {
		case "enable", "enabled":
			opts.Enabled = val == "" || val == "true"
		case "listen":
			if val != "" {
				opts.Listen = val
			}
		case "memprofilerate":
			if val != "" {
				i, err := strconv.Atoi(val)
				if err != nil {
					return opts, errors.Wrapf(err, "invalid value %q for memprofilerate", val)
				}
				opts.MemProfileRate = &i
			}
		}
	}
	return opts, nil
}

// setupProfiler starts the profiler http server and returns its listener, so a
// caller can close it. It returns nil when the profiler is off or the bind
// failed. The process keeps the server for its whole life, so InitProfiler
// drops the listener; only tests close it.
func setupProfiler(opts profilerOpts) net.Listener {
	if !opts.Enabled {
		return nil
	}

	log.Info().Interface("opts", opts).Msg("Enabling profiler")

	// Bind before serving so the port is known here. Port 0 then picks a free
	// port, which lets several processes profile at once, and the log line
	// below tells the user where each one listens.
	l, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		log.Error().Err(err).Str("listen", opts.Listen).Msg("failed to start profiler")
		return nil
	}

	// Only pay for the higher sampling rate once the endpoint exists to read
	// the profile from.
	if opts.MemProfileRate != nil {
		runtime.MemProfileRate = *opts.MemProfileRate
	}

	executable := ""
	if exe, err := os.Executable(); err == nil {
		executable = exe
	} else if len(os.Args) > 0 {
		executable = os.Args[0]
	}
	log.Info().
		Str("address", "http://"+l.Addr().String()+"/debug/pprof/").
		Str("executable", executable).
		Int("pid", os.Getpid()).
		Msg("profiler listening")

	go func() {
		if err := http.Serve(l, newMux()); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Error().Err(err).Msg("failed to start http server")
		}
	}()

	return l
}

// newMux builds a private mux with the standard pprof endpoints. It serves the
// runtime profiles directly instead of importing net/http/pprof, whose init
// registers handlers on http.DefaultServeMux for every program that links it.
func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", indexHandler)
	mux.HandleFunc("/debug/pprof/cmdline", cmdlineHandler)
	mux.HandleFunc("/debug/pprof/profile", profileHandler)
	mux.HandleFunc("/debug/pprof/symbol", symbolHandler)
	mux.HandleFunc("/debug/pprof/trace", traceHandler)
	return mux
}

type profileEntry struct {
	Name  string
	Href  string
	Desc  string
	Count int
}

var profileDescriptions = map[string]string{
	"allocs":       "A sampling of all past memory allocations",
	"block":        "Stack traces that led to blocking on synchronization primitives",
	"cmdline":      "The command line invocation of the current program",
	"goroutine":    "Stack traces of all current goroutines. Use debug=2 as a query parameter to export in the same format as an unrecovered panic.",
	"heap":         "A sampling of memory allocations of live objects. You can specify the gc GET parameter to run GC before taking the heap sample.",
	"mutex":        "Stack traces of holders of contended mutexes",
	"profile":      "CPU profile. You can specify the duration in the seconds GET parameter. After you get the profile file, use the go tool pprof command to investigate the profile.",
	"symbol":       "Maps given program counters to function names. Counters can be specified in a GET raw query or POST body, multiple counters are separated by '+'.",
	"threadcreate": "Stack traces that led to the creation of new OS threads",
	"trace":        "A trace of execution of the current program. You can specify the duration in the seconds GET parameter. After you get the trace file, use the go tool trace command to investigate the trace.",
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	if name, found := strings.CutPrefix(r.URL.Path, "/debug/pprof/"); found && name != "" {
		namedProfileHandler(name).ServeHTTP(w, r)
		return
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	var profiles []profileEntry
	for _, p := range pprof.Profiles() {
		profiles = append(profiles, profileEntry{
			Name:  p.Name(),
			Href:  p.Name(),
			Desc:  profileDescriptions[p.Name()],
			Count: p.Count(),
		})
	}
	for _, p := range []string{"cmdline", "profile", "symbol", "trace"} {
		profiles = append(profiles, profileEntry{
			Name: p,
			Href: p,
			Desc: profileDescriptions[p],
		})
	}
	slices.SortFunc(profiles, func(a, b profileEntry) int {
		return strings.Compare(a.Name, b.Name)
	})

	var b bytes.Buffer
	b.WriteString(`<html>
<head>
<title>/debug/pprof/</title>
<style>
.profile-name{
	display:inline-block;
	width:6rem;
}
</style>
</head>
<body>
/debug/pprof/
<br>
<p>Set debug=1 as a query parameter to export in legacy text format</p>
<br>
Types of profiles available:
<table>
<thead><td>Count</td><td>Profile</td></thead>
`)
	for _, profile := range profiles {
		link := &url.URL{Path: profile.Href, RawQuery: "debug=1"}
		fmt.Fprintf(&b, "<tr><td>%d</td><td><a href='%s'>%s</a></td></tr>\n", profile.Count, link, html.EscapeString(profile.Name))
	}
	b.WriteString(`</table>
<a href="goroutine?debug=2">full goroutine stack dump</a>
<br>
<p>
Profile Descriptions:
<ul>
`)
	for _, profile := range profiles {
		fmt.Fprintf(&b, "<li><div class=profile-name>%s: </div> %s</li>\n", html.EscapeString(profile.Name), html.EscapeString(profile.Desc))
	}
	b.WriteString("</ul>\n</p>\n</body>\n</html>")

	_, _ = w.Write(b.Bytes())
}

type namedProfileHandler string

func (name namedProfileHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	p := pprof.Lookup(string(name))
	if p == nil {
		serveError(w, http.StatusNotFound, "Unknown profile")
		return
	}
	gc, _ := strconv.Atoi(r.FormValue("gc"))
	if name == "heap" && gc > 0 {
		runtime.GC()
	}
	debug, _ := strconv.Atoi(r.FormValue("debug"))
	if debug != 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	}
	_ = p.WriteTo(w, debug)
}

func serveError(w http.ResponseWriter, status int, txt string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Go-Pprof", "1")
	w.Header().Del("Content-Disposition")
	w.WriteHeader(status)
	fmt.Fprintln(w, txt)
}

func cmdlineHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprint(w, strings.Join(os.Args, "\x00"))
}

func sleep(r *http.Request, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
	}
}

func profileHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	sec, err := strconv.ParseInt(r.FormValue("seconds"), 10, 64)
	if sec <= 0 || err != nil {
		sec = 30
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="profile"`)
	var buf bytes.Buffer
	if err := pprof.StartCPUProfile(&buf); err != nil {
		serveError(w, http.StatusInternalServerError,
			fmt.Sprintf("Could not enable CPU profiling: %s", err))
		return
	}
	sleep(r, time.Duration(sec)*time.Second)
	pprof.StopCPUProfile()
	_, _ = w.Write(buf.Bytes())
}

func traceHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	sec, err := strconv.ParseFloat(r.FormValue("seconds"), 64)
	if sec <= 0 || err != nil {
		sec = 1
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="trace"`)
	var buf bytes.Buffer
	if err := trace.Start(&buf); err != nil {
		serveError(w, http.StatusInternalServerError,
			fmt.Sprintf("Could not enable tracing: %s", err))
		return
	}
	sleep(r, time.Duration(sec*float64(time.Second)))
	trace.Stop()
	_, _ = w.Write(buf.Bytes())
}

func symbolHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "num_symbols: 1\n")

	var b *bufio.Reader
	if r.Method == http.MethodPost {
		b = bufio.NewReader(r.Body)
	} else {
		b = bufio.NewReader(strings.NewReader(r.URL.RawQuery))
	}

	for {
		word, err := b.ReadSlice('+')
		if err == nil {
			word = word[:len(word)-1]
		}
		pc, _ := strconv.ParseUint(string(word), 0, 64)
		if pc != 0 {
			if f := runtime.FuncForPC(uintptr(pc)); f != nil {
				fmt.Fprintf(&buf, "%#x %s\n", pc, f.Name())
			}
		}
		if err != nil {
			if err != io.EOF {
				fmt.Fprintf(&buf, "reading request: %v\n", err)
			}
			break
		}
	}

	_, _ = w.Write(buf.Bytes())
}
