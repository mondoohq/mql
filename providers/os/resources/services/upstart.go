// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"bufio"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
)

// see https://web.archive.org/web/20231231172843/https://wiki.ubuntu.com/SystemdForUpstartUsers
type UpstartServiceManager struct {
	SysVServiceManager
}

func (s *UpstartServiceManager) Name() string {
	return "Upstart Service Manager"
}

func (s *UpstartServiceManager) List() ([]*Service, error) {
	// gather sysv-managed services
	sysvservices, err := s.SysVServiceManager.List()
	if err != nil {
		return nil, err
	}

	// gather upstart-managed services
	upstartservices, err := s.upstartservices()
	if err != nil {
		return nil, err
	}

	services := []*Service{}

	for k := range upstartservices {
		services = append(services, upstartservices[k])
	}

	// some services are listed in upstart and sysv, we are filtering them here
	for i := range sysvservices {
		srv := sysvservices[i]

		_, ok := upstartservices[srv.Name]
		if ok {
			// ignore sysv entry
			continue
		}

		services = append(services, srv)
	}

	return services, nil
}

func (s *UpstartServiceManager) Get(name string) (*Service, error) {
	return getServiceFromList(name, s.List)
}

func (s *UpstartServiceManager) upstartservices() (map[string]*Service, error) {
	// NOTE: without /sbin prefix this command would fail on Amazon Linux 1
	c, err := s.conn.RunCommand("/sbin/initctl list")
	if err != nil {
		return nil, err
	}
	res, err := ParseUpstartServices(c.Stdout)
	if err != nil {
		return nil, err
	}

	enabled := s.enabledJobs()
	for name, srv := range res {
		// an instance of a job is listed as "job (instance)"
		job, _, _ := strings.Cut(name, " (")
		srv.Enabled = enabled(job)
	}
	return res, nil
}

// upstartStanzasCmd prints the lines of all jobs that decide whether Upstart
// starts them by itself, with their files. It is one command so that it stays one
// round trip over SSH. `initctl show-config` has the same information, but it
// describes a running job as it was when the job started, and Upstart 0.6.5
// (RHEL 6, Amazon Linux 1) does not have it.
const upstartStanzasCmd = `grep -R -H -E '^[[:space:]]*(start[[:space:]]+on|manual|((pre|post)-(start|stop)[[:space:]]+)?script|end[[:space:]]+script)([[:space:]]|$)' /etc/init`

// enabledJobs returns a function that says whether Upstart starts a job by itself.
func (s *UpstartServiceManager) enabledJobs() func(job string) bool {
	c, err := s.conn.RunCommand(upstartStanzasCmd)
	if err != nil {
		log.Warn().Err(err).Msg("cannot read the upstart jobs, assuming that all are enabled")
		return func(string) bool { return true }
	}

	stanzas, err := parseUpstartStanzas(c.Stdout)
	// grep did not read every file, so a job without a line may still have one
	incomplete := err != nil || c.ExitStatus != 0
	if incomplete {
		log.Warn().Err(err).Int("exit", c.ExitStatus).Msg("cannot read all upstart jobs, assuming that the others are enabled")
	}

	overrides := false
	for file := range stanzas {
		if strings.HasSuffix(file, ".override") {
			overrides = s.readsOverrides()
			break
		}
	}

	return func(job string) bool {
		conf, ok := stanzas[job+".conf"]
		if !ok && incomplete {
			return true
		}
		// The override is read after the job, and the last stanza wins.
		if overrides {
			if override, ok := stanzas[job+".override"]; ok {
				return override
			}
		}
		return conf
	}
}

var upstartVersionRegex = regexp.MustCompile(`upstart (\d+)\.(\d+)`)

// readsOverrides reports whether this Upstart knows override files, which came
// with version 1.3. Older versions ignore them.
func (s *UpstartServiceManager) readsOverrides() bool {
	c, err := s.conn.RunCommand("/sbin/initctl version")
	if err != nil {
		return false
	}
	out, err := io.ReadAll(c.Stdout)
	if err != nil {
		return false
	}
	m := upstartVersionRegex.FindSubmatch(out)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(string(m[1]))
	minor, _ := strconv.Atoi(string(m[2]))
	return major > 1 || major == 1 && minor >= 3
}

// parseUpstartStanzas reads the output of upstartStanzasCmd. For each file, relative
// to /etc/init, that has a "start on" or a "manual" of its own, it says whether the
// last of them is a "start on". Lines inside of scripts are code and not stanzas.
// A quoted text over several lines with "manual" alone on one of them is misread.
func parseUpstartStanzas(r io.Reader) (map[string]bool, error) {
	res := map[string]bool{}
	inScript := map[string]bool{}

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		file, line, ok := strings.Cut(scanner.Text(), ":")
		words := strings.Fields(line)
		if !ok || len(words) == 0 {
			continue
		}
		file = strings.TrimPrefix(file, "/etc/init/")

		switch {
		case inScript[file]:
			inScript[file] = words[0] != "end"
		case words[0] == "start":
			res[file] = true
		case words[0] == "manual":
			res[file] = false
		case words[0] != "end":
			inScript[file] = true
		}
	}
	return res, scanner.Err()
}

var upstartServiceRegex = regexp.MustCompile(`^(.*?)\s(stop/waiting|start/running)(?:, process (\d+)){0,1}$`)

func ParseUpstartServices(r io.Reader) (map[string]*Service, error) {
	res := map[string]*Service{}

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		m := upstartServiceRegex.FindStringSubmatch(line)
		if len(m) != 4 {
			log.Error().Str("line", line).Msg("cannot parse upstart service")
			continue
		}

		service := m[1]
		srv := &Service{
			Name:      service,
			Installed: true,
			Running:   m[2] == "start/running",
			Type:      "upstart",
		}

		res[service] = srv
	}

	return res, nil
}
