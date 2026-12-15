// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cassandraconf

import (
	"encoding/xml"
	"strings"
)

// LogbackDefaultRootLevel is the level logback gives the root logger when the
// configuration sets none.
const LogbackDefaultRootLevel = "DEBUG"

// Logback is the part of a logback.xml configuration that decides what is
// logged and where.
type Logback struct {
	// RootLevel is the root logger's effective level, upper-cased.
	RootLevel string
	// RootAppenders are the appenders the root logger references, in order.
	RootAppenders []string
	// Loggers are the named loggers, in the order they first appear.
	Loggers []LogbackLogger
	// Appenders are the appenders, in the order they appear.
	Appenders []LogbackAppender
}

// LogbackLogger is one <logger> element, merged with later elements of the
// same name.
type LogbackLogger struct {
	Name string
	// Level is upper-cased, or empty when the logger inherits its level.
	Level string
	// Additivity is whether events also go to the ancestors' appenders.
	Additivity bool
	Appenders  []string
}

// LogbackAppender is one <appender> element.
type LogbackAppender struct {
	Name  string
	Class string
	// File is the <file> value as written, ${...} references unexpanded.
	File string
	// Appenders are the appenders a wrapping appender (AsyncAppender)
	// forwards to.
	Appenders []string
}

type logbackLevelEl struct {
	Value string `xml:"value,attr"`
}

type logbackRef struct {
	Ref string `xml:"ref,attr"`
}

type logbackXML struct {
	XMLName xml.Name `xml:"configuration"`
	Roots   []struct {
		Level   string          `xml:"level,attr"`
		LevelEl *logbackLevelEl `xml:"level"`
		Refs    []logbackRef    `xml:"appender-ref"`
	} `xml:"root"`
	Loggers []struct {
		Name       string          `xml:"name,attr"`
		Level      string          `xml:"level,attr"`
		Additivity string          `xml:"additivity,attr"`
		LevelEl    *logbackLevelEl `xml:"level"`
		Refs       []logbackRef    `xml:"appender-ref"`
	} `xml:"logger"`
	Appenders []struct {
		Name  string       `xml:"name,attr"`
		Class string       `xml:"class,attr"`
		File  string       `xml:"file"`
		Refs  []logbackRef `xml:"appender-ref"`
	} `xml:"appender"`
}

// logbackLevels are the level names logback knows.
var logbackLevels = map[string]bool{
	"ALL": true, "TRACE": true, "DEBUG": true, "INFO": true, "WARN": true, "ERROR": true, "OFF": true,
}

// normalizeLogbackLevel reads a level value the way logback's Level.toLevel
// does: case-insensitively, with an unknown name read as DEBUG. INHERITED and
// NULL, and an empty value, mean no level of its own and return "". A value
// holding a ${...} substitution is returned as written, since its value is
// only known at runtime.
func normalizeLogbackLevel(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.Contains(v, "${") {
		return v
	}
	u := strings.ToUpper(v)
	if u == "INHERITED" || u == "NULL" {
		return ""
	}
	if logbackLevels[u] {
		return u
	}
	return LogbackDefaultRootLevel
}

func levelOf(attr string, el *logbackLevelEl) string {
	if strings.TrimSpace(attr) != "" {
		return normalizeLogbackLevel(attr)
	}
	if el != nil {
		return normalizeLogbackLevel(el.Value)
	}
	return ""
}

func refsOf(refs []logbackRef) []string {
	res := []string{}
	for _, r := range refs {
		if name := strings.TrimSpace(r.Ref); name != "" {
			res = append(res, name)
		}
	}
	return res
}

// ParseLogback parses a logback.xml configuration. A <root> or <logger> that
// appears more than once is merged as logback applies it: a later level
// replaces an earlier one and appender references accumulate. The root
// logger, which can never inherit, keeps DEBUG when no element sets a level.
func ParseLogback(content string) (*Logback, error) {
	var doc logbackXML
	if err := xml.Unmarshal([]byte(content), &doc); err != nil {
		return nil, err
	}

	res := &Logback{
		RootLevel:     LogbackDefaultRootLevel,
		RootAppenders: []string{},
		Loggers:       []LogbackLogger{},
		Appenders:     []LogbackAppender{},
	}
	for _, root := range doc.Roots {
		if lvl := levelOf(root.Level, root.LevelEl); lvl != "" {
			res.RootLevel = lvl
		}
		res.RootAppenders = append(res.RootAppenders, refsOf(root.Refs)...)
	}

	index := map[string]int{}
	for _, l := range doc.Loggers {
		name := strings.TrimSpace(l.Name)
		if name == "" {
			continue
		}
		i, ok := index[name]
		if !ok {
			i = len(res.Loggers)
			index[name] = i
			res.Loggers = append(res.Loggers, LogbackLogger{Name: name, Additivity: true, Appenders: []string{}})
		}
		cur := &res.Loggers[i]
		if lvl := levelOf(l.Level, l.LevelEl); lvl != "" {
			cur.Level = lvl
		}
		// logback reads additivity with OptionHelper.toBoolean, defaulting
		// to true: "false" in any case turns it off, anything else but
		// "true" leaves it as it was.
		switch a := strings.TrimSpace(l.Additivity); {
		case strings.EqualFold(a, "false"):
			cur.Additivity = false
		case strings.EqualFold(a, "true"):
			cur.Additivity = true
		}
		cur.Appenders = append(cur.Appenders, refsOf(l.Refs)...)
	}

	seen := map[string]bool{}
	for _, a := range doc.Appenders {
		name := strings.TrimSpace(a.Name)
		// An appender without a name cannot be referenced. A second
		// appender of the same name is ambiguous; the first is reported.
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		res.Appenders = append(res.Appenders, LogbackAppender{
			Name:      name,
			Class:     strings.TrimSpace(a.Class),
			File:      strings.TrimSpace(a.File),
			Appenders: refsOf(a.Refs),
		})
	}
	return res, nil
}
