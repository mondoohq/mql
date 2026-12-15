// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cassandraconf

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: the structure of /etc/cassandra/logback.xml in the cassandra:5
// image (Cassandra 5.0.9), 2026-12-15: encoders, rolling policies and the
// commented-out AUDIT appender trimmed, the commented-out appender-ref inside
// <root> kept. Fails if a commented-out element is read, if the nested
// appender-ref of ASYNCDEBUGLOG is lost, or if the logger's level is dropped.
const cassandra5Logback = `<!--
In order to disable debug.log, comment-out the ASYNCDEBUGLOG
appender reference in the root level section below.
-->
<configuration scan="true" scanPeriod="60 seconds">
  <appender name="SYSTEMLOG" class="ch.qos.logback.core.rolling.RollingFileAppender">
    <filter class="ch.qos.logback.classic.filter.ThresholdFilter">
      <level>INFO</level>
    </filter>
    <file>${cassandra.logdir}/system.log</file>
  </appender>
  <appender name="DEBUGLOG" class="ch.qos.logback.core.rolling.RollingFileAppender">
    <file>${cassandra.logdir}/debug.log</file>
  </appender>
  <appender name="ASYNCDEBUGLOG" class="ch.qos.logback.classic.AsyncAppender">
    <queueSize>1024</queueSize>
    <appender-ref ref="DEBUGLOG" />
  </appender>
  <appender name="STDOUT" class="ch.qos.logback.core.ConsoleAppender">
    <filter class="ch.qos.logback.classic.filter.ThresholdFilter">
      <level>INFO</level>
    </filter>
  </appender>
  <!-- <logger name="org.apache.cassandra.audit" additivity="false" level="INFO">
    <appender-ref ref="AUDIT"/>
  </logger> -->
  <root level="INFO">
    <appender-ref ref="SYSTEMLOG" />
    <appender-ref ref="STDOUT" />
    <appender-ref ref="ASYNCDEBUGLOG" /> <!-- Comment this line to disable debug.log -->
    <!--
    <appender-ref ref="LogbackMetrics" />
    -->
  </root>
  <logger name="org.apache.cassandra" level="DEBUG"/>
</configuration>
`

func TestParseLogbackCassandra5(t *testing.T) {
	cfg, err := ParseLogback(cassandra5Logback)
	require.NoError(t, err)
	assert.Equal(t, "INFO", cfg.RootLevel)
	assert.Equal(t, []string{"SYSTEMLOG", "STDOUT", "ASYNCDEBUGLOG"}, cfg.RootAppenders)
	assert.Equal(t, []LogbackLogger{
		{Name: "org.apache.cassandra", Level: "DEBUG", Additivity: true, Appenders: []string{}},
	}, cfg.Loggers)
	assert.Equal(t, []LogbackAppender{
		{Name: "SYSTEMLOG", Class: "ch.qos.logback.core.rolling.RollingFileAppender", File: "${cassandra.logdir}/system.log", Appenders: []string{}},
		{Name: "DEBUGLOG", Class: "ch.qos.logback.core.rolling.RollingFileAppender", File: "${cassandra.logdir}/debug.log", Appenders: []string{}},
		{Name: "ASYNCDEBUGLOG", Class: "ch.qos.logback.classic.AsyncAppender", Appenders: []string{"DEBUGLOG"}},
		{Name: "STDOUT", Class: "ch.qos.logback.core.ConsoleAppender", Appenders: []string{}},
	}, cfg.Appenders)
}

// Synthetic: a root logger with no level is DEBUG, as logback defaults it;
// no target showed this.
func TestParseLogbackRootDefaults(t *testing.T) {
	cfg, err := ParseLogback(`<configuration><root><appender-ref ref="A"/></root></configuration>`)
	require.NoError(t, err)
	assert.Equal(t, "DEBUG", cfg.RootLevel)
	assert.Equal(t, []string{"A"}, cfg.RootAppenders)

	cfg, err = ParseLogback(`<configuration></configuration>`)
	require.NoError(t, err)
	assert.Equal(t, "DEBUG", cfg.RootLevel)
	assert.Empty(t, cfg.RootAppenders)
	assert.Empty(t, cfg.Loggers)
	assert.Empty(t, cfg.Appenders)
}

// Synthetic: the level forms logback accepts; no target showed these.
func TestParseLogbackLevels(t *testing.T) {
	cfg, err := ParseLogback(`<configuration>
  <root><level value="off"/></root>
  <logger name="a" level="warn"/>
  <logger name="b" level="INHERITED"/>
  <logger name="c"><level value="Error"/></logger>
  <logger name="d" level="verbose"/>
  <logger name="e" level="${LOG_LEVEL}"/>
</configuration>`)
	require.NoError(t, err)
	assert.Equal(t, "OFF", cfg.RootLevel)
	levels := map[string]string{}
	for _, l := range cfg.Loggers {
		levels[l.Name] = l.Level
	}
	assert.Equal(t, map[string]string{"a": "WARN", "b": "", "c": "ERROR", "d": "DEBUG", "e": "${LOG_LEVEL}"}, levels)
}

// Synthetic: a logger declared twice is merged, a later level wins and
// appender references accumulate; additivity follows logback's boolean
// reading; a duplicate appender name keeps the first. No target showed these.
func TestParseLogbackMerging(t *testing.T) {
	cfg, err := ParseLogback(`<configuration>
  <appender name="F" class="first"><file>/a.log</file></appender>
  <appender name="F" class="second"/>
  <appender class="unnamed"/>
  <root level="INFO"/>
  <root level="OFF"><appender-ref ref="F"/></root>
  <logger name="x" level="INFO" additivity="FALSE"><appender-ref ref="F"/></logger>
  <logger name="x" level="TRACE" additivity="maybe"><appender-ref ref="G"/></logger>
  <logger name="y" additivity="nonsense"/>
  <logger level="INFO"/>
</configuration>`)
	require.NoError(t, err)
	assert.Equal(t, "OFF", cfg.RootLevel)
	assert.Equal(t, []string{"F"}, cfg.RootAppenders)
	assert.Equal(t, []LogbackLogger{
		{Name: "x", Level: "TRACE", Additivity: false, Appenders: []string{"F", "G"}},
		{Name: "y", Level: "", Additivity: true, Appenders: []string{}},
	}, cfg.Loggers)
	require.Len(t, cfg.Appenders, 1)
	assert.Equal(t, "first", cfg.Appenders[0].Class)
	assert.Equal(t, "/a.log", cfg.Appenders[0].File)
}

// Synthetic: malformed XML and a document that is not a logback
// configuration are errors, not an empty configuration.
func TestParseLogbackMalformed(t *testing.T) {
	_, err := ParseLogback(`<configuration><root level="INFO">`)
	assert.Error(t, err)
	_, err = ParseLogback(`<project><root level="INFO"/></project>`)
	assert.Error(t, err)
}
