// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package smbios

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// aixPartitionUUIDCommand prints the UUID PowerVM assigns to the logical
// partition. It stays the same when the partition moves to another server.
const aixPartitionUUIDCommand = "lsattr -El sys0 -a partition_uuid -F value"

// AIXSmbiosManager gets system information from AIX systems.
// smbios is not a thing on AIX, but we implement this interface
type AIXSmbiosManager struct {
	provider shared.Connection
}

func (s *AIXSmbiosManager) Name() string {
	return "AIX Smbios Manager"
}

func (s *AIXSmbiosManager) Info() (*SmBiosInfo, error) {
	cmd, err := s.provider.RunCommand("prtconf")
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(cmd.Stderr)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("failed to run prtconf: " + string(stderr))
	}

	info, err := ParsePrtConf(cmd.Stdout)
	if err != nil {
		return nil, err
	}

	// Older AIX levels have no partition_uuid; the UUID then stays empty.
	uuid, err := s.partitionUUID()
	if err != nil {
		log.Debug().Err(err).Msg("could not read the AIX partition UUID")
	}
	info.SysInfo.UUID = uuid

	return info, nil
}

func (s *AIXSmbiosManager) partitionUUID() (string, error) {
	cmd, err := s.provider.RunCommand(aixPartitionUUIDCommand)
	if err != nil {
		return "", err
	}
	if cmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(cmd.Stderr)
		return "", errors.New("lsattr failed: " + strings.TrimSpace(string(stderr)))
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(string(out))), nil
}

// ParsePrtConf reads the output of prtconf. Inside a logical partition,
// "Machine Serial Number" is the serial of the server the partition runs on.
func ParsePrtConf(reader io.Reader) (*SmBiosInfo, error) {
	info := &SmBiosInfo{
		BaseBoardInfo: BaseBoardInfo{
			Vendor: "IBM",
		},
		SysInfo: SysInfo{
			Vendor: "IBM",
			Family: "IBM Power Systems",
		},
	}

	value := func(line, key string) (string, bool) {
		if !strings.Contains(line, key) {
			return "", false
		}
		_, v, ok := strings.Cut(line, ":")
		return strings.TrimSpace(v), ok
	}

	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()

		if v, ok := value(line, "System Model"); ok {
			info.BaseBoardInfo.Model = v
			info.SysInfo.Model = v
		}
		if v, ok := value(line, "Machine Serial Number"); ok {
			info.BaseBoardInfo.SerialNumber = v
			info.SysInfo.SerialNumber = v
		}
		if v, ok := value(line, "Firmware Version"); ok {
			info.BaseBoardInfo.Version = v
			info.SysInfo.Version = v
		}
		if v, ok := value(line, "LPAR Info"); ok {
			info.SharedSerial = isLparNumber(v)
		}
	}
	if err := scanner.Err(); err != nil {
		return info, err
	}
	return info, nil
}

// isLparNumber reads the "LPAR Info" value: the partition number and name
// inside a logical partition ("41 p1256-pvm1"), "-1 NULL" on a server that is
// not partitioned.
func isLparNumber(lparInfo string) bool {
	fields := strings.Fields(lparInfo)
	if len(fields) == 0 {
		return false
	}
	n, err := strconv.Atoi(fields[0])
	return err == nil && n >= 1
}
