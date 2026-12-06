// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

type mqlPowershellInternal struct {
	lock       sync.Mutex
	executed   bool
	executeErr error
}

// TODO: consider sharing more code with command resource
func (c *mqlPowershell) id() (string, error) {
	return c.Script.Data, nil
}

func (c *mqlPowershell) execute() error {
	c.lock.Lock()
	defer c.lock.Unlock()

	if c.executed {
		return c.executeErr
	}
	c.executed = true

	conn := c.MqlRuntime.Connection.(shared.Connection)
	cmd := c.Script.Data

	// encode the powershell command
	encodedCmd := powershell.Encode(cmd)
	x, err := conn.RunCommand(encodedCmd)
	c.executeErr = err
	if err != nil {
		c.Exitcode = plugin.TValue[int64]{Error: err, State: plugin.StateIsSet}
		c.Stdout = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
		c.Stderr = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
		return err
	}

	c.Exitcode = plugin.TValue[int64]{Data: int64(x.ExitStatus), State: plugin.StateIsSet}

	stdout, err := io.ReadAll(x.Stdout)
	if err != nil {
		c.Stdout = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
	} else {
		out, err := convertToUtf8Encoding(stdout, c.oemCodePage)
		c.Stdout = plugin.TValue[string]{Data: out, Error: err, State: plugin.StateIsSet}
	}

	stderr, err := io.ReadAll(x.Stderr)
	if err != nil {
		c.Stdout = plugin.TValue[string]{Error: err, State: plugin.StateIsSet}
	} else {
		serr, err := convertToUtf8Encoding(stderr, c.oemCodePage)
		c.Stderr = plugin.TValue[string]{Data: string(serr), Error: err, State: plugin.StateIsSet}
	}

	return nil
}

// convertToUtf8Encoding turns PowerShell output into a Go string. mql has
// PowerShell write UTF-8 (see powershell.UTF8Output), so valid UTF-8 is
// returned as is, without a leading byte order mark. Output with a UTF-16 byte
// order mark is decoded as UTF-16. Anything else that is not valid UTF-8
// comes from a console program writing the OEM code page, which oemCodePage
// returns; it is only called for such output.
//
// The whole buffer has to be checked: sniffing a prefix (charset detection
// reads 1024 bytes and picks windows-1252 when they are plain ASCII) garbles
// every non-ASCII character further down.
func convertToUtf8Encoding(out []byte, oemCodePage func() int) (string, error) {
	if utf8.Valid(out) {
		return string(bytes.TrimPrefix(out, utf8BOM)), nil
	}
	if bytes.HasPrefix(out, utf16LEBOM) || bytes.HasPrefix(out, utf16BEBOM) {
		dec := unicode.BOMOverride(unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewDecoder())
		r := transform.NewReader(bytes.NewReader(out), dec)
		utf8out, err := io.ReadAll(r)
		if err != nil {
			return "", err
		}
		return string(utf8out), nil
	}
	codePage := oemCodePage()
	log.Trace().Int("codepage", codePage).Msg("powershell output is not UTF-8, decoding with the OEM code page")
	return powershell.DecodeLegacyOutput(out, codePage), nil
}

var (
	utf8BOM    = []byte{0xEF, 0xBB, 0xBF}
	utf16LEBOM = []byte{0xFF, 0xFE}
	utf16BEBOM = []byte{0xFE, 0xFF}
)

// oemCodePage returns the target's OEM code page, or 0 when it can't be read.
// The lookup is a powershell resource of its own, so the runtime's resource
// cache runs it at most once per connection.
func (c *mqlPowershell) oemCodePage() int {
	if c.Script.Data == powershell.OEMCodePageScript {
		return 0
	}
	o, err := CreateResource(c.MqlRuntime, "powershell", map[string]*llx.RawData{
		"script": llx.StringData(powershell.OEMCodePageScript),
	})
	if err != nil {
		log.Debug().Err(err).Msg("could not read the OEM code page")
		return 0
	}
	out := o.(*mqlPowershell).GetStdout()
	if out.Error != nil {
		log.Debug().Err(out.Error).Msg("could not read the OEM code page")
		return 0
	}
	cp, err := strconv.Atoi(strings.TrimSpace(out.Data))
	if err != nil {
		log.Debug().Str("output", out.Data).Msg("could not parse the OEM code page")
		return 0
	}
	return cp
}

func (c *mqlPowershell) stdout() (string, error) {
	return "", c.execute()
}

func (c *mqlPowershell) stderr() (string, error) {
	return "", c.execute()
}

func (c *mqlPowershell) exitcode() (int64, error) {
	return 0, c.execute()
}
