// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plist

import (
	"bytes"
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	howett "howett.net/plist"
)

func TestDecodePlist(t *testing.T) {
	data := "YnBsaXN0MDDaAQIDBAUGBwgJCgsMDQ4XGBgaGxhcR3Vlc3RFbmFibGVkXxAZT3B0aW1pemVyTGFzdFJ1bkZvclN5c3RlbVxsYXN0VXNlck5hbWVbQWNjb3VudEluZm9fEBhPcHRpbWl6ZXJMYXN0UnVuRm9yQnVpbGRfEBpVc2VWb2ljZU92ZXJMZWdhY3lNaWdyYXRlZF8QE0Rpc2FibGVGREVBdXRvTG9naW5YbGFzdFVzZXJfEA9Mb2dpbndpbmRvd1RleHRcU0hPV0ZVTExOQU1FCBILBQEAXWFkbWluaXN0cmF0b3LTDxAREhMVXE1heGltdW1Vc2Vyc1lPbkNvbnNvbGVbRmlyc3RMb2dpbnMQAdEUEl1hZG1pbmlzdHJhdG9y0RYSXWFkbWluaXN0cmF0b3ISAoYKAAkJWGxvZ2dlZEluWmxvZ2luIHRleHQJAAgAHQAqAEYAUwBfAHoAlwCtALYAyADVANYA2wDpAPAA/QEHARMBFQEYASYBKQE3ATwBPQE+AUcBUgAAAAAAAAIBAAAAAAAAAB0AAAAAAAAAAAAAAAAAAAFT"

	decodedData, err := base64.StdEncoding.DecodeString(data)
	require.NoError(t, err)

	t.Run("roundtrip conversion", func(t *testing.T) {
		plistData, err := Decode(bytes.NewReader(decodedData))
		require.NoError(t, err)
		assert.NotNil(t, plistData)
		assert.Equal(t, "login text", plistData["LoginwindowText"])

		// convert binary to xml and parse again
		plistXmlData, err := ToXml(bytes.NewReader(decodedData))
		require.NoError(t, err)
		assert.NotNil(t, plistXmlData)

		plistData, err = Decode(bytes.NewReader(decodedData))
		require.NoError(t, err)
		assert.NotNil(t, plistData)
		assert.Equal(t, "login text", plistData["LoginwindowText"])
	})

	t.Run("test get value", func(t *testing.T) {
		plistData, err := Decode(bytes.NewReader(decodedData))
		require.NoError(t, err)

		str, ok := plistData.GetString("LoginwindowText")
		assert.True(t, ok, "expected to pass")
		assert.Equal(t, "login text", str)

		// is a number, so this returns false
		str, ok = plistData.GetString("AccountInfo", "MaximumUsers")
		assert.False(t, ok, "expected to fail")
		assert.Equal(t, "", str)

		number, ok := plistData.GetNumber("AccountInfo", "MaximumUsers")
		assert.True(t, ok, "expected to pass")
		assert.Equal(t, float64(1), number)
	})

	t.Run("test List", func(t *testing.T) {
		decodedData, err := os.ReadFile("testdata/list.xml")
		require.NoError(t, err)

		plistData, err := Decode(bytes.NewReader(decodedData))
		require.NoError(t, err)

		items, ok := plistData.GetList("_computerlevel")
		assert.True(t, ok)
		assert.Equal(t, 1, len(items))
	})

}

func xmlPlist(body string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
` + body + `
</dict>
</plist>`
}

func TestDecodeDates(t *testing.T) {
	t.Run("xml date beyond year 9999 is kept as its text", func(t *testing.T) {
		// Measured: `defaults export com.mondoo.test185 -` on macOS 27.2.1
		// (26B131), 2026-12-04, for a date stored as CFAbsoluteTime 1e17.
		// macOS clamps the year to 2147483647 when it writes XML.
		data := xmlPlist(`	<key>FarFuture</key>
	<date>2147483647-09-07T09:46:40Z</date>
	<key>Name</key>
	<string>test</string>
	<key>Normal</key>
	<date>2024-05-01T12:30:00Z</date>`)

		res, err := Decode(bytes.NewReader([]byte(data)))
		require.NoError(t, err)
		assert.Equal(t, "2147483647-09-07T09:46:40Z", res["FarFuture"])
		assert.Equal(t, "2024-05-01T12:30:00Z", res["Normal"])
		assert.Equal(t, "test", res["Name"])
	})

	t.Run("xml date with a negative year is kept as its text", func(t *testing.T) {
		// Synthetic: a negative year; macOS 27.2.1 wrapped -1e17 to a
		// positive year instead of writing one.
		data := xmlPlist(`	<key>Old</key>
	<array>
		<date>-0044-03-15T12:00:00Z</date>
		<date>0001-01-01T00:00:00Z</date>
	</array>`)

		res, err := Decode(bytes.NewReader([]byte(data)))
		require.NoError(t, err)
		assert.Equal(t, []any{"-0044-03-15T12:00:00Z", "0001-01-01T00:00:00Z"}, res["Old"])
	})

	t.Run("binary date beyond year 9999 becomes its text", func(t *testing.T) {
		// Measured: ~/Library/Preferences/com.mondoo.test185.plist as cfprefsd
		// wrote it on macOS 27.2.1 (26B131), 2026-12-04. FarFuture holds
		// CFAbsoluteTime 1e17, which the binary format stores without the
		// clamping macOS applies to XML. The expected year was computed with
		// Python integer arithmetic over 400-year Gregorian cycles.
		bin, err := base64.StdEncoding.DecodeString("YnBsaXN0MDDTAQIDBAUGVk5vcm1hbFROYW1lWUZhckZ1dHVyZTNBxfE2pAAAAFR0ZXN0M0N2NFeF2KAACA8WGyUuMwAAAAAAAAEBAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAA8")
		require.NoError(t, err)

		res, err := Decode(bytes.NewReader(bin))
		require.NoError(t, err)
		assert.Equal(t, "3168875851-09-07T09:46:40Z", res["FarFuture"])
		assert.Equal(t, "2024-05-01T12:30:00Z", res["Normal"])
		assert.Equal(t, "test", res["Name"])
	})
}

func TestKeepUnparsableDates(t *testing.T) {
	t.Run("rewrites only dates that do not parse", func(t *testing.T) {
		// Synthetic: one parseable and one unparseable date side by side.
		in := `<date>2021-07-28T08:59:02Z</date><date>2147483647-07-28T00:00:00Z</date>`
		assert.Equal(t,
			`<date>2021-07-28T08:59:02Z</date><string>2147483647-07-28T00:00:00Z</string>`,
			string(KeepUnparsableDates([]byte(in))))
	})

	t.Run("leaves binary property lists alone", func(t *testing.T) {
		// Synthetic: a binary plist whose string bytes happen to look like XML.
		in := []byte("bplist00<date>2147483647-07-28T00:00:00Z</date>")
		assert.Equal(t, in, KeepUnparsableDates(in))
	})
}

// An Apple-shipped plist (com.apple.familycircled.plist on macOS 27) with
// unquoted attribute values in its prolog. plutil and launchd accept it.
const unquotedPrologPlist = `<?xml version=1.0 encoding=UTF-8?>
<!DOCTYPE plist PUBLIC -//Apple//DTD PLIST 1.0//EN http://www.apple.com/DTDs/PropertyList-1.0.dtd>
<plist version=1.0>
<dict>
	<key>Label</key>
	<string>com.example.agent</string>
	<key>RunAtLoad</key>
	<true/>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/libexec/example</string>
	</array>
</dict>
</plist>`

func TestDecodeUnquotedXMLProlog(t *testing.T) {
	for name, input := range map[string]string{
		"plain":           unquotedPrologPlist,
		"byte order mark": "\xEF\xBB\xBF" + unquotedPrologPlist,
		"leading space":   "\n  " + unquotedPrologPlist,
	} {
		t.Run(name, func(t *testing.T) {
			data, err := Decode(strings.NewReader(input))
			require.NoError(t, err)
			assert.Equal(t, "com.example.agent", data["Label"])
			assert.Equal(t, true, data["RunAtLoad"])
			assert.Equal(t, []any{"/usr/libexec/example"}, data["ProgramArguments"])
		})
	}

	t.Run("unmarshal", func(t *testing.T) {
		var v struct {
			Label string `plist:"Label"`
		}
		format, err := Unmarshal([]byte(unquotedPrologPlist), &v)
		require.NoError(t, err)
		assert.Equal(t, howett.XMLFormat, format)
		assert.Equal(t, "com.example.agent", v.Label)
	})
}

func TestQuoteXMLPrologAttributes(t *testing.T) {
	t.Run("quotes the declaration and plist tag only", func(t *testing.T) {
		got := string(QuoteXMLPrologAttributes([]byte(unquotedPrologPlist)))
		assert.True(t, strings.HasPrefix(got, `<?xml version="1.0" encoding="UTF-8"?>`))
		assert.Contains(t, got, "\n"+`<plist version="1.0">`+"\n")
		assert.Contains(t, got, `<string>/usr/libexec/example</string>`)
	})

	t.Run("a self-closing plist tag keeps its slash", func(t *testing.T) {
		got := string(QuoteXMLPrologAttributes([]byte(`<?xml version=1.0?><plist version=1.0/>`)))
		assert.Equal(t, `<?xml version="1.0"?><plist version="1.0"/>`, got)
	})

	unchanged := map[string][]byte{
		"quoted xml":   []byte(xmlPlist(`<key>a</key><string>x=y</string>`)),
		"openstep":     []byte(`{ Label = "com.example.agent"; }`),
		"binary":       []byte("bplist00\xd1\x01\x02Ua=b"),
		"no plist tag": []byte(`<?xml version=1.0?><foo/>`),
	}
	for name, in := range unchanged {
		t.Run(name+" is returned unchanged", func(t *testing.T) {
			out := QuoteXMLPrologAttributes(in)
			assert.Equal(t, in, out)
			if len(in) > 0 {
				assert.Same(t, &in[0], &out[0])
			}
		})
	}
}

func TestDecodeFormatsStillWork(t *testing.T) {
	t.Run("xml", func(t *testing.T) {
		data, err := Decode(strings.NewReader(xmlPlist(`<key>Label</key><string>x</string>`)))
		require.NoError(t, err)
		assert.Equal(t, "x", data["Label"])
	})
	t.Run("openstep", func(t *testing.T) {
		data, err := Decode(strings.NewReader(`{ Label = "x"; Count = 3; }`))
		require.NoError(t, err)
		assert.Equal(t, "x", data["Label"])
	})
	t.Run("binary", func(t *testing.T) {
		out := &bytes.Buffer{}
		require.NoError(t, howett.NewBinaryEncoder(out).Encode(map[string]any{"Label": "x"}))
		data, err := Decode(bytes.NewReader(out.Bytes()))
		require.NoError(t, err)
		assert.Equal(t, "x", data["Label"])
	})
}
