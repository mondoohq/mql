// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package powershell

import (
	"bytes"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

// OEMCodePageScript prints the target's OEM code page (437 on en-US, 850 on
// most Western European systems, 932 on ja-JP). Console programs such as
// w32tm write their output in it even when PowerShell itself writes UTF-8.
const OEMCodePageScript = "(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage' -Name OEMCP).OEMCP"

var codePages = map[int]encoding.Encoding{
	437:  charmap.CodePage437,
	850:  charmap.CodePage850,
	852:  charmap.CodePage852,
	855:  charmap.CodePage855,
	858:  charmap.CodePage858,
	860:  charmap.CodePage860,
	862:  charmap.CodePage862,
	863:  charmap.CodePage863,
	865:  charmap.CodePage865,
	866:  charmap.CodePage866,
	874:  charmap.Windows874,
	932:  japanese.ShiftJIS,
	936:  simplifiedchinese.GBK,
	949:  korean.EUCKR,
	950:  traditionalchinese.Big5,
	1250: charmap.Windows1250,
	1251: charmap.Windows1251,
	1252: charmap.Windows1252,
	1253: charmap.Windows1253,
	1254: charmap.Windows1254,
	1255: charmap.Windows1255,
	1256: charmap.Windows1256,
	1257: charmap.Windows1257,
	1258: charmap.Windows1258,
}

// CodePageEncoding returns the encoding of a Windows code page, or nil when
// the code page is unknown.
func CodePageEncoding(codePage int) encoding.Encoding {
	return codePages[codePage]
}

// DecodeLegacyOutput decodes Windows command output that is not valid UTF-8.
// Such output is often mixed: PowerShell writes its own strings as UTF-8 while
// a console program run by the same script writes the OEM code page. Each line
// that is valid UTF-8 is therefore kept as it is, and only the other lines are
// decoded with the code page. An unknown code page decodes as windows-1252.
func DecodeLegacyOutput(b []byte, codePage int) string {
	enc := CodePageEncoding(codePage)
	if enc == nil {
		enc = charmap.Windows1252
	}
	dec := enc.NewDecoder()

	var out bytes.Buffer
	out.Grow(len(b))
	for len(b) > 0 {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line = b[:i+1]
		}
		b = b[len(line):]

		if utf8.Valid(line) {
			out.Write(line)
			continue
		}
		decoded, err := dec.Bytes(line)
		if err != nil {
			out.Write(bytes.ToValidUTF8(line, []byte("�")))
			continue
		}
		out.Write(decoded)
	}
	return out.String()
}
