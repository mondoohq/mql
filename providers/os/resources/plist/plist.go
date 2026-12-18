// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plist

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"time"

	"howett.net/plist"
)

var xmlDate = regexp.MustCompile(`<date>([^<]*)</date>`)

// KeepUnparsableDates rewrites each XML <date> whose value Go's time package
// cannot parse into a <string> holding the same text. macOS writes dates far
// outside year 0 to 9999, such as 2147483647-09-07T09:46:40Z, and the XML
// decoder otherwise rejects the whole property list over that one value.
// Binary property lists are returned unchanged.
func KeepUnparsableDates(data []byte) []byte {
	if bytes.HasPrefix(data, []byte("bplist")) || !bytes.Contains(data, []byte("<date>")) {
		return data
	}
	return xmlDate.ReplaceAllFunc(data, func(m []byte) []byte {
		value := xmlDate.FindSubmatch(m)[1]
		if _, err := time.ParseInLocation(time.RFC3339, string(value), time.UTC); err == nil {
			return m
		}
		out := make([]byte, 0, len(value)+len("<string></string>"))
		out = append(out, "<string>"...)
		out = append(out, value...)
		return append(out, "</string>"...)
	})
}

var (
	// The regexp package matches UTF-8, so \x{FEFF} is the three-byte BOM
	// EF BB BF.
	xmlPrologStart = regexp.MustCompile(`\A(?:\x{FEFF})?\s*<\?xml\b`)
	plistStartTag  = regexp.MustCompile(`<plist\b[^>]*>`)
	// An unquoted value ends at whitespace or at a character that cannot be
	// part of one, so `<plist version=1.0/>` keeps its slash outside.
	unquotedAttr = regexp.MustCompile(`(\s[A-Za-z_:][\w.:-]*)=([^\s"'?<>&/=]+)`)
)

// QuoteXMLPrologAttributes quotes unquoted attribute values in the XML
// declaration and the <plist> start tag. macOS ships plists such as
// com.apple.familycircled.plist with `<?xml version=1.0 encoding=UTF-8?>` and
// `<plist version=1.0>`, which launchd and plutil accept but Go's strict XML
// tokenizer rejects; the plist library then falls back to the OpenStep parser
// and reports a misleading error. Input that needs no change is returned as is.
func QuoteXMLPrologAttributes(data []byte) []byte {
	if !xmlPrologStart.Match(data) {
		return data
	}
	loc := plistStartTag.FindIndex(data)
	if loc == nil || !unquotedAttr.Match(data[:loc[1]]) {
		return data
	}
	prolog := unquotedAttr.ReplaceAll(data[:loc[1]], []byte(`$1="$2"`))
	out := make([]byte, 0, len(prolog)+len(data)-loc[1])
	out = append(out, prolog...)
	return append(out, data[loc[1]:]...)
}

// normalize applies every rewrite the decoder needs before parsing.
func normalize(data []byte) []byte {
	return KeepUnparsableDates(QuoteXMLPrologAttributes(data))
}

// NewDecoder returns a property list decoder for r that keeps dates the
// XML decoder cannot parse as strings (see KeepUnparsableDates) and accepts
// unquoted prolog attributes (see QuoteXMLPrologAttributes).
func NewDecoder(r io.Reader) (*plist.Decoder, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return plist.NewDecoder(bytes.NewReader(normalize(data))), nil
}

// Unmarshal parses a property list into v like howett.net/plist's Unmarshal,
// after the same normalization as NewDecoder. It returns the detected format.
func Unmarshal(data []byte, v any) (int, error) {
	return plist.Unmarshal(normalize(data), v)
}

// StringifyWideDates replaces each date outside year 0 to 9999 with its
// RFC 3339 text, since JSON cannot encode such a time. Dates inside that
// range stay times and reach the dict as the same RFC 3339 text through JSON.
func StringifyWideDates(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			t[k] = StringifyWideDates(e)
		}
		return t
	case []any:
		for i, e := range t {
			t[i] = StringifyWideDates(e)
		}
		return t
	case time.Time:
		if y := t.Year(); y < 0 || y > 9999 {
			return t.Format(time.RFC3339Nano)
		}
		return t
	default:
		return v
	}
}

func ToXml(r io.ReadSeeker) ([]byte, error) {
	// convert file format to xml
	var val any
	dec, err := NewDecoder(r)
	if err != nil {
		return nil, err
	}
	err = dec.Decode(&val)
	if err != nil {
		return nil, err
	}

	out := &bytes.Buffer{}
	enc := plist.NewEncoderForFormat(out, plist.XMLFormat)
	err = enc.Encode(val)
	return out.Bytes(), err
}

type Data map[string]any

func Decode(r io.ReadSeeker) (Data, error) {
	var data map[string]any
	decoder, err := NewDecoder(r)
	if err != nil {
		return nil, err
	}
	err = decoder.Decode(&data)
	if err != nil {
		return nil, err
	}
	StringifyWideDates(data)

	// NOTE: we need to do the extra conversion here to make sure we use supported
	// values by our dict structure: string, float64, int64
	// plist also uses uint64 heavily which we do not support
	// TODO: we really do not want to use the poor-man's json conversion version
	jsondata, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}

	var dataJson Data
	err = json.Unmarshal(jsondata, &dataJson)
	if err != nil {
		return nil, err
	}

	return dataJson, nil
}

func (d Data) GetPlistData(path ...string) Data {
	val := d
	ok := false
	for i := range path {
		if val == nil {
			return nil
		}
		val, ok = val[path[i]].(map[string]any)
		if !ok {
			return nil
		}
	}
	return val
}

func (d Data) getEntry(path ...string) any {
	val := d
	ok := false
	for i := 0; i < len(path)-1; i++ {
		if val == nil {
			return nil
		}
		val, ok = val[path[i]].(map[string]any)
		if !ok {
			return nil
		}
	}
	key := path[len(path)-1]
	return val[key]
}

func (d Data) GetString(path ...string) (string, bool) {
	entry := d.getEntry(path...)
	str, converted := entry.(string)
	return str, converted
}

func (d Data) GetNumber(path ...string) (float64, bool) {
	entry := d.getEntry(path...)
	val, converted := entry.(float64)
	return val, converted
}

func (d Data) GetList(path ...string) ([]any, bool) {
	val := d
	for i := 0; i < len(path)-1; i++ {
		if val == nil {
			return nil, false
		}
		val = val[path[i]].(map[string]any)
	}
	key := path[len(path)-1]

	res, converted := val[key].([]any)
	return res, converted
}
