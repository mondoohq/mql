// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/authorizedkeys"
	"go.mondoo.com/mql/types"
	"golang.org/x/crypto/ssh"
)

func (x *mqlAuthorizedkeysEntry) id() (string, error) {
	file := x.File.Data
	if file == nil {
		return "", errors.New("cannot determine authorized keys ID (missing file)")
	}

	path := file.Path.Data
	if path == "" {
		return "", errors.New("cannot determine authorized keys ID (missing file path)")
	}

	return path + ":" + strconv.FormatInt(x.Line.Data, 10), nil
}

func initAuthorizedkeys(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// users may supply only the file or the path. Until we deprecate path in this
	// resource, we have to make sure it gets filled; if we receive a file,
	// set it from the file (for consistency)
	if v, ok := args["file"]; ok {
		file, ok := v.Value.(*mqlFile)
		if !ok {
			return nil, nil, errors.New("wrong type for 'file' in authorizedkeys initialization, it must be a file")
		}

		args["path"] = llx.StringData(file.Path.Data)
	}

	if path, ok := args["path"]; ok {
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": path,
		})
		if err != nil {
			return nil, nil, err
		}

		args["file"] = llx.ResourceData(f, "file")
	}

	return args, nil, nil
}

type mqlAuthorizedkeysInternal struct {
	lock     sync.Mutex
	parsed   bool
	result   authorizedkeys.Result
	parseErr error
}

// parse reads the file's content once for list and unreadableLines.
func (x *mqlAuthorizedkeys) parse(content string) (authorizedkeys.Result, error) {
	x.lock.Lock()
	defer x.lock.Unlock()
	if !x.parsed {
		x.result, x.parseErr = authorizedkeys.Parse(strings.NewReader(content))
		x.parsed = true
	}
	return x.result, x.parseErr
}

func (x *mqlAuthorizedkeys) id() (string, error) {
	file := x.File.Data
	if file == nil {
		return "", errors.New("cannot determine authorized keys ID (missing file)")
	}

	path := file.Path.Data
	if path == "" {
		return "", errors.New("cannot determine authorized keys ID (missing file path)")
	}

	return "authorizedkeys:" + path, nil
}

func (a *mqlAuthorizedkeys) content(file *mqlFile) (string, error) {
	if !file.GetExists().Data {
		return "", file.Exists.Error
	}

	content := file.GetContent()
	return content.Data, content.Error
}

func (x *mqlAuthorizedkeys) list(file *mqlFile, content string) ([]any, error) {
	res := []any{}

	if !file.GetExists().Data {
		return res, file.Exists.Error
	}

	parsed, err := x.parse(content)
	if err != nil {
		return nil, err
	}

	for i := range parsed.Entries {
		entry := parsed.Entries[i]

		ae, err := CreateResource(x.MqlRuntime, "authorizedkeys.entry", map[string]*llx.RawData{
			"line":    llx.IntData(entry.Line),
			"type":    llx.StringData(entry.Type),
			"key":     llx.StringData(entry.Base64Key()),
			"label":   llx.StringData(entry.Label),
			"options": llx.ArrayData(llx.TArr2Raw[string](entry.Options), types.String),
			"file":    llx.ResourceData(file, "file"),
			"bits":    sshKeyBitsData(entry.Bits()),
		})
		if err != nil {
			return nil, err
		}

		res = append(res, ae.(*mqlAuthorizedkeysEntry))
	}

	return res, nil
}

func (x *mqlAuthorizedkeys) unreadableLines(file *mqlFile, content string) (int64, error) {
	if !file.GetExists().Data {
		return 0, file.Exists.Error
	}

	parsed, err := x.parse(content)
	if err != nil {
		return 0, err
	}
	return int64(parsed.Unreadable), nil
}

// fingerprint is the SSH fingerprint of the entry's key, in the encoding of
// privatekey.fingerprint. A certificate reads as the key it certifies.
func (x *mqlAuthorizedkeysEntry) fingerprint() (string, error) {
	malformed := func() error {
		path := ""
		if file := x.File.Data; file != nil {
			path = file.Path.Data
		}
		return llx.MalformedData(fmt.Errorf("authorized key on line %d of %s does not decode", x.Line.Data, path))
	}

	blob, err := base64.StdEncoding.DecodeString(x.Key.Data)
	if err != nil {
		return "", malformed()
	}
	// sshd refuses a line whose key is of another type than the line names
	var hdr struct {
		Type string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &hdr); err != nil || hdr.Type != x.Type.Data {
		return "", malformed()
	}
	fp, err := publicKeyBlobFingerprint(blob)
	if errors.Is(err, errCertifiedKeyNotRead) {
		return "", llx.NotApplicable(fmt.Errorf("authorized key on line %d: %w (%s)", x.Line.Data, err, x.Type.Data))
	}
	if err != nil {
		return "", malformed()
	}
	return fp, nil
}
