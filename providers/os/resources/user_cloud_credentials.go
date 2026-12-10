// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io"
	"path"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/cloudcreds"
	"go.mondoo.com/mql/types"
)

// maxCloudCredentialFileSize bounds each credential file that is read. The
// files these CLIs write are a few KB; a kubeconfig with hundreds of
// contexts stays well under this.
const maxCloudCredentialFileSize = 1 << 20

// Paths of the credential files, relative to the home directory.
const (
	awsCredentialsFile      = ".aws/credentials"
	awsConfigFile           = ".aws/config"
	awsSSOCacheDir          = ".aws/sso/cache"
	gcloudConfigDir         = ".config/gcloud"
	gcloudConfigDirWindows  = "AppData/Roaming/gcloud"
	gcloudADCName           = "application_default_credentials.json"
	gcloudLegacyDir         = "legacy_credentials"
	gcloudLegacyADCName     = "adc.json"
	azureProfileFile        = ".azure/azureProfile.json"
	azureMSALCacheFile      = ".azure/msal_token_cache.json"
	azureMSALEncrypted      = ".azure/msal_token_cache.bin"
	azureServicePrincipals  = ".azure/service_principal_entries.json"
	azureServicePrincipalsE = ".azure/service_principal_entries.bin"
	kubeconfigFile          = ".kube/config"
	dockerConfigFile        = ".docker/config.json"
)

// credentialFile is the outcome of reading one credential file.
type credentialFile struct {
	path      string
	data      []byte
	exists    bool
	malformed error
}

// readCredentialFile reads p with the size bound. An absent file has exists
// false. A file that cannot be read is a forbidden error. A file that is not
// a regular file or is too large exists, with malformed set and no data.
func readCredentialFile(fs afero.Fs, p string) (credentialFile, error) {
	res := credentialFile{path: p}
	st, err := fs.Stat(p)
	if err != nil {
		if isAbsentPath(err) {
			return res, nil
		}
		return res, classifyFsError(err)
	}
	res.exists = true
	if !isRegularTarget(st) {
		res.malformed = errors.New("not a regular file")
		return res, nil
	}
	if st.Size() > maxCloudCredentialFileSize {
		res.malformed = fmt.Errorf("larger than %d bytes", maxCloudCredentialFileSize)
		return res, nil
	}

	f, err := fs.Open(p)
	if err != nil {
		if isAbsentPath(err) {
			return credentialFile{path: p}, nil
		}
		return res, classifyFsError(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCloudCredentialFileSize+1))
	if err != nil {
		return res, classifyFsError(err)
	}
	if len(data) > maxCloudCredentialFileSize {
		res.malformed = fmt.Errorf("larger than %d bytes", maxCloudCredentialFileSize)
		return res, nil
	}
	res.data = data
	return res, nil
}

func (u *mqlUser) cloudCredentials() ([]any, error) {
	if u.Home.Error != nil {
		return nil, u.Home.Error
	}
	home := u.Home.Data
	if home == "" {
		// no home directory. Every other value is looked at: `/` is the
		// home of root on AIX and of the user of many containers.
		return []any{}, nil
	}

	conn := u.MqlRuntime.Connection.(shared.Connection)
	fs := conn.FileSystem()
	b := cloudCredentialBuilder{user: u, list: []any{}}

	// AWS shared credentials and config, merged by profile
	credsPath := path.Join(home, awsCredentialsFile)
	confPath := path.Join(home, awsConfigFile)
	var awsParsed [2]*cloudcreds.AWSSharedFile
	for i, p := range []string{credsPath, confPath} {
		cf, err := readCredentialFile(fs, p)
		if err != nil {
			return nil, err
		}
		if !cf.exists {
			continue
		}
		if cf.malformed == nil {
			awsParsed[i], cf.malformed = cloudcreds.ParseAWSSharedFile(cf.data, i == 1)
		}
		if cf.malformed != nil {
			if err := b.addMalformed(cloudcreds.KindAWSShared, p, cf.malformed); err != nil {
				return nil, err
			}
		}
	}
	if awsParsed[0] != nil || awsParsed[1] != nil {
		for _, e := range cloudcreds.ParseAWSShared(credsPath, awsParsed[0], confPath, awsParsed[1]) {
			if err := b.add(e, e.File); err != nil {
				return nil, err
			}
		}
	}

	// AWS SSO token cache
	ssoFiles, err := globDir(fs, path.Join(home, awsSSOCacheDir), "*.json", false)
	if err != nil {
		return nil, err
	}
	for _, p := range ssoFiles {
		err := b.addFile(fs, cloudcreds.KindAWSSSOCache, p, func(data []byte) ([]cloudcreds.Entry, error) {
			e, err := cloudcreds.ParseAWSSSOCache(data)
			if e == nil || err != nil {
				return nil, err
			}
			return []cloudcreds.Entry{*e}, nil
		})
		if err != nil {
			return nil, err
		}
	}

	// gcloud application default credentials, and the copy gcloud keeps per
	// signed-in account
	gcloudDir := path.Join(home, gcloudConfigDir)
	if pf := conn.Asset().GetPlatform(); pf != nil && pf.IsFamily("windows") {
		gcloudDir = path.Join(home, gcloudConfigDirWindows)
	}
	parseADC := func(name string) func(data []byte) ([]cloudcreds.Entry, error) {
		return func(data []byte) ([]cloudcreds.Entry, error) {
			e, err := cloudcreds.ParseGcloudADC(data)
			if e == nil || err != nil {
				return nil, err
			}
			e.Name = cloudcreds.Identifier(name)
			return []cloudcreds.Entry{*e}, nil
		}
	}
	if err := b.addFile(fs, cloudcreds.KindGcloudADC, path.Join(gcloudDir, gcloudADCName), parseADC("")); err != nil {
		return nil, err
	}
	legacyDirs, err := globDir(fs, path.Join(gcloudDir, gcloudLegacyDir), "*", true)
	if err != nil {
		return nil, err
	}
	for _, dir := range legacyDirs {
		if err := b.addFile(fs, cloudcreds.KindGcloudADC, path.Join(dir, gcloudLegacyADCName), parseADC(path.Base(dir))); err != nil {
			return nil, err
		}
	}

	if err := b.addAzure(fs, home); err != nil {
		return nil, err
	}

	if err := b.addFile(fs, cloudcreds.KindKubeconfig, path.Join(home, kubeconfigFile), cloudcreds.ParseKubeconfig); err != nil {
		return nil, err
	}
	if err := b.addFile(fs, cloudcreds.KindDockerConfig, path.Join(home, dockerConfigFile), cloudcreds.ParseDockerConfig); err != nil {
		return nil, err
	}

	return b.list, nil
}

// cloudCredentialBuilder creates the user.cloudCredential resources of one
// user, in the order the files are read.
type cloudCredentialBuilder struct {
	user *mqlUser
	list []any
}

func cloudCredentialID(kind, filePath, key string) string {
	return "user.cloudCredential/" + kind + "/" + filePath + "/" + key
}

func (b *cloudCredentialBuilder) fileResource(p string) (*llx.RawData, error) {
	f, err := NewResource(b.user.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(p),
	})
	if err != nil {
		return nil, err
	}
	return llx.ResourceData(f, "file"), nil
}

func (b *cloudCredentialBuilder) create(args map[string]*llx.RawData) error {
	r, err := CreateResource(b.user.MqlRuntime, "user.cloudCredential", args)
	if err != nil {
		return err
	}
	b.list = append(b.list, r)
	return nil
}

// stringOrNull is the value of a field a file may not state: null for "".
func stringOrNull(v string) *llx.RawData {
	if v == "" {
		return &llx.RawData{Type: types.String}
	}
	return llx.StringData(v)
}

// add creates the resource for one parsed entry.
func (b *cloudCredentialBuilder) add(e cloudcreds.Entry, filePath string) error {
	file, err := b.fileResource(filePath)
	if err != nil {
		return err
	}
	expires := &llx.RawData{Type: types.Time}
	if e.ExpiresAt != nil {
		t := *e.ExpiresAt
		expires = llx.TimeDataPtr(&t)
	}
	hasSecret := llx.BoolData(e.HasSecret)
	if e.HasSecretErr != nil {
		hasSecret = &llx.RawData{Type: types.Bool, Error: e.HasSecretErr}
	}
	return b.create(map[string]*llx.RawData{
		"__id":      llx.StringData(cloudCredentialID(e.Kind, filePath, e.Key)),
		"kind":      llx.StringData(e.Kind),
		"file":      file,
		"name":      stringOrNull(e.Name),
		"keyId":     stringOrNull(e.KeyID),
		"principal": stringOrNull(e.Principal),
		"account":   stringOrNull(e.Account),
		"tenant":    stringOrNull(e.Tenant),
		"roleArn":   stringOrNull(e.RoleArn),
		"server":    stringOrNull(e.Server),
		"hasSecret": hasSecret,
		"expiresAt": expires,
	})
}

// addMalformed creates the entry for a file that is too large or does not
// parse: kind and file are set, every other field is the malformed-data
// error. It returns that error.
func (b *cloudCredentialBuilder) addMalformed(kind, filePath string, cause error) error {
	_, err := b.malformed(kind, filePath, cause)
	return err
}

func (b *cloudCredentialBuilder) malformed(kind, filePath string, cause error) (error, error) {
	file, err := b.fileResource(filePath)
	if err != nil {
		return nil, err
	}
	merr := llx.MalformedData(fmt.Errorf("%s: %w", filePath, cause))
	return merr, b.create(map[string]*llx.RawData{
		"__id":      llx.StringData(cloudCredentialID(kind, filePath, "")),
		"kind":      llx.StringData(kind),
		"file":      file,
		"name":      {Type: types.String, Error: merr},
		"keyId":     {Type: types.String, Error: merr},
		"principal": {Type: types.String, Error: merr},
		"account":   {Type: types.String, Error: merr},
		"tenant":    {Type: types.String, Error: merr},
		"roleArn":   {Type: types.String, Error: merr},
		"server":    {Type: types.String, Error: merr},
		"hasSecret": {Type: types.Bool, Error: merr},
		"expiresAt": {Type: types.Time, Error: merr},
	})
}

// addFile reads one file and adds what parse returns, or a malformed entry.
// An absent file adds nothing.
func (b *cloudCredentialBuilder) addFile(fs afero.Fs, kind, filePath string, parse func([]byte) ([]cloudcreds.Entry, error)) error {
	cf, err := readCredentialFile(fs, filePath)
	if err != nil {
		return err
	}
	if !cf.exists {
		return nil
	}
	if cf.malformed != nil {
		return b.addMalformed(kind, filePath, cf.malformed)
	}
	entries, perr := parse(cf.data)
	if perr != nil {
		return b.addMalformed(kind, filePath, perr)
	}
	for _, e := range entries {
		if err := b.add(e, filePath); err != nil {
			return err
		}
	}
	return nil
}

// azureFile reads one plaintext Azure CLI file, or finds the encrypted file
// the Azure CLI writes in its place on Windows. It returns the content of a
// readable plaintext file. unknown is set when what the file holds cannot
// be told: a malformed-data error for a file that is too large, for which
// the malformed entry was added, or a forbidden error for an encrypted
// file, which is not opened.
func (b *cloudCredentialBuilder) azureFile(fs afero.Fs, plainPath, encryptedPath string) (data []byte, unknown error, err error) {
	cf, err := readCredentialFile(fs, plainPath)
	if err != nil {
		return nil, nil, err
	}
	if cf.exists {
		if cf.malformed != nil {
			unknown, err = b.malformed(cloudcreds.KindAzureCLI, plainPath, cf.malformed)
			return nil, unknown, err
		}
		return cf.data, nil, nil
	}
	if encryptedPath == "" {
		return nil, nil, nil
	}
	st, err := fs.Stat(encryptedPath)
	if err != nil {
		if isAbsentPath(err) {
			return nil, nil, nil
		}
		return nil, nil, classifyFsError(err)
	}
	if !isRegularTarget(st) {
		return nil, nil, nil
	}
	return nil, llx.Forbidden(fmt.Errorf("%s is encrypted for its user and cannot be read", encryptedPath)), nil
}

// addAzure adds the entries of the Azure CLI: the subscriptions of the
// profile, joined with the token cache and the service principal store
// that say whether each holds a secret.
func (b *cloudCredentialBuilder) addAzure(fs afero.Fs, home string) error {
	files := cloudcreds.AzureFiles{
		ProfilePath:           path.Join(home, azureProfileFile),
		CachePath:             path.Join(home, azureMSALCacheFile),
		ServicePrincipalsPath: path.Join(home, azureServicePrincipals),
	}
	cacheEncrypted := path.Join(home, azureMSALEncrypted)
	spEncrypted := path.Join(home, azureServicePrincipalsE)

	data, _, err := b.azureFile(fs, files.ProfilePath, "")
	if err != nil {
		return err
	}
	if data != nil {
		var perr error
		if files.Profile, perr = cloudcreds.ParseAzureProfile(data); perr != nil {
			if err := b.addMalformed(cloudcreds.KindAzureCLI, files.ProfilePath, perr); err != nil {
				return err
			}
		}
	}

	data, files.CacheErr, err = b.azureFile(fs, files.CachePath, cacheEncrypted)
	if err != nil {
		return err
	}
	if data != nil {
		var perr error
		if files.Cache, perr = cloudcreds.ParseAzureTokenCache(data); perr != nil {
			if files.CacheErr, err = b.malformed(cloudcreds.KindAzureCLI, files.CachePath, perr); err != nil {
				return err
			}
		}
	}

	data, files.ServicePrincipalsErr, err = b.azureFile(fs, files.ServicePrincipalsPath, spEncrypted)
	if err != nil {
		return err
	}
	if data != nil {
		var perr error
		if files.ServicePrincipals, perr = cloudcreds.ParseAzureServicePrincipals(data); perr != nil {
			if files.ServicePrincipalsErr, err = b.malformed(cloudcreds.KindAzureCLI, files.ServicePrincipalsPath, perr); err != nil {
				return err
			}
		}
	}

	entries := cloudcreds.AzureEntries(files)
	for _, e := range entries {
		if err := b.add(e, e.File); err != nil {
			return err
		}
	}

	// An encrypted file that no entry depends on is an entry of its own,
	// so that it is not passed over: only hasSecret is known to be unknown.
	for _, enc := range []struct {
		path string
		err  error
	}{{cacheEncrypted, files.CacheErr}, {spEncrypted, files.ServicePrincipalsErr}} {
		if enc.err == nil || llx.KindOf(enc.err) != llx.ErrorKind_ERROR_KIND_FORBIDDEN {
			continue
		}
		shown := false
		for _, e := range entries {
			shown = shown || e.HasSecretErr == enc.err
		}
		if shown {
			continue
		}
		if err := b.add(cloudcreds.Entry{Kind: cloudcreds.KindAzureCLI, HasSecretErr: enc.err}, enc.path); err != nil {
			return err
		}
	}
	return nil
}
