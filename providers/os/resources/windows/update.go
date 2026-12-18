// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// Windows Update Agent history operation codes (IUpdateHistoryEntry.Operation).
const (
	UpdateOperationInstallation   = 1
	UpdateOperationUninstallation = 2
)

// Windows Update Agent history result codes (IUpdateHistoryEntry.ResultCode /
// OperationResultCode). 2 == orcSucceeded.
const (
	UpdateResultSucceeded = 2
)

// CBSStateInstalled is the Component Based Servicing CurrentState value (0x70)
// that marks a package as installed. Other states (staged, superseded,
// resolved, …) use different values and are not considered installed.
const CBSStateInstalled = 112

var kbIDRegexp = regexp.MustCompile(`(?i)KB\d+`)

// kbIDLocalizedRegexp matches the other ways localized titles write a KB: a
// space after the prefix ("KB 5007651", Japanese), the number before it
// ("2267602 KB", Portuguese) and the French "Ko" in either position
// ("2267602 Ko", "Ko4052623").
var kbIDLocalizedRegexp = regexp.MustCompile(`(?i)\b(?:KB|Ko) ?(\d{6,})\b|\b(\d{6,}) (?:KB|Ko)\b`)

// ParseKBID extracts the first knowledge base article ID (e.g. "KB5034441")
// from a string such as an update title or a CBS package name. It returns an
// empty string when no KB ID is present (common for driver updates). The
// returned ID is upper-cased ("KB" + digits).
func ParseKBID(s string) string {
	if m := kbIDRegexp.FindString(s); m != "" {
		return "KB" + strings.TrimPrefix(strings.ToUpper(m), "KB")
	}
	if m := kbIDLocalizedRegexp.FindStringSubmatch(s); m != nil {
		return "KB" + m[1] + m[2]
	}
	return ""
}

// windowsUpdateHistoryMaxEntries caps how many history records
// WINDOWS_QUERY_UPDATE_HISTORY asks the Windows Update Agent for.
// IUpdateSearcher.QueryHistory returns records in descending chronological
// order (newest first: see IUpdateSearcher::QueryHistory on Microsoft Learn),
// so the cap keeps the newest entries and only drops history older than that.
// Both consumers (os.lastUpdate and windows.update.installed) only care about
// the newest install per KB, so a host that has accumulated more than this
// many history events over its lifetime loses nothing they read; on a host
// with years of updates, unbounded QueryHistory is the expensive part of this
// query, run over records nothing downstream can still use once a newer
// install for the same KB has already been seen.
const windowsUpdateHistoryMaxEntries = 1000

// WINDOWS_QUERY_UPDATE_HISTORY enumerates the Windows Update Agent install
// history via the COM API, capped to the most recent windowsUpdateHistoryMaxEntries
// records and pre-filtered in PowerShell to succeeded installations
// (Operation == Installation, ResultCode == Succeeded) so that only those
// entries are turned into objects and serialized — uninstalls, failures, and
// aborted/in-progress entries are dropped before the expensive per-entry
// work. The per-entry loop is a `foreach` building `[pscustomobject]`
// records rather than `Where-Object` / `ForEach-Object` / `New-Object
// psobject`: the pipeline cmdlets are markedly slower in PowerShell,
// which matters here because history can run into the thousands of
// entries on a long-lived host. Go's FilterInstalledHistory re-applies the
// same predicate (and de-duplicates by KB), so the two must stay in sync;
// see TestUpdateHistoryQueryFilterMatchesGo. Dates serialize as PowerShell
// "/Date(ms)/" strings. Classification is the name of the one category whose
// Type is UpdateClassification; Categories also carries product names, in no
// fixed order.
//
// History entries carry their title in the language the update was installed
// in, and on the hosts measured they carry no categories at all, so neither
// can tell an operating system update apart in every language. The servicing
// stack can: every cumulative, servicing stack and other operating system
// update is a package in the Component Based Servicing store, and none of what
// identifies it is translated. The query lists the store's packages once
// (cbsOSPackagePattern picks the operating system's; .NET rollups are left
// out) and tags each history entry whose KB has one with CBSPackage and
// CBSReleaseType. The KB of a package comes from its name (Package_for_KBnnn),
// else from the <package identifier="KBnnn"> of its manifest in
// %windir%\servicing\Packages, else from its InstallLocation: on Windows 11
// the manifest of the current cumulative update is not in that directory and
// its InstallLocation (...\Windows11.0-KB5132061-x64\) is what names the KB.
// releaseType ("Security Update") is read from the manifest when there is one.
// A store that cannot be read leaves both fields null and the title rules
// apply as before.
//
// $ErrorActionPreference is Stop so a failed COM call exits non-zero. Without
// it GetTotalHistoryCount failing leaves $count null, the $count -gt 0 guard is
// false, and the caller is handed an empty history: a host whose update agent
// could not be reached reports that nothing has ever been installed.
var WINDOWS_QUERY_UPDATE_HISTORY = fmt.Sprintf(`
$ErrorActionPreference='Stop';
$ProgressPreference='SilentlyContinue';
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$count = $searcher.GetTotalHistoryCount()
$cbs = @{}
try {
  $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages')
  if ($root) {
    $mumDir = Join-Path $env:windir 'servicing\Packages'
    foreach ($name in $root.GetSubKeyNames()) {
      if ($name -notmatch '%s') { continue }
      $kb = $null
      if ($name -match '_for_(KB\d+)~') {
        $kb = $Matches[1]
        if ($cbs.ContainsKey($kb)) { continue }
      }
      $releaseType = ''
      $mum = Join-Path $mumDir ($name + '.mum')
      if ([System.IO.File]::Exists($mum)) {
        $stream = [System.IO.File]::OpenRead($mum)
        try { $buf = New-Object byte[] 4096; $read = $stream.Read($buf, 0, $buf.Length) } finally { $stream.Dispose() }
        $head = [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)
        if ($head -match '<package\s[^>]*identifier="(KB\d+)"') { $kb = $Matches[1] }
        if ($head -match '<package\s[^>]*releaseType="([^"]*)"') { $releaseType = $Matches[1] }
      }
      if (-not $kb) {
        $key = $root.OpenSubKey($name)
        if ($key) {
          $location = [string]$key.GetValue('InstallLocation')
          $key.Close()
          if ($location -match 'KB\d+') { $kb = $Matches[0] }
        }
      }
      if ($kb -and -not $cbs.ContainsKey($kb)) { $cbs[$kb] = @{ Package = $name; ReleaseType = $releaseType } }
    }
    $root.Close()
  }
} catch { $cbs = @{} }
$history = @()
if ($count -gt 0) {
  $take = [Math]::Min($count, %d)
  $history = foreach ($entry in $searcher.QueryHistory(0, $take)) {
    if ($entry.Operation -eq %d -and $entry.ResultCode -eq %d) {
      $classification = $null
      foreach ($category in $entry.Categories) {
        if ($category.Type -eq 'UpdateClassification') { $classification = $category.Name; break }
      }
      $package = $null
      $releaseType = $null
      if ($entry.Title -match 'KB\d+') {
        $info = $cbs[$Matches[0]]
        if ($info) { $package = $info.Package; $releaseType = $info.ReleaseType }
      }
      [pscustomobject]@{
        "Title" = $entry.Title
        "Date" = $entry.Date
        "Operation" = [int]$entry.Operation
        "ResultCode" = [int]$entry.ResultCode
        "SupportUrl" = $entry.SupportUrl
        "UpdateID" = $entry.UpdateIdentity.UpdateID
        "RevisionNumber" = [int]$entry.UpdateIdentity.RevisionNumber
        "Categories" = @($entry.Categories | ForEach-Object { $_.Name })
        "Classification" = $classification
        "CBSPackage" = $package
        "CBSReleaseType" = $releaseType
      }
    }
  }
}
@($history) | ConvertTo-Json -Depth 3`, cbsOSPackagePattern, windowsUpdateHistoryMaxEntries, UpdateOperationInstallation, UpdateResultSucceeded)

// cbsOSPackagePattern selects the servicing package manifests that belong to
// operating system updates: the cumulative update (Package_for_RollupFix), the
// servicing stack (Package_for_ServicingStack_N), hotpatches
// (Package_for_HotpatchFix_N) and the packages named after their KB
// (Package_for_KBnnn, Package_N_for_KBnnn), which carry enablement packages,
// monthly rollups of older releases and other operating system fixes. .NET
// Framework rollups (Package_for_DotNetRollup*) service .NET, not the
// operating system, and do not match.
const cbsOSPackagePattern = `^Package_(for_(RollupFix|ServicingStack|HotpatchFix)(_\d+)?|(\d+_)?for_KB\d+)~`

// WindowsUpdateHistoryEntry is a single Windows Update Agent history record.
type WindowsUpdateHistoryEntry struct {
	Title          string   `json:"Title"`
	Date           string   `json:"Date"`
	Operation      int      `json:"Operation"`
	ResultCode     int      `json:"ResultCode"`
	SupportUrl     string   `json:"SupportUrl"`
	UpdateID       string   `json:"UpdateID"`
	RevisionNumber int      `json:"RevisionNumber"`
	Categories     []string `json:"Categories"`
	Classification string   `json:"Classification"`
	// CBSPackage is the servicing package of an operating system update that
	// carries this entry's KB ("Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.6466.1.0"),
	// empty when there is none. See cbsOSPackagePattern.
	CBSPackage string `json:"CBSPackage"`
	// CBSReleaseType is that package manifest's releaseType ("Security Update").
	CBSReleaseType string `json:"CBSReleaseType"`
}

func ParseWindowsUpdateHistory(input io.Reader) ([]WindowsUpdateHistoryEntry, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return []WindowsUpdateHistoryEntry{}, nil
	}

	return powershell.UnmarshalList[WindowsUpdateHistoryEntry](data)
}

// FilterInstalledHistory returns the succeeded installation entries from a
// Windows Update Agent history, de-duplicated by KB ID (falling back to the
// update identity when no KB is present). Uninstallations, failed operations,
// and entries with neither a KB nor an update identity are dropped. The first
// entry seen for each update is kept; QueryHistory returns history
// newest-first, so this keeps the most recent.
func FilterInstalledHistory(entries []WindowsUpdateHistoryEntry) []WindowsUpdateHistoryEntry {
	seen := map[string]struct{}{}
	res := []WindowsUpdateHistoryEntry{}
	for i := range entries {
		e := entries[i]
		if e.Operation != UpdateOperationInstallation || e.ResultCode != UpdateResultSucceeded {
			continue
		}

		key := ParseKBID(e.Title)
		if key == "" {
			key = e.UpdateID
		}
		// An entry with neither a KB nor an update identity can't be
		// deduplicated and isn't usefully identifiable, so drop it.
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		res = append(res, e)
	}
	return res
}

// OperationName maps a Windows Update Agent operation code to a label.
func OperationName(op int) string {
	switch op {
	case UpdateOperationInstallation:
		return "Installation"
	case UpdateOperationUninstallation:
		return "Uninstallation"
	default:
		return ""
	}
}

// ClassifyUpdate derives a best-effort classification for an update. In order
// it takes:
//
//  1. the agent-reported classification (the category typed
//     UpdateClassification, never a product category);
//  2. the classification of the updates that always ship under one KB
//     (kbClassifications), which holds in every language;
//  3. the title (Windows Update history entries frequently report no
//     categories), in English or in one of the localized phrasings in
//     titleClassifications;
//  4. the releaseType of the update's servicing package manifest
//     (cbsReleaseType, "" when there is none), which is not translated.
func ClassifyUpdate(classification string, title string, cbsReleaseType string) string {
	if classification != "" {
		return classification
	}
	if c, ok := kbClassifications[ParseKBID(title)]; ok {
		return c
	}
	if c := inferClassificationFromTitle(title); c != "" {
		return c
	}
	return inferClassificationFromTitle(cbsReleaseType)
}

// kbClassifications are updates Microsoft ships again and again under one KB,
// with the classification the agent reports for them. None of them is an
// operating system update. History entries carry no
// classification and their titles are localized (the security intelligence
// update reads "Mise à jour de la sélection disjointe pour Microsoft Defender
// Antivirus – 2267602 Ko" on a French host), so the KB is the one part of the
// entry that identifies them in every language.
var kbClassifications = map[string]string{
	// Microsoft Defender Antivirus security intelligence
	"KB2267602": "Definition Updates",
	// Microsoft Defender Antivirus antimalware platform
	"KB4052623": "Definition Updates",
	// Windows Security platform
	"KB5007651": "Definition Updates",
	// Windows Malicious Software Removal Tool
	"KB890830": "Update Rollups",
}

// titleClassifications maps phrases in update titles, lower-cased, to the
// classification they name. The English phrases come first; the others were
// read from the titles the Windows Update Agent reports on Windows 10 22H2,
// Windows 11 26H2 and Windows Server 2016, 2022 and 2025 hosts in de-DE,
// es-ES, fr-FR, fr-CA, ja-JP, pt-BR and pt-PT. Order matters: a title
// matching several phrases takes the first ("Security Update" before
// "Cumulative Update", as in English titles).
var titleClassifications = []struct {
	phrases        []string
	classification string
}{
	{[]string{
		"security update",
		"sicherheitsupdate",          // de: "2026-11 Sicherheitsupdate (KB5132061) (26300.9974)"
		"correctif de sécurité",      // fr: "2026-11 Correctif de sécurité (KB5132061) (26300.9974)"
		"actualización de seguridad", // es
		"atualização de segurança",   // pt
		"セキュリティ パッチ",                 // ja
	}, "Security Updates"},
	{[]string{"definition update", "security intelligence update"}, "Definition Updates"},
	{[]string{
		"servicing stack update",
		"pile de maintenance",   // fr: "Mise à jour de la pile de maintenance pour Windows Server 2016"
		"pila de mantenimiento", // es: "Actualización de pila de mantenimiento de Windows Server 2016"
		"サービス スタック更新プログラム",      // ja
	}, "Servicing Stack Updates"},
	{[]string{
		"cumulative update",
		"rollup",
		"kumulatives update",        // de
		"mise à jour cumulative",    // fr
		"actualización acumulativa", // es
		"atualização cumulativa",    // pt
		"累積更新プログラム",                 // ja, the operating system's
		"累積的な更新プログラム",               // ja, .NET Framework's
	}, "Update Rollups"},
	{[]string{"feature update"}, "Feature Packs"},
	{[]string{"driver"}, "Drivers"},
	{[]string{"critical update"}, "Critical Updates"},
}

func inferClassificationFromTitle(title string) string {
	t := strings.ToLower(title)
	for _, c := range titleClassifications {
		for _, phrase := range c.phrases {
			if strings.Contains(t, phrase) {
				return c.classification
			}
		}
	}
	return ""
}

// nonOSProductMarkers name products that the Windows Update Agent services
// alongside the operating system but that are not the operating system. A
// .NET Framework or an Office security update is a real update; counting it
// would report a host years behind on Windows as patched this morning, which is
// the same failure the Definition Updates filter exists to prevent.
//
// The Defender entries matter beyond the signature stream the classification
// already drops: the antimalware platform ships its own "Update for Windows
// Defender Antivirus antimalware platform" entries, whose title would otherwise
// pass the Windows product test below.
var nonOSProductMarkers = []string{
	".net",
	"office",
	"visual studio",
	"visual c++",
	"sql server",
	"exchange server",
	"silverlight",
	"microsoft edge",
	"defender",
	// The Defender platform ("Update for Windows Security platform - KB5007651
	// (Version 10.0.29680.1000)") ships every few weeks, independent of OS
	// patching, and its product name starts with "Windows".
	"windows security platform",
	"malicious software removal tool",
	"security intelligence",
	"skype",
	"onedrive",
	"developer tools, runtimes, and redistributables",
}

// IsOperatingSystemUpdate reports whether a Windows Update Agent history entry
// is a patch to the operating system itself.
//
// The strongest signal is language-neutral: the KB of the entry has a
// servicing package of an operating system update (CBSPackage, see
// cbsOSPackagePattern). History entries frequently carry no categories at all,
// and their titles are in the language the update was installed in, so the
// title is the fallback for entries without one (a manifest directory the scan
// cannot read, an update whose package was cleaned up). Titles name the product
// they patch after "Update for " ("pour", "für", "para", "do", "de" and "用" in
// the localized titles), and the first such product is the one being patched:
//
//	"2026-08 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5063878)"
//	                             -> "Windows 11 Version 24H2"          operating system
//	"Security Update for Microsoft .NET Framework 4.8 for Windows Server 2019 (KB5034619)"
//	                    -> "Microsoft .NET Framework 4.8"              not the operating system
//
// That second title is why a plain search for "Windows" in the title is wrong:
// a .NET update names the Windows release it targets, and matching it would
// count every .NET servicing entry as an operating system patch.
//
// Products the agent services next to the operating system (nonOSProductMarkers)
// never count, whatever else the entry says.
func IsOperatingSystemUpdate(c OSUpdateCandidate) bool {
	if slices.ContainsFunc(c.Categories, namesNonOSProduct) {
		return false
	}
	if namesNonOSProduct(c.Title) {
		return false
	}
	// The updates that always ship under one KB are Defender and the removal
	// tool, never the operating system. Their localized titles name neither
	// product the way nonOSProductMarkers expects ("Herramienta de eliminación
	// de software malintencionado de Windows x64").
	if _, ok := kbClassifications[ParseKBID(c.Title)]; ok {
		return false
	}

	switch ClassifyUpdate(c.Classification, c.Title, c.CBSReleaseType) {
	case "Definition Updates", "Drivers":
		// Definition data lands daily and a driver is firmware for one device,
		// so neither says anything about operating system patch state.
		return false
	}

	// The servicing stack ships only for the operating system, and its titles
	// do not always follow the "Update for <product>" shape. The agent
	// classifies it as a security update, so the title is read on its own.
	if inferClassificationFromTitle(c.Title) == "Servicing Stack Updates" {
		return true
	}

	if c.CBSPackage != "" {
		return true
	}

	// A feature update is a whole operating system version move, titled
	// "Feature update to Windows 11, version 24H2" with no "for" clause.
	if strings.Contains(strings.ToLower(c.Title), "feature update to windows") {
		return true
	}

	// Windows 11 24H2/25H2 cumulative and hotpatch updates name no product at
	// all; the trailing OS build is the signal.
	if osBuildTitleRegexp.MatchString(c.Title) {
		return true
	}

	product := strings.ToLower(titleProduct(c.Title))
	return strings.HasPrefix(product, "windows") || strings.HasPrefix(product, "microsoft server operating system")
}

// osBuildTitleRegexp matches the title shape Windows 11 24H2/25H2 and Windows
// Server 2025 use for monthly cumulative updates and hotpatches, which have no
// " for Windows" clause and often no categories or classification:
//
//	"2026-10 Security Update (KB5127648) (26200.9711)"
//	"2026-09 Security Update (Hotpatch capable) (KB5129241) (26200.9448)"
//	"2026-11 Sicherheitsupdate (KB5132061) (26300.9974)"
//	"2026-11 セキュリティ パッチ (KB5131080) (26100.33822)"
//
// The trailing "(major.ubr)" OS build is what marks it as an operating system
// update, so the words before the KB are not read: they are translated. A
// title without the build, such as
// "2026-10 .NET Framework Security Update (KB5127690)", does not match.
var osBuildTitleRegexp = regexp.MustCompile(`^\d{4}-\d{2} .*\(KB\d+\) \(\d+\.\d+\)$`)

// OSUpdateCandidate is the part of a Windows Update Agent history entry that
// decides whether it counts as an operating system update, and when.
type OSUpdateCandidate struct {
	Categories     []string
	Classification string
	Title          string
	// CBSPackage and CBSReleaseType describe the servicing package of an
	// operating system update carrying the entry's KB, empty when there is
	// none (see WindowsUpdateHistoryEntry).
	CBSPackage     string
	CBSReleaseType string
	Date           *time.Time
}

// NewestOperatingSystemUpdate returns the newest install date among the
// candidates that are operating system updates. Candidates with a nil or zero
// date are skipped. It returns the zero time when none qualifies.
func NewestOperatingSystemUpdate(entries []OSUpdateCandidate) time.Time {
	var newest time.Time
	for _, e := range entries {
		if e.Date == nil || e.Date.IsZero() {
			continue
		}
		if !IsOperatingSystemUpdate(e) {
			continue
		}
		if e.Date.After(newest) {
			newest = *e.Date
		}
	}
	return newest
}

// namesNonOSProduct reports whether s names one of the products the agent
// services that are not the operating system.
func namesNonOSProduct(s string) bool {
	lower := strings.ToLower(s)
	for _, marker := range nonOSProductMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// titleProductSeparators introduce the product an update title patches, in
// English and in the localized titles measured on de-DE, es-ES, fr-FR, ja-JP,
// pt-BR and pt-PT hosts:
//
//	"2025-11 Kumulatives Update für Windows 10 Version 22H2 für x64-basierte Systeme (KB5071959)"
//	"2025-11 Atualização Cumulativa do Windows 10 Version 22H2 para sistemas operacionais baseados em x64 (KB5071959)"
//	"2025-06 Actualización de Windows 10 Version 22H2 para sistemas basados en x64 (KB5001716)"
//	"2025-11 x64 ベース システム用 Windows 10 Version 22H2 の累積更新プログラム (KB5071959)"
var titleProductSeparators = []string{" for ", " pour ", " für ", " para ", " do ", " de ", "用 "}

// titleProduct returns the product an update title says it patches: the text
// after the first product separator (titleProductSeparators), cut at the next
// one (which introduces the architecture clause) or at the KB parenthetical.
// Returns "" for a title that names no product.
func titleProduct(title string) string {
	start := -1
	sepLen := 0
	for _, sep := range titleProductSeparators {
		if i := indexProductSeparator(title, sep); i >= 0 && (start < 0 || i < start) {
			start, sepLen = i, len(sep)
		}
	}
	if start < 0 {
		return ""
	}
	rest := title[start+sepLen:]
	for _, sep := range titleProductSeparators {
		if i := indexProductSeparator(rest, sep); i >= 0 {
			rest = rest[:i]
		}
	}
	// " (" opens the KB parenthetical; Japanese titles put the kind of update
	// after the product, joined by " の".
	for _, end := range []string{" (", " の"} {
		if product, _, ok := strings.Cut(rest, end); ok {
			rest = product
		}
	}
	return strings.TrimSpace(rest)
}

// indexProductSeparator returns the index of the first occurrence of sep in s
// that introduces a product, or -1. The Portuguese and Spanish " do " and " de "
// also join ordinary words ("Actualización de seguridad", "Pack de
// préparation"), so they count only before a capitalized word, the way they
// stand before a product name ("Actualización de Windows 10").
func indexProductSeparator(s string, sep string) int {
	if sep != " de " && sep != " do " {
		return strings.Index(s, sep)
	}
	for off := 0; ; {
		i := strings.Index(s[off:], sep)
		if i < 0 {
			return -1
		}
		i += off
		next := i + len(sep)
		if next < len(s) && s[next] >= 'A' && s[next] <= 'Z' {
			return i
		}
		off = next
	}
}

// wuaResultsTimeFormat is the layout WINDOWS_QUERY_WUA_RESULTS formats dates
// with and ParseWUAResults reads them back in. The value is UTC.
const wuaResultsTimeFormat = "2006-01-02 15:04:05"

// Service IDs of the update services that deliver the operating system's own
// updates, as the WindowsUpdateClient event log records them in the
// serviceGuid field: Windows Update, Microsoft Update and WSUS or Configuration
// Manager (see "How Windows Update works" on Microsoft Learn). Other IDs, such
// as the Store and OS flighting channels, are not the operating system's
// updates and are left out.
const (
	WUServiceWindowsUpdate   = "9482f4b4-e343-43b6-b170-9a65bc822c77"
	WUServiceMicrosoftUpdate = "7971f918-a847-4430-9279-4a52d1efe18d"
	WUServiceManagedWSUS     = "3da21691-e39d-4da6-8a4b-b43877bcb1b7"
	wuaScanSuccessEventID    = 26
	wuaScanFailureEventID    = 25
)

// WINDOWS_QUERY_WUA_RESULTS reads IAutomaticUpdatesResults from the Windows
// Update Agent (Microsoft.Update.AutoUpdate) and the newest successful and the
// newest failed scan of an OS update service from the WindowsUpdateClient
// Operational event log.
//
// The COM dates are documented as UTC, but the COM DateTime can come back with
// Kind=Unspecified, so no ToUniversalTime/ToLocalTime call is made on them:
// converting would shift the value by the host's offset. A value of $null or a
// "never" sentinel (DateTime.MinValue, 1601, the 1899-12-30 OLE zero) is
// emitted as null. A COM failure exits non-zero.
//
// Update Orchestrator scans and online IUpdateSearcher searches do not update
// the COM values on Windows 10 and later; they log event 26 ("Windows Update
// successfully found N updates") with the scanned service in serviceGuid.
// TimeCreated of an event is a local DateTime, so it is converted with
// ToUniversalTime. Event 25 ("Windows Update failed to check for updates with
// error 0x...") carries the code in errorCode. Each event is found with one
// server-side filtered lookup of the newest match; no events are looped over.
// A missing log, no match or a failure reading it yields null scan fields and
// does not fail the query.
var WINDOWS_QUERY_WUA_RESULTS = fmt.Sprintf(`
$ErrorActionPreference='Stop';
$ProgressPreference='SilentlyContinue';
try {
  $results = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results
  $fmt = 'yyyy-MM-dd HH:mm:ss'
  $inv = [System.Globalization.CultureInfo]::InvariantCulture
  $search = $null
  $install = $null
  $d = $results.LastSearchSuccessDate
  if ($d -ne $null -and ([datetime]$d).Year -ge 1980) { $search = ([datetime]$d).ToString($fmt, $inv) }
  $d = $results.LastInstallationSuccessDate
  if ($d -ne $null -and ([datetime]$d).Year -ge 1980) { $install = ([datetime]$d).ToString($fmt, $inv) }
  $scan = $null
  $fail = $null
  $failCode = ''
  try {
    $log = 'Microsoft-Windows-WindowsUpdateClient/Operational'
    $e = Get-WinEvent -LogName $log -FilterXPath "%s" -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) { $scan = $e.TimeCreated.ToUniversalTime().ToString($fmt, $inv) }
    $e = Get-WinEvent -LogName $log -FilterXPath "%s" -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) {
      $fail = $e.TimeCreated.ToUniversalTime().ToString($fmt, $inv)
      $code = ''
      foreach ($data in ([xml]$e.ToXml()).Event.EventData.Data) {
        if ($data.Name -eq 'errorCode') { $code = ([string]$data.'#text').Trim() }
      }
      if ($code -match '^(0[xX])?([0-9a-fA-F]+)$') { $failCode = '0x' + $Matches[2].ToUpperInvariant() }
    }
  } catch { $scan = $null; $fail = $null; $failCode = '' }
  [pscustomobject]@{
    "LastSearchSuccessDate" = $search
    "LastInstallationSuccessDate" = $install
    "LastScanSuccess" = $scan
    "LastScanFailure" = $fail
    "LastScanFailureCode" = $failCode
  } | ConvertTo-Json -Compress
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}`, wuaScanXPath(wuaScanSuccessEventID), wuaScanXPath(wuaScanFailureEventID))

// wuaScanXPath selects the events with the given id whose serviceGuid is one of
// the OS update services. XPath string comparison is case-sensitive and the
// log writes the GUID lower-case in braces, so the upper-case form is matched
// too. The server-side filter plus -MaxEvents 1 keeps the read to one event.
func wuaScanXPath(eventID int) string {
	var conds []string
	for _, g := range []string{WUServiceWindowsUpdate, WUServiceMicrosoftUpdate, WUServiceManagedWSUS} {
		for _, v := range []string{strings.ToLower(g), strings.ToUpper(g)} {
			conds = append(conds, fmt.Sprintf("Data[@Name='serviceGuid']='{%s}'", v))
		}
	}
	return fmt.Sprintf("*[System[EventID=%d]] and *[EventData[%s]]", eventID, strings.Join(conds, " or "))
}

// WUAResults holds the Windows Update Agent's last successful search and
// installation times and the newest successful scan the event log records for
// an OS update service, in UTC. A nil field means none was reported.
type WUAResults struct {
	LastSearchSuccess       *time.Time
	LastInstallationSuccess *time.Time
	LastScanSuccess         *time.Time
	// LastScanFailure is the newest failed scan (event 25) of an OS update
	// service and LastScanFailureCode its error code ("0x80240438"), empty
	// when the event carried none.
	LastScanFailure     *time.Time
	LastScanFailureCode string
}

type wuaResultsJSON struct {
	LastSearchSuccessDate       *string `json:"LastSearchSuccessDate"`
	LastInstallationSuccessDate *string `json:"LastInstallationSuccessDate"`
	LastScanSuccess             *string `json:"LastScanSuccess"`
	LastScanFailure             *string `json:"LastScanFailure"`
	LastScanFailureCode         *string `json:"LastScanFailureCode"`
}

// ParseWUAResults parses the output of WINDOWS_QUERY_WUA_RESULTS. Missing or
// null fields yield nil times; empty output is an error, as is malformed JSON
// or a date that does not match the format.
func ParseWUAResults(input io.Reader) (*WUAResults, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	// json.Unmarshal accepts surrounding whitespace but not a UTF-8 byte order
	// mark, which some PowerShell hosts put in front of the output.
	data = bytes.TrimPrefix(bytes.TrimSpace(data), []byte("\xef\xbb\xbf"))
	var raw wuaResultsJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("failed to parse windows update agent results: %w", err)
	}
	search, err := parseWUAResultsTime(raw.LastSearchSuccessDate)
	if err != nil {
		return nil, err
	}
	install, err := parseWUAResultsTime(raw.LastInstallationSuccessDate)
	if err != nil {
		return nil, err
	}
	scan, err := parseWUAResultsTime(raw.LastScanSuccess)
	if err != nil {
		return nil, err
	}
	failure, err := parseWUAResultsTime(raw.LastScanFailure)
	if err != nil {
		return nil, err
	}
	code := ""
	if raw.LastScanFailureCode != nil {
		code = strings.TrimSpace(*raw.LastScanFailureCode)
	}
	return &WUAResults{
		LastSearchSuccess:       search,
		LastInstallationSuccess: install,
		LastScanSuccess:         scan,
		LastScanFailure:         failure,
		LastScanFailureCode:     code,
	}, nil
}

func parseWUAResultsTime(s *string) (*time.Time, error) {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil, nil
	}
	t, err := time.ParseInLocation(wuaResultsTimeFormat, strings.TrimSpace(*s), time.UTC)
	if err != nil {
		return nil, fmt.Errorf("failed to parse windows update agent time %q: %w", *s, err)
	}
	return &t, nil
}
