// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// TestUpdateHistoryQueryFilterMatchesGo guards that the PowerShell-side
// per-entry pre-filter uses the same Operation/ResultCode codes that the
// Go-side FilterInstalledHistory enforces. If the constants change, the
// embedded query must change with them or installed updates would silently
// disappear.
func TestUpdateHistoryQueryFilterMatchesGo(t *testing.T) {
	want := fmt.Sprintf("$entry.Operation -eq %d -and $entry.ResultCode -eq %d",
		UpdateOperationInstallation, UpdateResultSucceeded)
	assert.Contains(t, WINDOWS_QUERY_UPDATE_HISTORY, want,
		"PowerShell pre-filter must match the Go install/succeeded predicate")
}

// TestUpdateHistoryQueryCapsCount guards that the embedded query caps
// QueryHistory at windowsUpdateHistoryMaxEntries rather than asking for the
// whole history every time. QueryHistory returns records newest-first, so
// the cap bounds how much history-older-than-any-still-useful-KB the query
// pays to enumerate, not which updates are found.
func TestUpdateHistoryQueryCapsCount(t *testing.T) {
	want := fmt.Sprintf("[Math]::Min($count, %d)", windowsUpdateHistoryMaxEntries)
	assert.Contains(t, WINDOWS_QUERY_UPDATE_HISTORY, want)
	assert.Equal(t, 1000, windowsUpdateHistoryMaxEntries)
}

// TestUpdateHistoryQueryUsesForeachNotPipeline pins the performance-motivated
// rewrite away from Where-Object/ForEach-Object/New-Object psobject: those
// pipeline cmdlets are markedly slower than a foreach statement building
// [pscustomobject] records, and history can run into the thousands of
// entries on a long-lived host.
func TestUpdateHistoryQueryUsesForeachNotPipeline(t *testing.T) {
	assert.Contains(t, WINDOWS_QUERY_UPDATE_HISTORY, "foreach (")
	assert.Contains(t, WINDOWS_QUERY_UPDATE_HISTORY, "[pscustomobject]@{")
	assert.NotContains(t, WINDOWS_QUERY_UPDATE_HISTORY, "Where-Object")
	assert.NotContains(t, WINDOWS_QUERY_UPDATE_HISTORY, "New-Object psobject")

	// the output field names must not move: ParseWindowsUpdateHistory and
	// downstream consumers both depend on them
	for _, field := range []string{`"Title"`, `"Date"`, `"Operation"`, `"ResultCode"`, `"SupportUrl"`, `"UpdateID"`, `"Categories"`, `"RevisionNumber"`, `"Classification"`, `"CBSPackage"`, `"CBSReleaseType"`} {
		assert.Contains(t, WINDOWS_QUERY_UPDATE_HISTORY, field)
	}
	assert.Contains(t, WINDOWS_QUERY_UPDATE_HISTORY, "$category.Type -eq 'UpdateClassification'")
}

func TestParseWindowsUpdateHistory(t *testing.T) {
	r, err := os.Open("./testdata/update_history.json")
	require.NoError(t, err)
	defer r.Close()

	entries, err := ParseWindowsUpdateHistory(r)
	require.NoError(t, err)
	assert.Len(t, entries, 6)
	assert.Equal(t, "https://support.microsoft.com/help/5034441", entries[0].SupportUrl)
	assert.Equal(t, 1, entries[0].Operation)
	assert.Equal(t, 2, entries[0].ResultCode)
}

func TestParseWindowsUpdateHistory_Empty(t *testing.T) {
	entries, err := ParseWindowsUpdateHistory(strings.NewReader(""))
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestFilterInstalledHistory(t *testing.T) {
	r, err := os.Open("./testdata/update_history.json")
	require.NoError(t, err)
	defer r.Close()

	entries, err := ParseWindowsUpdateHistory(r)
	require.NoError(t, err)

	installed := FilterInstalledHistory(entries)

	// Of the 6 history records: one failed (ResultCode 4) and one uninstall
	// (Operation 2) are dropped, and KB5034441 appears twice (de-duped). That
	// leaves KB5034441, KB5034763, and the Defender definition update.
	require.Len(t, installed, 3)

	kbs := make([]string, 0, len(installed))
	for _, e := range installed {
		kbs = append(kbs, ParseKBID(e.Title))
	}
	assert.Contains(t, kbs, "KB5034441")
	assert.Contains(t, kbs, "KB5034763")
	assert.Contains(t, kbs, "KB2267602")

	// the kept KB5034441 entry is the newest (first seen)
	for _, e := range installed {
		if ParseKBID(e.Title) == "KB5034441" {
			assert.Equal(t, "/Date(1705334400000)/", e.Date)
		}
	}
}

func TestParseWindowsUpdateHistory_SingleObject(t *testing.T) {
	// PowerShell ConvertTo-Json emits a bare object (not an array) when the
	// collection has exactly one element.
	single := `{"Title":"2024-01 Cumulative Update (KB5034441)","Date":"/Date(1705334400000)/","Operation":1,"ResultCode":2,"UpdateID":"11111111-1111-1111-1111-111111111111","Categories":["Security Updates"]}`
	entries, err := ParseWindowsUpdateHistory(strings.NewReader(single))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "KB5034441", ParseKBID(entries[0].Title))
}

func TestParseWindowsUpdateHistoryClassificationAndRevision(t *testing.T) {
	record := `[{"Title":"2026-10 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5127648)",` +
		`"Date":"/Date(1705334400000)/","Operation":1,"ResultCode":2,"UpdateID":"43f0fc0f-a617-48ba-9bb1-0a4995bd53af",` +
		`"RevisionNumber":3,"Categories":["Windows 11","Security Updates"],"Classification":"Security Updates"}]`
	entries, err := ParseWindowsUpdateHistory(strings.NewReader(record))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, 3, entries[0].RevisionNumber)
	assert.Equal(t, "Security Updates", entries[0].Classification)
}

func TestParseKBID(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"2024-01 Cumulative Update for Windows Server 2022 (KB5034441)", "KB5034441"},
		{"Security Intelligence Update ... - KB2267602 (Version 1.405.0.0)", "KB2267602"},
		{"kb1234567 lower case", "KB1234567"},
		// Measured: Windows 11 26H2 pt-PT, ja-JP and fr-FR, and Windows Server
		// 2016 fr-FR, 2026-12-05 (Windows Update Agent titles).
		{"Atualização das Informações de Segurança do Microsoft Defender Antivirus - 2267602 KB (versão 1.463.622.0) - Canal atual (amplo)", "KB2267602"},
		{"Windows Security platform の更新プログラム - KB 5007651 (バージョン 10.0.29680.1000)", "KB5007651"},
		{"Mise à jour de la sélection disjointe pour Microsoft Defender Antivirus – 2267602 Ko (version 1.463.622.0) – Canal actuel (large)", "KB2267602"},
		{"Mise à jour pour Microsoft Defender Antivirus plateforme anti-programme malveillant – Ko4052623 (version 4.18.26100.4) – Canal actuel (large)", "KB4052623"},
		// Synthetic: a word that starts with "ko" and a version number are not a KB.
		{"Kontrollpaket 1.463.622.0", ""},
		{"Intel - Display - 27.20.100.9466", ""},
		{"", ""},
	}
	for _, tt := range tests {
		assert.Equalf(t, tt.want, ParseKBID(tt.input), "ParseKBID(%q)", tt.input)
	}
}

func TestClassifyUpdate(t *testing.T) {
	// a reported category wins
	assert.Equal(t, "Security Updates", ClassifyUpdate("Security Updates", "anything", ""))
	// The agent's classification wins over the title.
	assert.Equal(t, "Update Rollups", ClassifyUpdate("Update Rollups", "Windows Malicious Software Removal Tool x64 - v5.146 (KB890830)", ""))
	// empty categories fall back to title inference
	assert.Equal(t, "Update Rollups", ClassifyUpdate("", "2024-02 Cumulative Update for .NET Framework (KB5034763)", ""))
	assert.Equal(t, "Security Updates", ClassifyUpdate("", "2024-01 Security Update for Windows (KB5030219)", ""))
	assert.Equal(t, "Servicing Stack Updates", ClassifyUpdate("", "Servicing Stack Update for Windows (KB5031234)", ""))
	assert.Equal(t, "Drivers", ClassifyUpdate("", "Intel - Display driver", ""))
	assert.Equal(t, "", ClassifyUpdate("", "Some unrecognized update", ""))
}

// History entries carry no classification on the hosts measured, so the
// localized title, the KB and the servicing package are what classify them.
func TestClassifyUpdateLocalized(t *testing.T) {
	tests := []struct {
		name, title, cbsReleaseType, want string
	}{
		// Measured: Windows 10 22H2 build 19045.6466, 2026-12-05. The cumulative
		// update KB5071959 as installed on hosts in each language; the English
		// title of the same KB classifies as "Update Rollups".
		{"fr-FR cumulative", "2025-11 Mise à jour cumulative pour Windows 10 Version 22H2 pour les systèmes x64 (KB5071959)", "", "Update Rollups"},
		{"de-DE cumulative", "2025-11 Kumulatives Update für Windows 10 Version 22H2 für x64-basierte Systeme (KB5071959)", "", "Update Rollups"},
		{"es-ES cumulative", "2025-11 Actualización acumulativa para Windows 10 Version 22H2 para sistemas basados en x64 (KB5071959)", "", "Update Rollups"},
		{"pt-BR cumulative", "2025-11 Atualização Cumulativa do Windows 10 Version 22H2 para sistemas operacionais baseados em x64 (KB5071959)", "", "Update Rollups"},
		{"pt-PT cumulative", "2025-11 Atualização Cumulativa para Windows 10 Version 22H2 para Sistemas baseados em x64 (KB5071959)", "", "Update Rollups"},
		{"ja-JP cumulative", "2025-11 x64 ベース システム用 Windows 10 Version 22H2 の累積更新プログラム (KB5071959)", "", "Update Rollups"},
		// Measured: Windows 11 26H2 build 26300.9974 and Windows Server 2016
		// build 14393.9688, 2026-12-05. The agent classifies each of these
		// itself in a search; its answer is the expected value.
		{"de-DE 26H2 security update", "2026-11 Sicherheitsupdate (KB5132061) (26300.9974)", "", "Security Updates"},
		{"fr-FR 26H2 security update", "2026-11 Correctif de sécurité (KB5132061) (26300.9974)", "", "Security Updates"},
		{"es-ES 26H2 security update", "2026-11 Actualización de seguridad (KB5132061) (26300.9974)", "", "Security Updates"},
		{"pt-BR 26H2 security update", "2026-11 Atualização de Segurança (KB5132061) (26300.9974)", "", "Security Updates"},
		{"ja-JP 26H2 security update", "2026-11 セキュリティ パッチ (KB5132061) (26300.9974)", "", "Security Updates"},
		{"de-DE security intelligence", "Security Intelligence-Update für Microsoft Defender Antivirus – KB2267602 (Version 1.463.622.0) – Aktueller Kanal (Allgemein)", "", "Definition Updates"},
		{"fr-FR security intelligence", "Mise à jour de la sélection disjointe pour Microsoft Defender Antivirus – 2267602 Ko (version 1.463.622.0) – Canal actuel (large)", "", "Definition Updates"},
		{"pt-PT security intelligence", "Atualização das Informações de Segurança do Microsoft Defender Antivirus - 2267602 KB (versão 1.463.622.0) - Canal atual (amplo)", "", "Definition Updates"},
		{"es-ES security platform", "Actualización de Windows Security platform: KB5007651 (versión 10.0.29628.1000)", "", "Definition Updates"},
		{"en-GB security platform", "Update for Windows Security platform - KB5007651 (Version 10.0.29628.1000)", "", "Definition Updates"},
		{"es-ES antimalware platform", "Actualización para la plataforma antimalware Microsoft Defender Antivirus: KB4052623 (versión 4.18.26100.4) - Canal actual (ampliado)", "", "Definition Updates"},
		{"ja-JP malicious software removal tool", "悪意のあるソフトウェアの削除ツール x64 - v5.147 (KB890830)", "", "Update Rollups"},
		{"fr-FR servicing stack", "2026-11 Mise à jour de la pile de maintenance pour Windows Server 2016 pour les systèmes x64 (KB5131083)", "", "Servicing Stack Updates"},
		{"es-ES servicing stack", "2026-11 Actualización de pila de mantenimiento de Windows Server 2016 para sistemas basados en x64 (KB5131083)", "", "Servicing Stack Updates"},
		{"ja-JP servicing stack", "2026-11x64 ベース システム用 Windows Server 2016 サービス スタック更新プログラム (KB5131083)", "", "Servicing Stack Updates"},
		// The title is measured (Windows 10 22H2 fr-FR, 2026-12-05) and no
		// phrase names a classification in it. Synthetic: the manifest
		// releaseType paired with it ("Security Update", as the cumulative
		// update manifests measured on the same host say).
		{"fr-FR ESU preparation package from the manifest", "2026-09 Pack de préparation des licences des mises à jour de sécurité étendue pour Windows 10 Version 22H2 pour les systèmes avec processeur x64 (KB5126256)", "Security Update", "Security Updates"},
		// Synthetic: neither the title nor a manifest names one.
		{"nothing to go on", "2026-09 Pack de préparation (KB5126256)", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ClassifyUpdate("", tt.title, tt.cbsReleaseType))
		})
	}
	// The agent's own classification still wins over all of it.
	assert.Equal(t, "Security Updates", ClassifyUpdate("Security Updates", "2025-11 Mise à jour cumulative pour Windows 10 Version 22H2 pour les systèmes x64 (KB5071959)", "Update"))
}

func TestOperationName(t *testing.T) {
	assert.Equal(t, "Installation", OperationName(UpdateOperationInstallation))
	assert.Equal(t, "Uninstallation", OperationName(UpdateOperationUninstallation))
	assert.Equal(t, "", OperationName(0))
}

// IsOperatingSystemUpdate is what makes os.lastUpdate mean patch state on
// Windows. A .NET or Office entry counted as an operating system update reports
// a host years behind on Windows as patched, and an operating system update
// rejected reports a patched host as unknown.
func TestIsOperatingSystemUpdate(t *testing.T) {
	tests := []struct {
		name           string
		title          string
		categories     []string
		classification string
		want           bool
	}{
		{
			name:  "cumulative update",
			title: "2026-08 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5063878)",
			want:  true,
		},
		{
			name:  "security update for the OS",
			title: "2024-01 Security Update for Windows Server 2022 for x64-based Systems (KB5034439)",
			want:  true,
		},
		{
			name:  "servicing stack update",
			title: "2024-01 Servicing Stack Update for Windows Server 2022 for x64-based Systems (KB5034865)",
			want:  true,
		},
		{
			name:  "feature update names no product clause",
			title: "Feature update to Windows 11, version 24H2",
			want:  true,
		},
		{
			// The title names the Windows release it targets, which is why a
			// plain search for "Windows" in the title is the wrong test.
			name:  "dotnet framework names Windows but patches dotnet",
			title: "Security Update for Microsoft .NET Framework 4.8 for Windows Server 2019 (KB5034619)",
			want:  false,
		},
		{
			name:  "dotnet core",
			title: "Microsoft .NET Core 3.1.32 Update for x64 Client (KB5013624)",
			want:  false,
		},
		{
			name:  "office",
			title: "Update for Microsoft Office 2019 (KB4484552)",
			want:  false,
		},
		{
			// Not the signature stream the classification drops: this is the
			// engine, and its title would otherwise pass the Windows test.
			name:  "defender platform update",
			title: "Update for Windows Defender Antivirus antimalware platform - KB4052623",
			want:  false,
		},
		{
			name:  "malicious software removal tool",
			title: "Windows Malicious Software Removal Tool x64 - v5.121 (KB890830)",
			want:  false,
		},
		{
			name:           "definition update by classification",
			title:          "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602",
			categories:     []string{"Definition Updates"},
			classification: "Definition Updates",
			want:           false,
		},
		{
			name:           "driver",
			title:          "Intel - System - 10.1.1.38",
			categories:     []string{"Drivers"},
			classification: "Drivers",
			want:           false,
		},
		{
			// The title alone passes the Windows product test; only the
			// classification marks it as a driver, and the product category
			// listed first must not hide it.
			name:           "driver whose first category is a product",
			title:          "2026-10 Update for Windows 11 Version 25H2 for x64-based Systems",
			categories:     []string{"Windows 11", "Drivers"},
			classification: "Drivers",
			want:           false,
		},
		{
			name:  "edge",
			title: "Microsoft Edge-Stable Channel Version 120 Update",
			want:  false,
		},
		{
			// The product category rejects it even when the title alone would
			// have passed.
			name:       "product category overrides a passing title",
			title:      "2024-01 Security Update for Windows Server 2022 for x64-based Systems (KB5034439)",
			categories: []string{"Security Updates", "Microsoft .NET Framework"},
			want:       false,
		},
		{
			name:       "os product category alongside a classification",
			title:      "2026-08 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5063878)",
			categories: []string{"Security Updates", "Windows 11"},
			want:       true,
		},
		{
			name:  "24H2 cumulative update has no for clause",
			title: "2026-10 Security Update (KB5127648) (26200.9711)",
			want:  true,
		},
		{
			name:  "24H2 hotpatch September",
			title: "2026-09 Security Update (Hotpatch capable) (KB5129241) (26200.9448)",
			want:  true,
		},
		{
			name:  "24H2 hotpatch November",
			title: "2026-11 Security Update (Hotpatch capable) (KB5132043) (26200.9911)",
			want:  true,
		},
		{
			name:  "dotnet framework without trailing build",
			title: "2026-10 .NET Framework Security Update (KB5127690)",
			want:  false,
		},
		{
			name:  "security update without trailing build",
			title: "2026-10 Security Update (KB5127648)",
			want:  false,
		},
		{
			name:       "windows security platform",
			title:      "Update for Windows Security platform - KB5007651 (Version 10.0.29680.1000) - Current Channel (Broad)",
			categories: []string{"Windows Security platform"},
			want:       false,
		},
		{
			name:  "defender antimalware platform current channel",
			title: "Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.26100.4) - Current Channel (Broad)",
			want:  false,
		},
		{
			name:  "malicious software removal tool v5.146",
			title: "Windows Malicious Software Removal Tool x64 - v5.146 (KB890830)",
			want:  false,
		},
		{
			name:  "audio driver update",
			title: "Microsoft Corporation AudioProcessingObject Driver Update (1.0.4.7057)",
			want:  false,
		},
		{
			name:  "security intelligence update current channel",
			title: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.463.43.0) - Current Channel (Broad)",
			want:  false,
		},
		{
			name:  "title naming no product",
			title: "Some vendor tool 1.2.3",
			want:  false,
		},
		{
			name:  "empty title",
			title: "",
			want:  false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, IsOperatingSystemUpdate(OSUpdateCandidate{Categories: test.categories, Classification: test.classification, Title: test.title}))
		})
	}
}

// The title rule is the fallback for entries without a servicing package, so it
// has to hold in each language on its own. The titles are measured (Windows 10
// 22H2 and Windows Server 2016/2022, 2026-12-05); an entry without CBSPackage
// is synthetic, every measured operating system update had one.
func TestIsOperatingSystemUpdateLocalizedTitles(t *testing.T) {
	tests := []struct {
		title string
		want  bool
	}{
		{"2025-11 Mise à jour cumulative pour Windows 10 Version 22H2 pour les systèmes x64 (KB5071959)", true},
		{"2025-11 Kumulatives Update für Windows 10 Version 22H2 für x64-basierte Systeme (KB5071959)", true},
		{"2025-11 Actualización acumulativa para Windows 10 Version 22H2 para sistemas basados en x64 (KB5071959)", true},
		{"2025-11 Atualização Cumulativa do Windows 10 Version 22H2 para sistemas operacionais baseados em x64 (KB5071959)", true},
		{"2025-11 Atualização Cumulativa para Windows 10 Version 22H2 para Sistemas baseados em x64 (KB5071959)", true},
		{"2025-11 x64 ベース システム用 Windows 10 Version 22H2 の累積更新プログラム (KB5071959)", true},
		{"2026-11 Sicherheitsupdate (KB5132061) (26300.9974)", true},
		{"2026-09 Pack de préparation des licences des mises à jour de sécurité étendue pour Windows 10 Version 22H2 pour les systèmes avec processeur x64 (KB5126256)", true},
		{"2026-11 セキュリティ パッチ (KB5131080) (26100.33822)", true},
		{"2026-11 Actualización de pila de mantenimiento de Windows Server 2016 para sistemas basados en x64 (KB5131083)", true},
		{"2022-08 Security Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5012170)", true},
		{"2026-11 Actualización acumulativa para Microsoft server operating system version 21H2 para sistemas basados enx64(KB5131090)", true},
		{"2026-10 Mise à jour cumulative de .NET Framework 3.5, 4.8 et 4.8.1 Windows 10 Version 22H2 pour x64 (KB5128925)", false},
		{"2026-10 x64 (KB5128925) 向け Windows 10 Version 22H2 用 .NET Framework 3.5、4.8 および 4.8.1 の累積的な更新プログラム", false},
		{"2026-10 .NET Framework Sicherheitsupdate (KB5127694)", false},
		{"Outil de suppression de logiciels malveillants Windows x64 - v5.147 (KB890830)", false},
		{"Herramienta de eliminación de software malintencionado de Windows x64, v5.147 (KB890830)", false},
		{"Ferramenta de Remoção de Software Mal-intencionado do Windows x64 - v5.147 (KB890830)", false},
		{"Mise à jour de la sélection disjointe pour Microsoft Defender Antivirus – 2267602 Ko (version 1.463.622.0) – Canal actuel (large)", false},
		{"Actualización de Windows Security platform: KB5007651 (versión 10.0.29628.1000)", false},
	}
	for _, tt := range tests {
		t.Run(tt.title, func(t *testing.T) {
			assert.Equal(t, tt.want, IsOperatingSystemUpdate(OSUpdateCandidate{Title: tt.title}))
		})
	}
}

// The servicing package decides for a title no rule reads, and a package does
// not override the products that are never the operating system.
func TestIsOperatingSystemUpdateServicingPackage(t *testing.T) {
	// The title is measured (Windows 10 22H2 fr-FR, 2026-12-05) and names no
	// product the title rule reads. Synthetic: the package name paired with it,
	// in the Package_for_KBnnn shape measured on the same host.
	winre := OSUpdateCandidate{
		Title:          "2026-10 Windows Recovery Environment Mettre à jour (KB5131595)",
		CBSPackage:     "Package_for_KB5131595~31bf3856ad364e35~amd64~~19041.6328.1.2",
		CBSReleaseType: "Update",
	}
	assert.True(t, IsOperatingSystemUpdate(winre))
	winre.CBSPackage, winre.CBSReleaseType = "", ""
	assert.False(t, IsOperatingSystemUpdate(winre))

	// Synthetic: a .NET title with a package still is not the operating system.
	assert.False(t, IsOperatingSystemUpdate(OSUpdateCandidate{
		Title:      "2026-10 Mise à jour cumulative de .NET Framework 3.5, 4.8 et 4.8.1 Windows 10 Version 22H2 pour x64 (KB5128925)",
		CBSPackage: "Package_for_KB5128925~31bf3856ad364e35~amd64~~10.0.4798.2",
	}))
}

// os.lastUpdate on real histories: on every host the cumulative update
// KB5071959 was installed after the system language was switched, so its
// history entry carries the localized title, while the earlier KB5066791 entry
// is English. The newest operating system update is KB5071959 in every
// language.
func TestNewestOperatingSystemUpdateLocalizedHistory(t *testing.T) {
	tests := []struct {
		file    string
		newest  string
		kb      string
		classif string
	}{
		// Measured: Windows 10 22H2 build 19045.6466, 2026-12-05, output of
		// WINDOWS_QUERY_UPDATE_HISTORY. The expected install time is the
		// history entry's Date as the Windows Update Agent COM API reports it.
		{"update_history_win10-22h2-fr-FR.json", "2026-12-05T22:45:24Z", "KB5071959", "Update Rollups"},
		{"update_history_win10-22h2-fr-CA.json", "2026-12-05T22:45:20Z", "KB5071959", "Update Rollups"},
		{"update_history_win10-22h2-de-DE.json", "2026-12-05T22:47:39Z", "KB5071959", "Update Rollups"},
		{"update_history_win10-22h2-es-ES.json", "2026-12-05T22:47:55Z", "KB5071959", "Update Rollups"},
		{"update_history_win10-22h2-pt-BR.json", "2026-12-05T22:45:55Z", "KB5071959", "Update Rollups"},
		{"update_history_win10-22h2-pt-PT.json", "2026-12-05T22:45:24Z", "KB5071959", "Update Rollups"},
		{"update_history_win10-22h2-ja-JP.json", "2026-12-05T22:48:23Z", "KB5071959", "Update Rollups"},
		{"update_history_win10-22h2-en-GB.json", "2026-12-05T22:47:26Z", "KB5071959", "Update Rollups"},
		// Measured: Windows 11 26H2 build 26300.9974 de-DE, 2026-12-05. The
		// manifest of the current cumulative update is not in the servicing
		// directory; the package is found by its InstallLocation.
		{"update_history_win11-26h2-de-DE.json", "2026-12-05T22:06:21Z", "KB5132061", "Security Updates"},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			f, err := os.Open("./testdata/" + tt.file)
			require.NoError(t, err)
			defer f.Close()
			history, err := ParseWindowsUpdateHistory(f)
			require.NoError(t, err)

			var candidates []OSUpdateCandidate
			found := false
			for _, e := range FilterInstalledHistory(history) {
				candidates = append(candidates, OSUpdateCandidate{
					Categories:     e.Categories,
					Classification: e.Classification,
					Title:          e.Title,
					CBSPackage:     e.CBSPackage,
					CBSReleaseType: e.CBSReleaseType,
					Date:           powershell.PSJsonTimestamp(e.Date),
				})
				if ParseKBID(e.Title) == tt.kb {
					found = true
					assert.NotEmpty(t, e.CBSPackage, "servicing package of %s", tt.kb)
					assert.Equal(t, tt.classif, ClassifyUpdate(e.Classification, e.Title, e.CBSReleaseType))
				}
			}
			require.True(t, found, "history has %s", tt.kb)
			want, err := time.Parse(time.RFC3339, tt.newest)
			require.NoError(t, err)
			assert.Equal(t, want, NewestOperatingSystemUpdate(candidates).UTC())
		})
	}
}

// cbsOSPackagePattern runs in PowerShell; .NET regular expressions read it the
// same way Go's do.
func TestCBSOSPackagePattern(t *testing.T) {
	re := regexp.MustCompile(cbsOSPackagePattern)
	// Measured: package names in the CBS store of Windows 10 22H2 and Windows
	// 11 26H2, 2026-12-05.
	for _, name := range []string{
		"Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.6466.1.0",
		"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9974.1.23",
		"Package_for_ServicingStack_6465~31bf3856ad364e35~amd64~~19041.6465.1.0",
		"Package_for_KB5072653~31bf3856ad364e35~amd64~~19041.6578.1.2",
		"Package_for_KB5121794~31bf3856ad364e35~amd64~~26100.9544.1.2",
	} {
		assert.True(t, re.MatchString(name), name)
	}
	for _, name := range []string{
		"Package_for_DotNetRollup~31bf3856ad364e35~amd64~~10.0.4798.2",
		"Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.10008.1",
		"Microsoft-Windows-ServicingStack-Base-Package~31bf3856ad364e35~amd64~en-US~10.0.19041.1",
	} {
		assert.False(t, re.MatchString(name), name)
	}
	// Synthetic: the numbered per-KB packages of older releases.
	assert.True(t, re.MatchString("Package_12_for_KB5034439~31bf3856ad364e35~amd64~~20348.2227.1.6"))
	assert.Contains(t, WINDOWS_QUERY_UPDATE_HISTORY, cbsOSPackagePattern)
}

func TestTitleProduct(t *testing.T) {
	tests := []struct{ title, want string }{
		{"2026-08 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5063878)", "Windows 11 Version 24H2"},
		{"Security Update for Microsoft .NET Framework 4.8 for Windows Server 2019 (KB5034619)", "Microsoft .NET Framework 4.8"},
		{"Update for Microsoft Office 2019 (KB4484552)", "Microsoft Office 2019"},
		{"Feature update to Windows 11, version 24H2", ""},
		{"", ""},
		// Measured: Windows 10 22H2 build 19045.6466, 2026-12-05.
		{"2025-11 Mise à jour cumulative pour Windows 10 Version 22H2 pour les systèmes x64 (KB5071959)", "Windows 10 Version 22H2"},
		{"2025-11 Kumulatives Update für Windows 10 Version 22H2 für x64-basierte Systeme (KB5071959)", "Windows 10 Version 22H2"},
		{"2025-11 Actualización acumulativa para Windows 10 Version 22H2 para sistemas basados en x64 (KB5071959)", "Windows 10 Version 22H2"},
		{"2025-11 Atualização Cumulativa do Windows 10 Version 22H2 para sistemas operacionais baseados em x64 (KB5071959)", "Windows 10 Version 22H2"},
		{"2025-11 x64 ベース システム用 Windows 10 Version 22H2 の累積更新プログラム (KB5071959)", "Windows 10 Version 22H2"},
		// Synthetic: " de " before a lower-case word joins words, it does not
		// introduce the product.
		{"Actualización de seguridad para Windows Server 2016 para sistemas basados en x64 (KB5131291)", "Windows Server 2016"},
		{"Pack de préparation pour Windows 10 Version 22H2 (KB5126256)", "Windows 10 Version 22H2"},
		{"2025-06 Actualización de Windows 10 Version 22H2 para sistemas basados en x64 (KB5001716)", "Windows 10 Version 22H2"},
		{"Windows 10 Version 22H2 x64 用 Microsoft .NET Framework 4.8.1 (KB5011048)", "Microsoft .NET Framework 4.8.1"},
		// Measured: Windows Server 2022, 2026-12-05. Server 2022 names itself
		// "Microsoft server operating system".
		{"2022-08 Security Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5012170)", "Microsoft server operating system version 21H2"},
	}

	for _, test := range tests {
		t.Run(test.title, func(t *testing.T) {
			assert.Equal(t, test.want, titleProduct(test.title))
		})
	}
}

func TestUpdateHistoryQueryStopsOnError(t *testing.T) {
	// GetTotalHistoryCount failing without this leaves $count null, the
	// $count -gt 0 guard false, and an empty history: a host whose update
	// agent could not be reached reports that nothing was ever installed.
	assert.Contains(t, WINDOWS_QUERY_UPDATE_HISTORY, "$ErrorActionPreference='Stop'")
}

func TestParseWUAResults(t *testing.T) {
	t.Run("both dates set", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader(`{"LastSearchSuccessDate":"2026-10-19 06:25:42","LastInstallationSuccessDate":"2026-10-19 06:25:56"}`))
		require.NoError(t, err)
		require.NotNil(t, res.LastSearchSuccess)
		require.NotNil(t, res.LastInstallationSuccess)
		assert.Equal(t, time.Date(2026, 10, 19, 6, 25, 42, 0, time.UTC), *res.LastSearchSuccess)
		assert.Equal(t, time.Date(2026, 10, 19, 6, 25, 56, 0, time.UTC), *res.LastInstallationSuccess)
		assert.Equal(t, time.UTC, res.LastSearchSuccess.Location())
	})
	t.Run("null dates", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader(`{"LastSearchSuccessDate":null,"LastInstallationSuccessDate":null}`))
		require.NoError(t, err)
		assert.Nil(t, res.LastSearchSuccess)
		assert.Nil(t, res.LastInstallationSuccess)
	})
	t.Run("one null one set", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader(`{"LastSearchSuccessDate":"2026-01-02 03:04:05","LastInstallationSuccessDate":null}`))
		require.NoError(t, err)
		require.NotNil(t, res.LastSearchSuccess)
		assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), *res.LastSearchSuccess)
		assert.Nil(t, res.LastInstallationSuccess)
	})
	t.Run("missing keys", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader(`{}`))
		require.NoError(t, err)
		assert.Nil(t, res.LastSearchSuccess)
		assert.Nil(t, res.LastInstallationSuccess)
	})
	t.Run("byte order mark and CRLF", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader("\xef\xbb\xbf{\"LastSearchSuccessDate\":\"2026-10-19 06:25:42\",\"LastInstallationSuccessDate\":null}\r\n"))
		require.NoError(t, err)
		require.NotNil(t, res.LastSearchSuccess)
		assert.Equal(t, time.Date(2026, 10, 19, 6, 25, 42, 0, time.UTC), *res.LastSearchSuccess)
		assert.Nil(t, res.LastInstallationSuccess)
	})
	t.Run("scan success from event log", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader("\xef\xbb\xbf{\"LastSearchSuccessDate\":null,\"LastInstallationSuccessDate\":null,\"LastScanSuccess\":\"2026-10-20 08:09:10\"}\r\n"))
		require.NoError(t, err)
		assert.Nil(t, res.LastSearchSuccess)
		require.NotNil(t, res.LastScanSuccess)
		assert.Equal(t, time.Date(2026, 10, 20, 8, 9, 10, 0, time.UTC), *res.LastScanSuccess)
	})
	t.Run("scan success null or absent", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader(`{"LastSearchSuccessDate":"2026-01-02 03:04:05","LastScanSuccess":null}`))
		require.NoError(t, err)
		assert.Nil(t, res.LastScanSuccess)
		res, err = ParseWUAResults(strings.NewReader(`{"LastSearchSuccessDate":"2026-01-02 03:04:05"}`))
		require.NoError(t, err)
		assert.Nil(t, res.LastScanSuccess)
	})
	t.Run("unparseable scan time", func(t *testing.T) {
		_, err := ParseWUAResults(strings.NewReader(`{"LastScanSuccess":"soon"}`))
		assert.Error(t, err)
	})
	t.Run("scan failure fields", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader("\xef\xbb\xbf{\"LastScanFailure\":\"2026-10-20 09:10:11\",\"LastScanFailureCode\":\"0x80240438\"}\r\n"))
		require.NoError(t, err)
		require.NotNil(t, res.LastScanFailure)
		assert.Equal(t, time.Date(2026, 10, 20, 9, 10, 11, 0, time.UTC), *res.LastScanFailure)
		assert.Equal(t, "0x80240438", res.LastScanFailureCode)
	})
	t.Run("scan failure null or absent", func(t *testing.T) {
		res, err := ParseWUAResults(strings.NewReader(`{"LastScanFailure":null,"LastScanFailureCode":null}`))
		require.NoError(t, err)
		assert.Nil(t, res.LastScanFailure)
		assert.Equal(t, "", res.LastScanFailureCode)
		res, err = ParseWUAResults(strings.NewReader(`{}`))
		require.NoError(t, err)
		assert.Nil(t, res.LastScanFailure)
		assert.Equal(t, "", res.LastScanFailureCode)
	})
	t.Run("unparseable scan failure time", func(t *testing.T) {
		_, err := ParseWUAResults(strings.NewReader(`{"LastScanFailure":"later"}`))
		assert.Error(t, err)
	})
	t.Run("malformed json", func(t *testing.T) {
		_, err := ParseWUAResults(strings.NewReader(`{"LastSearchSuccessDate":`))
		assert.Error(t, err)
	})
	t.Run("empty output", func(t *testing.T) {
		_, err := ParseWUAResults(strings.NewReader(""))
		assert.Error(t, err)
	})
	t.Run("unparseable date", func(t *testing.T) {
		_, err := ParseWUAResults(strings.NewReader(`{"LastSearchSuccessDate":"yesterday"}`))
		assert.Error(t, err)
	})
}

// The COM dates must not be converted: a COM DateTime with Kind=Unspecified
// would be shifted by the host offset. Event log times are local DateTimes and
// must be converted, exactly once.
func TestWUAResultsQueryTimeZones(t *testing.T) {
	assert.NotContains(t, WINDOWS_QUERY_WUA_RESULTS, "ToLocalTime")
	assert.Contains(t, WINDOWS_QUERY_WUA_RESULTS, "'yyyy-MM-dd HH:mm:ss'")
	// one conversion for the success time, one for the failure time
	assert.Equal(t, 2, strings.Count(WINDOWS_QUERY_WUA_RESULTS, "ToUniversalTime"))
	assert.Equal(t, 2, strings.Count(WINDOWS_QUERY_WUA_RESULTS, "$e.TimeCreated.ToUniversalTime()"))
}

// Only scans of the OS update services count; Store and flighting channels
// log event 26 too.
func TestWUAResultsQueryFiltersOSServices(t *testing.T) {
	q := WINDOWS_QUERY_WUA_RESULTS
	for _, guid := range []string{
		"9482f4b4-e343-43b6-b170-9a65bc822c77",
		"7971f918-a847-4430-9279-4a52d1efe18d",
		"3da21691-e39d-4da6-8a4b-b43877bcb1b7",
	} {
		// the log writes the GUID lower-case in braces; XPath compares case-sensitively
		assert.Contains(t, q, "Data[@Name='serviceGuid']='{"+guid+"}'")
		assert.Contains(t, q, "Data[@Name='serviceGuid']='{"+strings.ToUpper(guid)+"}'")
	}
	assert.NotContains(t, q, "855e8a7c-ecb4-4ca3-b045-1dfa50104289")
	assert.NotContains(t, q, "8b24b027-1dee-babb-9a95-3517dfb9c552")
	assert.NotContains(t, q, "855E8A7C-ECB4-4CA3-B045-1DFA50104289")
	assert.NotContains(t, q, "8B24B027-1DEE-BABB-9A95-3517DFB9C552")
	assert.Contains(t, q, "Microsoft-Windows-WindowsUpdateClient/Operational")
	// one server-side filtered lookup per event id, newest match only
	assert.Equal(t, 2, strings.Count(q, "Get-WinEvent"))
	assert.Equal(t, 2, strings.Count(q, "-MaxEvents 1 "))
	assert.Equal(t, 2, strings.Count(q, "-FilterXPath"))
	assert.Contains(t, q, "*[System[EventID=26]] and *[EventData[")
	assert.Contains(t, q, "*[System[EventID=25]] and *[EventData[")
	assert.NotContains(t, q, "-MaxEvents 200")
	assert.NotContains(t, q, "FilterHashtable")
	// no loop over events, and the event XML is read once, for the failure code only
	assert.NotContains(t, q, "foreach ($e ")
	assert.Equal(t, 1, strings.Count(q, "ToXml()"))
	assert.Contains(t, q, "'errorCode'")
	assert.Contains(t, q, `"LastScanFailure" = $fail`)
	assert.Contains(t, q, `"LastScanFailureCode" = $failCode`)
	assert.Contains(t, q, "-ErrorAction SilentlyContinue")
	for _, r := range q {
		assert.Less(t, r, rune(128), "script must be ASCII")
	}
}

// On a 25H2 hotpatch host the newest OS update must win over a newer Windows
// Security platform update.
func TestNewestOperatingSystemUpdate(t *testing.T) {
	d := func(m time.Month, day int) *time.Time {
		v := time.Date(2026, m, day, 17, 0, 0, 0, time.UTC)
		return &v
	}
	platform := OSUpdateCandidate{Title: "Update for Windows Security platform - KB5007651 (Version 10.0.29680.1000) - Current Channel (Broad)", Categories: []string{"Windows Security platform"}, Date: d(10, 30)}
	oct := OSUpdateCandidate{Title: "2026-10 Security Update (KB5127648) (26200.9711)", Date: d(10, 14)}
	nov := OSUpdateCandidate{Title: "2026-11 Security Update (Hotpatch capable) (KB5132043) (26200.9911)", Date: d(11, 12)}

	assert.Equal(t, *d(11, 12), NewestOperatingSystemUpdate([]OSUpdateCandidate{platform, oct, nov}))
	assert.Equal(t, *d(10, 14), NewestOperatingSystemUpdate([]OSUpdateCandidate{platform, oct}))

	nilDate := nov
	nilDate.Date = nil
	zeroDate := nov
	zeroDate.Date = &time.Time{}
	assert.Equal(t, *d(10, 14), NewestOperatingSystemUpdate([]OSUpdateCandidate{nilDate, zeroDate, oct}))
	assert.True(t, NewestOperatingSystemUpdate([]OSUpdateCandidate{platform, nilDate}).IsZero())
	assert.True(t, NewestOperatingSystemUpdate(nil).IsZero())
}
