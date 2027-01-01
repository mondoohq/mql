// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
)

var _ Decoder = &CnqueryBOM{}

type CnqueryBOM struct {
	opts renderOpts
}

func (s *CnqueryBOM) ApplyOptions(opts ...renderOption) {
	for _, opt := range opts {
		opt(&s.opts)
	}
}

func (ccx *CnqueryBOM) Convert(bom *Sbom) (any, error) {
	// nothing to do, the cnquery BOM is already in the correct format
	return bom, nil
}

func (ccx *CnqueryBOM) Render(output io.Writer, bom *Sbom) error {
	if !ccx.opts.IncludeEvidence {
		// if we do not include evidence, we remove all evidence from the BOM
		for _, pkg := range bom.Packages {
			pkg.EvidenceList = nil
		}
	}

	if !ccx.opts.IncludeCPE {
		// if we do not include CPE, we remove all CPE from the BOM
		for _, pkg := range bom.Packages {
			pkg.Cpes = nil
		}

		if bom.Asset != nil && bom.Asset.Platform != nil {
			bom.Asset.Platform.Cpes = nil
		}
	}

	enc := json.NewEncoder(output)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

func (ccx *CnqueryBOM) Parse(r io.ReadSeeker) (*Sbom, error) {
	var s Sbom
	err := json.NewDecoder(r).Decode(&s)
	if err != nil {
		return nil, err
	}

	// Test if the SBOM has a valid structure
	if s.Asset == nil {
		return nil, fmt.Errorf("unable to parse cnquery SBOM: missing asset information")
	}
	if s.Asset.Platform == nil {
		s.Asset.Platform = &Platform{}
	}
	s.Packages = slices.DeleteFunc(s.Packages, func(pkg *Package) bool { return pkg == nil })
	s.HistoricalPackages = slices.DeleteFunc(s.HistoricalPackages, func(pkg *HistoricalPackage) bool { return pkg == nil })

	return &s, nil
}
