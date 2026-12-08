// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mycnf

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// probeFiles returns a FileProbe that reports the given paths as regular
// files and everything else as absent.
func probeFiles(paths ...string) FileProbe {
	return func(p string) (bool, bool) {
		for _, x := range paths {
			if x == p {
				return true, false
			}
		}
		return false, false
	}
}

func TestDetectFlavorUsrBin(t *testing.T) {
	// Measured: Alpine 3.25, mariadb 11.8.10, 2026-12-05. The package installs
	// /usr/bin/mariadbd and /usr/bin/mysqld -> mariadbd, nothing in /usr/sbin.
	alpine := probeFiles("/usr/bin/mariadbd", "/usr/bin/mysqld")
	assert.Equal(t, FlavorMariaDB, DetectFlavor(&Conf{}, alpine, nil))
	assert.Equal(t, FlavorMariaDB, DetectFlavor(&Conf{}, alpine, banner(FlavorMariaDB)))

	// Synthetic: a mysqld in /usr/bin alone is a server whose banner names
	// the product; no target showed this.
	mysqldOnly := probeFiles("/usr/bin/mysqld")
	assert.Equal(t, FlavorMySQL, DetectFlavor(&Conf{}, mysqldOnly, banner(FlavorMySQL)))
	assert.Equal(t, FlavorMariaDB, DetectFlavor(&Conf{}, mysqldOnly, banner(FlavorMariaDB)))

	// Synthetic: client tools in /usr/bin are not a server.
	assert.Equal(t, "", DetectFlavor(&Conf{}, probeFiles("/usr/bin/mariadb", "/usr/bin/mysql"), banner("")))
}

// Measured: Solaris 11.4.86, database/mysql-80 8.0.43 and database/mysql-84
// 8.4.6 from IPS, 2026-12-05: each server under /usr/mysql/<version>/bin.
func TestDetectFlavorSolaris(t *testing.T) {
	for _, bin := range []string{"/usr/mysql/8.0/bin/mysqld", "/usr/mysql/8.4/bin/mysqld"} {
		assert.Equal(t, FlavorMySQL, DetectFlavor(&Conf{}, probeFiles(bin), banner(FlavorMySQL)), bin)
	}
}
