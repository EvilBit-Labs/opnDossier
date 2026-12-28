// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// licenseHeader opens every Go source file. Contributions come in under DCO
// with no copyright assignment, so the holder is the contributors as a group.
const licenseHeader = "// Copyright The opnDossier Authors\n// SPDX-License-Identifier: Apache-2.0\n\n"

// TestGoFilesCarryLicenseHeader is the gate for the per-file copyright and
// license statements. It is a test and not the goheader linter because that
// linter's fix, which `just format` and pre-commit run, replaces a file's
// leading comment with the header, deleting a package comment.
func TestGoFilesCarryLicenseHeader(t *testing.T) {
	t.Parallel()

	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			// Dot directories and build output hold no source of ours.
			name := d.Name()
			if path != "." && (strings.HasPrefix(name, ".") || name == "dist" || name == "site" || name == "bin") {
				return filepath.SkipDir
			}

			return nil
		}

		if filepath.Ext(path) != ".go" {
			return nil
		}

		//nolint:gosec // The path comes from walking the repository, not from input.
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		if !strings.HasPrefix(string(data), licenseHeader) {
			t.Errorf("%s does not start with the license header followed by a blank line", path)
		}

		return nil
	})
	require.NoError(t, err)
}
