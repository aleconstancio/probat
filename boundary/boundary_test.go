// Package boundary enforces Probat's architectural, dependency, and naming laws as tests.
package boundary

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/aleconstancio/probat"

var allowedExternalPrefixes = []string{
	"github.com/DATA-DOG/go-sqlmock",
	"github.com/jackc/pgx",
	"gopkg.in/yaml.v3",
}

var stdlibShadowNames = map[string]bool{
	"context": true,
	"errors":  true,
	"http":    true,
	"json":    true,
	"log":     true,
	"time":    true,
	"sync":    true,
	"strings": true,
	"metrics": true,
	"testing": true,
}

var pgxAllowedDirs = map[string]bool{
	"engine/enginepg": true,
	"ledger/ledgerpg": true,
}

func TestArchitectureAndNamingLaws(t *testing.T) {
	root := repoRoot(t)
	var violations []string
	pkgNames := make(map[string]string) // pkgName -> dir
	dirDoc := make(map[string]bool)
	dirNonMain := make(map[string]bool)

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			if name := d.Name(); strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		dir := "."
		if i := strings.LastIndex(rel, "/"); i >= 0 {
			dir = rel[:i]
		}
		isTest := strings.HasSuffix(rel, "_test.go")

		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments|parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		pkgName := f.Name.Name

		if !isTest && pkgName != "main" {
			dirNonMain[dir] = true
			if f.Doc != nil && strings.Contains(f.Doc.Text(), "Package "+pkgName) {
				dirDoc[dir] = true
			}

			// Rule 2: global package-name uniqueness.
			if prevDir, exists := pkgNames[pkgName]; exists && prevDir != dir {
				violations = append(violations, fmt.Sprintf("%s: duplicate package name %q (already declared in %s)", rel, pkgName, prevDir))
			} else {
				pkgNames[pkgName] = dir
			}

			// Rule 3: zero stdlib-shadowing package names.
			if stdlibShadowNames[pkgName] {
				violations = append(violations, fmt.Sprintf("%s: package name %q shadows Go stdlib", rel, pkgName))
			}

			// Rule 4: dir == package name for non-root, non-main packages.
			if dir != "." && filepath.Base(dir) != pkgName {
				violations = append(violations, fmt.Sprintf("%s: directory %q != package name %q", rel, filepath.Base(dir), pkgName))
			}
		}

		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}

			// Rule 1: root, jcs, and ledger import stdlib (and module root for ledger) only.
			if dir == "." && !isTest && !isStdlib(imp) {
				violations = append(violations, fmt.Sprintf("%s: root package probat must import stdlib only, found %q", rel, imp))
			}
			if (dir == "jcs") && !isTest && !isStdlib(imp) {
				violations = append(violations, fmt.Sprintf("%s: package jcs must import stdlib only, found %q", rel, imp))
			}
			if dir == "ledger" && !isTest && !isStdlib(imp) && !isUnder(imp, modulePath) {
				violations = append(violations, fmt.Sprintf("%s: package ledger must not import external deps, found %q", rel, imp))
			}

			// Rule 5: external imports must be in strict allowlist.
			if !isStdlib(imp) && !isUnder(imp, modulePath) && !isAllowedExternal(imp) {
				violations = append(violations, fmt.Sprintf("%s: unapproved external dependency %q", rel, imp))
			}

			// Rule 6: leaf isolation for pgx.
			if isUnder(imp, "github.com/jackc/pgx") && !pgxAllowedDirs[dir] {
				violations = append(violations, fmt.Sprintf("%s: pgx import outside allowed leaf adapters (%q)", rel, dir))
			}

			// Rule 7: engine/ must remain free of net/http.
			if dir == "engine" && imp == "net/http" {
				violations = append(violations, fmt.Sprintf("%s: %s must not import %q", rel, dir, imp))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Rule 8: every non-main package must have a Package doc comment.
	for dir := range dirNonMain {
		if !dirDoc[dir] {
			violations = append(violations, fmt.Sprintf("%s: missing '// Package %s' doc comment", dir, filepath.Base(dir)))
		}
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("architecture boundary violations (%d):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func isAllowedExternal(imp string) bool {
	for _, prefix := range allowedExternalPrefixes {
		if isUnder(imp, prefix) {
			return true
		}
	}
	return false
}

func isUnder(path, base string) bool {
	return path == base || strings.HasPrefix(path, base+"/")
}

func isStdlib(importPath string) bool {
	first, _, _ := strings.Cut(importPath, "/")
	return !strings.Contains(first, ".")
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
