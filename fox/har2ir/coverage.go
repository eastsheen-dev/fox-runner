package har2ir

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/eastsheen-dev/fox-runner/fox/catalog"
)

type coverage struct {
	cases     map[string][]string
	sub       map[string]*Subcase
	selectors map[string]map[string]string
}

func registeredIDs(dir string) (map[string]bool, error) {
	ids := map[string]bool{}
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, "zz_register_gen.go"), nil, parser.SkipObjectResolution)
	if os.IsNotExist(err) {
		return ids, nil
	}
	if err != nil {
		return nil, errors.New("cannot parse generated case registrations")
	}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || len(c.Args) == 0 {
			return true
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "RegisterSubCase" && sel.Sel.Name != "RegisterSubCaseE") {
			return true
		}
		if lit, ok := c.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if id, e := strconv.Unquote(lit.Value); e == nil {
				ids[id] = true
			}
		}
		return true
	})
	return ids, nil
}

func endpoint(method, raw string) string {
	if u, err := url.Parse(raw); err == nil {
		raw = u.Path
	}
	seg := strings.Split(raw, "/")
	for i, s := range seg {
		if strings.HasPrefix(s, "$") || strings.HasPrefix(s, "{") || strings.HasPrefix(s, ":") || idSegment(s) {
			seg[i] = ":id"
		}
	}
	return strings.ToUpper(method) + " " + strings.Join(seg, "/")
}

func loadCoverage(opts Options) (*coverage, error) {
	out := &coverage{map[string][]string{}, map[string]*Subcase{}, map[string]map[string]string{}}
	dir, file := opts.TestcaseDir, opts.Entrypoints
	if dir == "" && file == "" {
		return out, nil
	}
	if dir == "" {
		dir = filepath.Dir(file)
	}
	if file == "" {
		file = filepath.Join(dir, "fox.entrypoints.json")
	}
	ids, err := registeredIDs(filepath.Dir(file))
	if err != nil {
		return nil, err
	}
	if filepath.Clean(dir) != filepath.Dir(file) {
		more, e := registeredIDs(dir)
		if e != nil {
			return nil, e
		}
		for k := range more {
			ids[k] = true
		}
	}
	var manifest catalog.EntrypointsManifest
	raw, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(raw, &manifest)
	}
	if err != nil && (opts.Entrypoints != "" || !os.IsNotExist(err)) {
		return nil, errors.New("cannot read entrypoints manifest")
	}
	scanned, err := catalog.ScanEntrypoints(dir, catalog.CatalogOptions{})
	if err != nil {
		return nil, errors.New("cannot scan testcase sources")
	}
	for _, c := range scanned.Interfaces {
		if c.SubCase {
			ids[c.InterfaceID] = true
		}
	}
	// Prefer explicit manifest names and input/output contracts. Secondary
	// routes count toward coverage but never replace a whole call by a subcase.
	for _, c := range append(manifest.Interfaces, scanned.Interfaces...) {
		id := c.InterfaceID
		if id == "" {
			continue
		}
		primary := endpoint(c.Method, c.URLPath)
		if ids[id] && out.sub[primary] == nil {
			sub := &Subcase{ID: id, Name: safeLabel(c.Name), RequireVars: []string{}, Exports: []string{}}
			for _, v := range c.Inputs {
				if v.Required {
					sub.RequireVars = append(sub.RequireVars, v.Name)
				}
			}
			out.selectors[id] = map[string]string{}
			for _, v := range c.Outputs {
				sub.Exports = append(sub.Exports, v.Name)
				out.selectors[id][strings.TrimPrefix(v.Selector, "body.")] = v.Name
			}
			out.sub[primary] = sub
		}
		for _, route := range append(c.Routes, catalog.Route{Method: c.Method, Path: c.URLPath}) {
			k := endpoint(route.Method, route.Path)
			if ids[id] && k == primary {
				continue
			}
			if !slices.Contains(out.cases[k], id) {
				out.cases[k] = append(out.cases[k], id)
				slices.Sort(out.cases[k])
			}
		}
	}
	return out, nil
}

func (ir *IR) summarize() {
	seen := map[string]bool{}
	for _, f := range ir.Flows {
		for _, s := range f.Steps {
			k := endpoint(s.Method, s.Path)
			if seen[k] {
				continue
			}
			seen[k] = true
			switch {
			case s.MatchedSubcase != nil:
				ir.CoverageSummary.SubcaseMatched++
			case len(s.CoveredBy) > 0:
				ir.CoverageSummary.AlreadyCovered++
			default:
				ir.UncoveredEndpoints = append(ir.UncoveredEndpoints, k)
			}
		}
	}
	slices.Sort(ir.UncoveredEndpoints)
	ir.CoverageSummary.TotalUniqueEndpoints = len(seen)
	ir.CoverageSummary.Uncovered = len(ir.UncoveredEndpoints)
}
