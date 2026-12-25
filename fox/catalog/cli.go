package catalog

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// CatalogMain executes the standalone `foxcatalog sync` / `fox catalog sync`
// command without importing `testcase`, so broken or missing zz_register_gen.go
// files never block catalog regeneration.
func CatalogMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "sync" {
		fmt.Fprintln(stderr, "usage: foxcatalog sync [--root testcase] [--out testcase/fox.entrypoints.json] [--register-out testcase/zz_register_gen.go] [--module <go-module>] [--fox-import <fox-pkg>] [--init-cli] [--cli-out cmd/fox/main.go] [--envs sit] [--check] [--stdout]")
		return 2
	}
	fs := flag.NewFlagSet("foxcatalog sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "testcase", "directory containing fox case Go/YAML/JSON source files")
	out := fs.String("out", "testcase/fox.entrypoints.json", "output fox.entrypoints.json path")
	registerOut := fs.String("register-out", "", "output Go auto-registration file (defaults to <root>/zz_register_gen.go; pass --register-out=\"\" to disable)")
	moduleFlag := fs.String("module", "", "target testcase Go module path (auto-detected from go.mod if empty)")
	foxImportFlag := fs.String("fox-import", "", "fox engine package import path (e.g. github.com/<org>/fox-runner/fox; auto-detected if empty)")
	initCLI := fs.Bool("init-cli", false, "scaffold cmd/fox/main.go entrypoint in the testcase module if not already present")
	cliOut := fs.String("cli-out", "", "output path for --init-cli (defaults to <module-root>/cmd/fox/main.go)")
	envs := fs.String("envs", "", "optional comma-separated environments override (defaults to <root>/envs.json)")
	check := fs.Bool("check", false, "verify existing files match scanned manifest (CI drift check)")
	toStdout := fs.Bool("stdout", false, "print manifest JSON to stdout without writing files")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *check && *toStdout {
		fmt.Fprintln(stderr, "--check and --stdout cannot be used together")
		return 2
	}
	if *initCLI && (*check || *toStdout) {
		fmt.Fprintln(stderr, "--init-cli cannot be combined with --check or --stdout")
		return 2
	}

	outSet := false
	registerOutSet := false
	envsSet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "out":
			outSet = true
		case "register-out":
			registerOutSet = true
		case "envs":
			envsSet = true
		}
	})
	outPath := strings.TrimSpace(*out)
	if !outSet {
		outPath = filepath.Join(*root, "fox.entrypoints.json")
	}
	regPath := strings.TrimSpace(*registerOut)
	if !registerOutSet {
		regPath = filepath.Join(*root, "zz_register_gen.go")
	}
	var defaultEnvs []string
	if envsSet {
		defaultEnvs = splitCatalogCSV(*envs)
	}

	manifest, err := ScanEntrypoints(*root, CatalogOptions{
		DefaultEnvs:   defaultEnvs,
		ModulePath:    strings.TrimSpace(*moduleFlag),
		FoxImportPath: strings.TrimSpace(*foxImportFlag),
	})
	if err != nil {
		fmt.Fprintf(stderr, "catalog scan failed: %v\n", err)
		return 1
	}
	if *toStdout {
		raw, err := manifest.MarshalCanonical()
		if err != nil {
			fmt.Fprintf(stderr, "marshal manifest: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(raw)
		return 0
	}

	var modPath, rootRel string
	if regPath != "" || *initCLI {
		modPath, rootRel, err = ResolveModuleAndRel(*root, *moduleFlag)
		if err != nil {
			fmt.Fprintf(stderr, "resolve go module: %v\n", err)
			return 1
		}
	}

	if *check {
		if err := manifest.CheckEntrypoints(outPath); err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
		if regPath != "" {
			if err := manifest.CheckRegisterGo(regPath, modPath, rootRel); err != nil {
				fmt.Fprintf(stderr, "%v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "catalog check ok: %s & %s (%d interfaces)\n", outPath, regPath, len(manifest.Interfaces))
			return 0
		}
		fmt.Fprintf(stdout, "catalog check ok: %s (%d interfaces)\n", outPath, len(manifest.Interfaces))
		return 0
	}
	if err := manifest.WriteEntrypoints(outPath); err != nil {
		fmt.Fprintf(stderr, "write entrypoints: %v\n", err)
		return 1
	}
	if regPath != "" {
		if err := manifest.WriteRegisterGo(regPath, modPath, rootRel); err != nil {
			fmt.Fprintf(stderr, "write register file: %v\n", err)
			return 1
		}
		if *initCLI {
			cliTarget, cliErr := scaffoldCLIMain(*root, strings.TrimSpace(*cliOut), modPath, rootRel, manifest.FoxImportPath)
			if cliErr != nil {
				fmt.Fprintf(stderr, "init-cli failed: %v\n", cliErr)
				return 1
			}
			if cliTarget != "" {
				fmt.Fprintf(stdout, "scaffolded CLI entrypoint: %s\n", cliTarget)
			}
		}
		fmt.Fprintf(stdout, "catalog synced: %s & %s (%d interfaces)\n", outPath, regPath, len(manifest.Interfaces))
		return 0
	}
	if *initCLI {
		cliTarget, cliErr := scaffoldCLIMain(*root, strings.TrimSpace(*cliOut), modPath, rootRel, manifest.FoxImportPath)
		if cliErr != nil {
			fmt.Fprintf(stderr, "init-cli failed: %v\n", cliErr)
			return 1
		}
		if cliTarget != "" {
			fmt.Fprintf(stdout, "scaffolded CLI entrypoint: %s\n", cliTarget)
		}
	}
	fmt.Fprintf(stdout, "catalog synced: %s (%d interfaces)\n", outPath, len(manifest.Interfaces))
	return 0
}

// GenerateCLIMainGo generates the lightweight `cmd/fox/main.go` glue file for
// an external business testcase repository so `go run ./cmd/fox ...` works seamlessly.
func GenerateCLIMainGo(targetModPath, rootRel, foxImportPath string) ([]byte, error) {
	targetModPath = strings.TrimRight(strings.TrimSpace(targetModPath), "/")
	if targetModPath == "" {
		return nil, fmt.Errorf("GenerateCLIMainGo requires non-empty targetModPath")
	}
	foxImport := strings.TrimRight(strings.TrimSpace(foxImportPath), "/")
	if foxImport == "" {
		foxImport = targetModPath + "/fox"
	}
	foxcliImport := foxImport + "/foxcli"

	cleanRoot := strings.Trim(filepath.ToSlash(strings.TrimSpace(rootRel)), "/")
	casesImport := targetModPath
	if cleanRoot != "" && cleanRoot != "." {
		casesImport = targetModPath + "/" + cleanRoot
	}

	var buf bytes.Buffer
	buf.WriteString("// Code generated by `foxcatalog sync --init-cli`; safe to customize subcommands.\n")
	buf.WriteString("package main\n\n")
	buf.WriteString("import (\n")
	buf.WriteString("\t\"os\"\n\n")
	if path.Base(foxcliImport) == "foxcli" {
		fmt.Fprintf(&buf, "\t%q\n", foxcliImport)
	} else {
		fmt.Fprintf(&buf, "\tfoxcli %q\n", foxcliImport)
	}
	fmt.Fprintf(&buf, "\t_ %q\n", casesImport)
	buf.WriteString(")\n\n")
	buf.WriteString("func main() {\n")
	buf.WriteString("\tos.Exit(foxcli.Main())\n")
	buf.WriteString("}\n")
	return format.Source(buf.Bytes())
}

func scaffoldCLIMain(rootDir, cliOutOverride, modPath, rootRel, foxImportPath string) (string, error) {
	target := cliOutOverride
	if target == "" {
		absRoot, err := filepath.Abs(rootDir)
		if err != nil {
			return "", err
		}
		_, modDir, ok := findEnclosingGoMod(absRoot)
		if !ok {
			modDir = absRoot
		}
		target = filepath.Join(modDir, "cmd", "fox", "main.go")
	}
	if _, err := os.Stat(target); err == nil {
		// Preserve existing main.go so custom foxcli.WithSubcommand registrations are never overwritten.
		return "", nil
	}
	src, err := GenerateCLIMainGo(modPath, rootRel, foxImportPath)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return "", err
	}
	if err := writeFileAtomic(target, src, 0o644); err != nil {
		return "", err
	}
	return target, nil
}

// ResolveModuleAndRel locates the enclosing go.mod above rootDir and returns
// the Go module path and slash-normalized relative path to rootDir.
func ResolveModuleAndRel(rootDir, moduleOverride string) (string, string, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", "", err
	}
	dir := absRoot
	for {
		goModPath := filepath.Join(dir, "go.mod")
		if info, statErr := os.Stat(goModPath); statErr == nil && !info.IsDir() {
			modPath := strings.TrimSpace(moduleOverride)
			if modPath == "" {
				modPath, err = parseGoModModule(goModPath)
				if err != nil {
					return "", "", err
				}
			}
			rel, err := filepath.Rel(dir, absRoot)
			if err != nil {
				return "", "", err
			}
			return modPath, filepath.ToSlash(rel), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", "", fmt.Errorf("go.mod not found above %q", absRoot)
		}
		dir = parent
	}
}

func parseGoModModule(goModPath string) (string, error) {
	f, err := os.Open(goModPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.SplitN(sc.Text(), "//", 2)[0])
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			return strings.Trim(fields[1], `"`), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("module directive not found in %q", goModPath)
}

func splitCatalogCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
