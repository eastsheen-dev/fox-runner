package har2ir

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/eastsheen-dev/fox-runner/fox"
	"github.com/eastsheen-dev/fox-runner/fox/internal/fsident"
	"github.com/eastsheen-dev/fox-runner/fox/internal/rootfile"
)

// Main implements both foxgen subcommands. Diagnostic messages never
// interpolate input data, flag values, filesystem paths or parser excerpts.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "usage: foxgen har2ir|csvslice --in FILE [options]")
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var in, out, draft, schemasDir, mode string
	var opts Options
	var csv CSVOptions
	flags.StringVar(&in, "in", "", "input HAR or CSV file")
	flags.StringVar(&out, "out", "", "output path (default stdout)")
	switch args[0] {
	case "har2ir":
		flags.StringVar(&draft, "emit-draft", "", "write a reviewable fox YAML case")
		flags.StringVar(&schemasDir, "emit-schemas", "", "write value-free response schema baselines to directory (wires schema_drift into --emit-draft)")
		flags.StringVar(&opts.IncludeHost, "include-host", "", "comma-separated hosts to keep")
		flags.StringVar(&opts.ExcludeHost, "exclude-host", "", "comma-separated hosts to drop")
		flags.DurationVar(&opts.SplitGap, "split-gap", 0, "start a new flow after this gap (e.g. 2m)")
		flags.StringVar(&opts.Entrypoints, "entrypoints", "", "fox.entrypoints.json file")
		flags.StringVar(&opts.TestcaseDir, "testcase-dir", "", "case directory for static scanning")
		flags.StringVar(&mode, "redact", "mask", "mask or strict (off requires --allow-unredacted)")
		flags.BoolVar(&opts.AllowUnredacted, "allow-unredacted", false, "allow off for non-credential business fields")
	case "csvslice":
		flags.StringVar(&csv.Keyword, "keyword", "", "comma-separated title/module keywords")
		flags.StringVar(&csv.Priority, "priority", "", "comma-separated priorities")
		flags.IntVar(&csv.Limit, "limit", 0, "maximum matches (zero for all)")
		flags.StringVar(&csv.Format, "format", "md", "md or json")
	default:
		fmt.Fprintln(stderr, "unknown foxgen command")
		return 2
	}
	err := flags.Parse(args[1:])
	if err == flag.ErrHelp {
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if in == "" && flags.NArg() == 1 {
		in = flags.Arg(0)
	} else if flags.NArg() != 0 {
		err = errors.New("unexpected argument")
	}
	if err != nil || in == "" {
		fmt.Fprintln(stderr, "invalid arguments, see --help")
		return 2
	}
	if hasCLIPathConflict(in, opts.Entrypoints, out, draft, schemasDir, nil) {
		fmt.Fprintln(stderr, "input and output files must be distinct")
		return 2
	}
	src, err := os.Open(in)
	if err != nil {
		fmt.Fprintln(stderr, "cannot open input")
		return 1
	}
	defer src.Close()
	srcInfo, _ := src.Stat()
	var epInfo os.FileInfo
	if opts.Entrypoints != "" {
		epInfo, _ = os.Stat(opts.Entrypoints)
	}
	var data, skeleton []byte
	var schemaFiles map[string][]byte
	if args[0] == "csvslice" {
		data, err = SliceCSV(src, csv)
	} else {
		opts.Redact = fox.RedactMode(mode)
		opts.InferSchemas = schemasDir != ""
		var ir *IR
		ir, err = Convert(src, opts)
		if err == nil {
			data, err = ir.Encode(strings.EqualFold(filepath.Ext(out), ".json"))
		}
		if err == nil && (draft != "" || schemasDir != "") {
			if schemasDir != "" {
				refDir := schemasDir
				if draft != "" {
					absDraft, dErr := filepath.Abs(draft)
					absSchemas, sErr := filepath.Abs(schemasDir)
					if dErr == nil && sErr == nil {
						if rel, rErr := filepath.Rel(filepath.Dir(absDraft), absSchemas); rErr == nil {
							refDir = filepath.ToSlash(rel)
						}
					}
				}
				skeleton, schemaFiles, err = ir.DraftWithSchemas(refDir)
			} else {
				skeleton, err = ir.Draft()
			}
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot convert input, check format, options and catalog")
		return 1
	}
	if draft != "" {
		if err := rejectNonRegularOutputPath(draft); err != nil {
			fmt.Fprintln(stderr, "input and output files must be distinct")
			return 2
		}
	}
	if out != "" && out != "-" {
		if err := rejectNonRegularOutputPath(out); err != nil {
			fmt.Fprintln(stderr, "input and output files must be distinct")
			return 2
		}
	}
	if hasCLIPathConflict(in, opts.Entrypoints, out, draft, schemasDir, schemaFiles) {
		fmt.Fprintln(stderr, "input and output files must be distinct")
		return 2
	}

	var stagedDraft, stagedOut *stagedRegularOutput
	defer func() {
		if stagedDraft != nil {
			stagedDraft.abort()
		}
		if stagedOut != nil {
			stagedOut.abort()
		}
	}()
	if draft != "" {
		var code int
		stagedDraft, code = openStagedRegularOutput(draft)
		if code != 0 {
			if code == 2 {
				fmt.Fprintln(stderr, "input and output files must be distinct")
			} else {
				fmt.Fprintln(stderr, "cannot write draft")
			}
			return code
		}
		if (srcInfo != nil && os.SameFile(srcInfo, stagedDraft.info)) || (epInfo != nil && os.SameFile(epInfo, stagedDraft.info)) {
			fmt.Fprintln(stderr, "input and output files must be distinct")
			return 2
		}
	}
	if out != "" && out != "-" {
		var code int
		stagedOut, code = openStagedRegularOutput(out)
		if code != 0 {
			if code == 2 {
				fmt.Fprintln(stderr, "input and output files must be distinct")
			} else {
				fmt.Fprintln(stderr, "cannot write output")
			}
			return code
		}
		if (srcInfo != nil && os.SameFile(srcInfo, stagedOut.info)) ||
			(epInfo != nil && os.SameFile(epInfo, stagedOut.info)) ||
			(stagedDraft != nil && os.SameFile(stagedDraft.info, stagedOut.info)) {
			fmt.Fprintln(stderr, "input and output files must be distinct")
			return 2
		}
	}
	if schemasDir != "" {
		if hasCLIPathConflict(in, opts.Entrypoints, out, draft, schemasDir, schemaFiles) {
			fmt.Fprintln(stderr, "input and output files must be distinct")
			return 2
		}
		for name := range schemaFiles {
			target := filepath.Join(schemasDir, name)
			if tInfo, sErr := os.Lstat(target); sErr == nil {
				if (stagedDraft != nil && os.SameFile(tInfo, stagedDraft.info)) ||
					(stagedOut != nil && os.SameFile(tInfo, stagedOut.info)) ||
					(srcInfo != nil && os.SameFile(tInfo, srcInfo)) ||
					(epInfo != nil && os.SameFile(tInfo, epInfo)) {
					fmt.Fprintln(stderr, "input and output files must be distinct")
					return 2
				}
			}
		}
		if err := writeSchemasDirectorySafe(schemasDir, schemaFiles); err != nil {
			fmt.Fprintln(stderr, "cannot write schemas")
			return 1
		}
	}
	if stagedDraft != nil {
		if err := stagedDraft.commit(skeleton); err != nil {
			fmt.Fprintln(stderr, "cannot write draft")
			return 1
		}
		stagedDraft = nil
	}
	if out == "" || out == "-" {
		_, err = stdout.Write(data)
	} else if stagedOut != nil {
		err = stagedOut.commit(data)
		stagedOut = nil
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write output")
		return 1
	}
	return 0
}

func writeSchemasDirectorySafe(schemasDir string, files map[string][]byte) error {
	if !rootfile.SupportsAtomicWrite {
		return rootfile.ErrAtomicWriteUnsupported
	}
	absSchemasDir, err := filepath.Abs(schemasDir)
	if err != nil {
		return err
	}
	// Locate the deepest existing regular ancestor directory while rejecting
	// symlinks on schemasDir or any non-system ancestor, open ONE pinned *os.Root
	// handle verifying os.SameFile against Lstat(anchorDir), and stage + publish
	// the entire batch inside that single pinned root descriptor.
	anchorDir := ""
	var anchorLstatInfo os.FileInfo
	for cur := absSchemasDir; cur != "/" && cur != "." && filepath.Dir(cur) != cur; cur = filepath.Dir(cur) {
		if cur == "/var" || cur == "/tmp" || cur == "/etc" {
			if anchorDir == "" {
				anchorDir = cur
			}
			break
		}
		info, lErr := os.Lstat(cur)
		if os.IsNotExist(lErr) {
			continue
		}
		if lErr != nil {
			return lErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("schemas destination or parent is not a regular directory")
		}
		if anchorDir == "" {
			anchorDir = cur
			anchorLstatInfo = info
		}
	}
	if anchorDir == "" {
		anchorDir = filepath.Dir(absSchemasDir)
	}
	relDir, err := filepath.Rel(anchorDir, absSchemasDir)
	if err != nil || strings.HasPrefix(relDir, "..") {
		return errors.New("invalid schemas directory path")
	}

	pinnedRoot, err := os.OpenRoot(anchorDir)
	if err != nil {
		return err
	}
	defer func() { _ = pinnedRoot.Close() }()
	if anchorLstatInfo != nil {
		df, oErr := pinnedRoot.Open(".")
		if oErr != nil {
			return oErr
		}
		dfInfo, sErr := df.Stat()
		_ = df.Close()
		if sErr != nil || !dfInfo.IsDir() || !os.SameFile(anchorLstatInfo, dfInfo) {
			return errors.New("schemas destination root changed concurrently during open")
		}
	}

	var committed []*rootfile.PreparedWrite
	rollbackAll := func() error {
		var rbErrs []error
		for i := len(committed) - 1; i >= 0; i-- {
			if rErr := committed[i].Rollback(); rErr != nil {
				rbErrs = append(rbErrs, rErr)
			}
		}
		return errors.Join(rbErrs...)
	}
	defer func() {
		for _, pw := range committed {
			pw.Finish()
		}
	}()

	names := make([]string, 0, len(files))
	for name := range files {
		if filepath.Base(name) != name || name == "." || name == ".." {
			return errors.New("invalid schema filename")
		}
		names = append(names, name)
	}
	slices.Sort(names)
	var prepared []*rootfile.PreparedWrite
	for _, name := range names {
		relTarget := name
		if relDir != "." && relDir != "" {
			relTarget = filepath.Join(relDir, name)
		}
		pw, pErr := rootfile.PrepareAtomicInRoot(pinnedRoot, relTarget, files[name], 0600, 2<<20, func(existing []byte) error {
			_, vErr := fox.ParseResponseSchemaBytes(existing)
			return vErr
		})
		if pErr != nil {
			for _, prev := range prepared {
				prev.Finish()
			}
			return pErr
		}
		prepared = append(prepared, pw)
	}
	for i, pw := range prepared {
		if cErr := pw.Commit(); cErr != nil {
			for j := i; j < len(prepared); j++ {
				prepared[j].Finish()
			}
			if rbErr := rollbackAll(); rbErr != nil {
				return errors.Join(cErr, rbErr)
			}
			return cErr
		}
		committed = append(committed, pw)
	}
	return nil
}

func rejectNonRegularOutputPath(p string) error {
	if p == "" || p == "-" {
		return nil
	}
	info, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("output target must be a regular file, not a symlink or special file")
	}
	return nil
}

type stagedRegularOutput struct {
	root        *os.Root
	file        *os.File
	info        os.FileInfo
	base        string
	createdNew  bool
	createdDirs []string
	committedOK bool
}

func mkdirAllTracked(dir string, perm os.FileMode) ([]string, error) {
	cleaned := filepath.Clean(dir)
	var missing []string
	cur := cleaned
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink == 0 && !info.IsDir() {
				return nil, errors.New("parent path is not a directory")
			}
			// Follow existing directory symlinks too via Stat.
			sInfo, sErr := os.Stat(cur)
			if sErr != nil || !sInfo.IsDir() {
				return nil, errors.New("parent path is not a directory")
			}
			break
		}
		if !os.IsNotExist(err) {
			return nil, err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		missing = append(missing, cur)
		cur = parent
	}
	var created []string
	for i := len(missing) - 1; i >= 0; i-- {
		d := missing[i]
		if err := os.Mkdir(d, perm); err != nil {
			if sInfo, sErr := os.Stat(d); sErr == nil && sInfo.IsDir() {
				continue
			}
			for j := len(created) - 1; j >= 0; j-- {
				_ = os.Remove(created[j])
			}
			return nil, err
		}
		created = append(created, d)
	}
	return created, nil
}

func cleanupTrackedDirs(dirs []string) {
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Remove(dirs[i])
	}
}

func openStagedRegularOutput(p string) (*stagedRegularOutput, int) {
	if err := rejectNonRegularOutputPath(p); err != nil {
		return nil, 2
	}
	absP, err := filepath.Abs(p)
	if err != nil {
		return nil, 1
	}
	dir := filepath.Dir(absP)
	base := filepath.Base(absP)
	if dInfo, lErr := os.Lstat(dir); lErr == nil && (dInfo.Mode()&os.ModeSymlink == 0 && !dInfo.IsDir()) {
		return nil, 2
	}
	createdDirs, err := mkdirAllTracked(dir, 0700)
	if err != nil {
		return nil, 1
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		cleanupTrackedDirs(createdDirs)
		return nil, 1
	}
	existed := false
	if info, lErr := root.Lstat(base); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			_ = root.Close()
			cleanupTrackedDirs(createdDirs)
			return nil, 2
		}
		existed = true
	} else if !errors.Is(lErr, os.ErrNotExist) {
		_ = root.Close()
		cleanupTrackedDirs(createdDirs)
		return nil, 1
	}
	// Open WITHOUT O_TRUNC so physical os.SameFile verification against inputs and
	// sibling outputs happens before any pre-existing file content is touched.
	f, err := root.OpenFile(base, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		_ = root.Close()
		cleanupTrackedDirs(createdDirs)
		return nil, 1
	}
	fInfo, sErr := f.Stat()
	if sErr != nil || !fInfo.Mode().IsRegular() {
		_ = f.Close()
		if !existed {
			_ = root.Remove(base)
		}
		_ = root.Close()
		cleanupTrackedDirs(createdDirs)
		return nil, 2
	}
	return &stagedRegularOutput{
		root:        root,
		file:        f,
		info:        fInfo,
		base:        base,
		createdNew:  !existed,
		createdDirs: createdDirs,
	}, 0
}

func (s *stagedRegularOutput) commit(content []byte) error {
	if s == nil || s.file == nil {
		return errors.New("nil staged output")
	}
	if err := s.file.Truncate(0); err != nil {
		s.abort()
		return err
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		s.abort()
		return err
	}
	_, wErr := s.file.Write(content)
	cErr := s.file.Close()
	s.file = nil
	rErr := s.root.Close()
	s.root = nil
	if wErr != nil {
		return wErr
	}
	if cErr != nil {
		return cErr
	}
	s.committedOK = true
	return rErr
}

func (s *stagedRegularOutput) abort() {
	if s == nil {
		return
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	if !s.committedOK && s.createdNew && s.root != nil && s.base != "" {
		_ = s.root.Remove(s.base)
	}
	if s.root != nil {
		_ = s.root.Close()
		s.root = nil
	}
	if !s.committedOK && len(s.createdDirs) > 0 {
		cleanupTrackedDirs(s.createdDirs)
		s.createdDirs = nil
	}
}

func hasCLIPathConflict(in, entrypoints, out, draft, schemasDir string, schemaFiles map[string][]byte) bool {
	if out == "-" {
		out = ""
	}
	inputs := []string{in, entrypoints}
	outputs := []string{out, draft, schemasDir}
	for _, inp := range inputs {
		if inp == "" {
			continue
		}
		for _, outp := range outputs {
			if outp != "" && fsident.PathOverlapsOrContains(inp, outp) {
				return true
			}
		}
	}
	for i := 0; i < len(outputs); i++ {
		if outputs[i] == "" {
			continue
		}
		for j := i + 1; j < len(outputs); j++ {
			if outputs[j] != "" && fsident.PathOverlapsOrContains(outputs[i], outputs[j]) {
				return true
			}
		}
	}
	if schemasDir != "" {
		for name := range schemaFiles {
			target := filepath.Join(schemasDir, name)
			for _, other := range []string{in, entrypoints, out, draft} {
				if other != "" && fsident.PathOverlapsOrContains(target, other) {
					return true
				}
			}
		}
	}
	return false
}
