package har2ir

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/eastsheen-dev/fox-runner/fox"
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
	var in, out, draft, mode string
	var opts Options
	var csv CSVOptions
	flags.StringVar(&in, "in", "", "input HAR or CSV file")
	flags.StringVar(&out, "out", "", "output path (default stdout)")
	switch args[0] {
	case "har2ir":
		flags.StringVar(&draft, "emit-draft", "", "write a reviewable fox YAML case")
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
	if sameFile(in, out) || sameFile(in, draft) || sameFile(out, draft) || sameFile(opts.Entrypoints, out) || sameFile(opts.Entrypoints, draft) {
		fmt.Fprintln(stderr, "input and output files must be distinct")
		return 2
	}
	src, err := os.Open(in)
	if err != nil {
		fmt.Fprintln(stderr, "cannot open input")
		return 1
	}
	defer src.Close()
	var data, skeleton []byte
	if args[0] == "csvslice" {
		data, err = SliceCSV(src, csv)
	} else {
		opts.Redact = fox.RedactMode(mode)
		var ir *IR
		ir, err = Convert(src, opts)
		if err == nil {
			data, err = ir.Encode(strings.EqualFold(filepath.Ext(out), ".json"))
		}
		if err == nil && draft != "" {
			skeleton, err = ir.Draft()
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot convert input, check format, options and catalog")
		return 1
	}
	if draft != "" && os.WriteFile(draft, skeleton, 0600) != nil {
		fmt.Fprintln(stderr, "cannot write draft")
		return 1
	}
	if out == "" || out == "-" {
		_, err = stdout.Write(data)
	} else {
		err = os.WriteFile(out, data, 0600)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write output")
		return 1
	}
	return 0
}

func sameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	x, _ := filepath.Abs(a)
	y, _ := filepath.Abs(b)
	if x == y {
		return true
	}
	af, e := os.Stat(a)
	bf, f := os.Stat(b)
	return e == nil && f == nil && os.SameFile(af, bf)
}
