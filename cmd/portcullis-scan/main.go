// Command portcullis-scan walks a directory tree and prints every
// secret occurrence found in regular files, as detected by
// [portcullis.Find].
//
// Output is grep-like, one match per line:
//
//	<path>:<line>:<col>: <value>
//
// Paths are relative to the scan root. Newlines and carriage returns
// inside a path or a matched value are collapsed to spaces so each
// match remains on a single line; this only affects display, not
// detection.
// Files are scanned in parallel; output order matches the walker's
// lexical order, so two runs over the same tree produce identical
// output regardless of worker count or scheduling.
//
// Usage:
//
//	portcullis-scan [flags] <path>
//
// Flags:
//
//	-max-size    skip files larger than this many bytes (default 10 MiB).
//	-workers     parallel worker count (default GOMAXPROCS).
//	-binary      also scan binary files (default: skipped, like ripgrep).
//	             A file is considered binary when its first 8 KiB
//	             contains a NUL byte.
//	-ignore      glob pattern to skip; repeatable. Patterns with a
//	             '/' at the start or in the middle are anchored to
//	             the scan root, others match basenames. '**' matches
//	             any run of characters, including separators.
//	             Trailing '/' restricts the rule to directories.
//	             Examples: -ignore '*_test.go' -ignore 'vendor/**'
//	             -ignore 'node_modules/' -ignore '/build'
//
// Exit codes:
//
//	0  scan completed; no secrets found.
//	1  scan completed; at least one secret was found.
//	2  invocation error (bad flags, unreadable root, etc.) or one
//	   or more files could not be read.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
)

const (
	exitClean   = 0
	exitFound   = 1
	exitInvalid = 2

	defaultMaxSize int64 = 10 << 20 // 10 MiB

)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("portcullis-scan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintf(stderr, "usage: portcullis-scan [flags] <path>\n\n")
		flags.PrintDefaults()
	}

	maxSize := flags.Int64("max-size", defaultMaxSize, "skip files larger than this many bytes (0 disables the limit)")
	workers := flags.Int("workers", runtime.GOMAXPROCS(0), "parallel worker count")
	scanBinary := flags.Bool("binary", false, "also scan binary files (NUL byte in first 8 KiB)")
	var ignore []string
	flags.Func("ignore", "glob pattern to skip (repeatable); e.g. '*_test.go' or 'vendor/**'", func(pattern string) error {
		ignore = append(ignore, pattern)
		return nil
	})

	if err := flags.Parse(args); err != nil {
		return exitInvalid
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return exitInvalid
	}
	if *workers < 1 {
		*workers = 1
	}
	root := flags.Arg(0)

	matcher, err := newIgnoreMatcher(ignore)
	if err != nil {
		fmt.Fprintf(stderr, "portcullis-scan: %v\n", err)
		return exitInvalid
	}

	found, err := scan(root, *maxSize, *workers, *scanBinary, matcher, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "portcullis-scan: %v\n", err)
		return exitInvalid
	}
	if found {
		return exitFound
	}
	return exitClean
}
