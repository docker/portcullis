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
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/docker/portcullis"
)

const (
	exitClean   = 0
	exitFound   = 1
	exitInvalid = 2

	defaultMaxSize int64 = 10 << 20 // 10 MiB

	// binarySniffSize is the prefix examined to decide whether a
	// file is binary. 8 KiB is what git / ripgrep use.
	binarySniffSize = 8 << 10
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
	var ignore stringSliceFlag
	flags.Var(&ignore, "ignore", "glob pattern to skip (repeatable); e.g. '*_test.go' or 'vendor/**'")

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

// scanFile is the single-file fast path used when the CLI target is
// a file rather than a directory.
func scanFile(path, root string, maxSize int64, scanBinary bool, out io.Writer) (bool, error) {
	buf, err := scanFileBytes(path, root, maxSize, scanBinary)
	if err != nil {
		return false, err
	}
	if buf == nil {
		return false, nil
	}
	_, err = out.Write(buf)
	return true, err
}

// scanFileBytes reads path, runs [portcullis.Find] on its contents,
// and returns a pre-formatted output chunk (one `path:line:col: value`
// line per match, all in one allocation). It returns nil if there
// are no matches or the file was skipped.
func scanFileBytes(path, root string, maxSize int64, scanBinary bool) ([]byte, error) {
	data, ok, err := readIfScannable(path, maxSize, scanBinary)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	matches := portcullis.FindBytes(data)
	if len(matches) == 0 {
		return nil, nil
	}
	display := path
	if rel, relErr := filepath.Rel(root, path); relErr == nil && rel != "." {
		display = rel
	}
	display = sanitizeValue(display)
	var b strings.Builder
	// Matches arrive in ascending Start order, so line/column are
	// tracked with one cursor instead of rescanning data from the
	// start for every match.
	line, lastNL, pos := 1, -1, 0
	for _, m := range matches {
		for ; pos < m.Start; pos++ {
			if data[pos] == '\n' {
				line++
				lastNL = pos
			}
		}
		fmt.Fprintf(&b, "%s:%d:%d: %s\n", display, line, pos-lastNL, sanitizeValue(m.Value))
	}
	return []byte(b.String()), nil
}

// readIfScannable reads path's contents, skipping it if it exceeds
// maxSize or (unless scanBinary is true) looks binary. Binary
// detection is the standard heuristic: read the first 8 KiB and
// look for a NUL byte. Aborting the read at that point — instead of
// scanning a whole git packfile or compiled binary through every
// regex — is the dominant speed-up on real-world trees.
func readIfScannable(path string, maxSize int64, scanBinary bool) (data []byte, ok bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if maxSize > 0 && st.Size() > maxSize {
		return nil, false, nil
	}

	// That size is only a hint: a pipe (`<(git diff)`, a FIFO) reports
	// 0 and a file being written to can outgrow it. So read to EOF
	// rather than to that size, stopping one byte past maxSize so that
	// content over the limit is still skipped.
	var r io.Reader = f
	if maxSize > 0 && maxSize < math.MaxInt64 {
		r = io.LimitReader(f, maxSize+1)
	}

	// Sniff first 8 KiB for a NUL byte before committing to read
	// the rest. On large binaries (git packs, archives, prebuilt
	// executables) this avoids both the IO and the regex pass.
	//
	// The buffer starts one byte past the stat size, enough to see a
	// small file end where it should, and only widens to the full
	// window if there turns out to be more.
	data = make([]byte, min(st.Size(), binarySniffSize-1)+1)
	n, err := io.ReadFull(r, data)
	if err == nil && n < binarySniffSize {
		data = append(data, make([]byte, binarySniffSize-n)...)
		var more int
		more, err = io.ReadFull(r, data[n:])
		n += more
	}
	atEOF := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	if err != nil && !atEOF {
		return nil, false, err
	}
	data = data[:n]
	if !scanBinary && bytes.IndexByte(data, 0) >= 0 {
		return nil, false, nil
	}
	if !atEOF {
		rest, err := io.ReadAll(r)
		if err != nil {
			return nil, false, err
		}
		data = append(data, rest...)
	}
	if maxSize > 0 && int64(len(data)) > maxSize {
		return nil, false, nil
	}
	return data, true, nil
}

var valueSanitizer = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")

// sanitizeValue collapses CR / LF in v, a matched value or a path, so
// a multi-line match (e.g. a PEM block) stays on a single output line.
func sanitizeValue(v string) string {
	if !strings.ContainsAny(v, "\r\n") {
		return v
	}
	return valueSanitizer.Replace(v)
}
