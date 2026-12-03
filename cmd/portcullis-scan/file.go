package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/docker/portcullis"
)

const (
	// binarySniffSize is the prefix examined to decide whether a
	// file is binary. 8 KiB is what git / ripgrep use.
	binarySniffSize = 8 << 10
)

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
	data, err := readIfScannable(path, maxSize, scanBinary)
	if err != nil || data == nil {
		return nil, err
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
// regex — is the dominant speed-up on real-world trees. A skipped
// file returns nil data and no error.
func readIfScannable(path string, maxSize int64, scanBinary bool) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if maxSize > 0 && st.Size() > maxSize {
		return nil, nil
	}

	// That size is only a hint: a pipe (`<(git diff)`, a FIFO) reports
	// 0 and a file being written to can outgrow it. So read to EOF
	// rather than to that size, stopping one byte past maxSize so that
	// content over the limit is still skipped.
	var r io.Reader = f
	if maxSize > 0 && maxSize < math.MaxInt64 {
		r = io.LimitReader(f, maxSize+1)
	}

	var data []byte
	if scanBinary {
		data, err = io.ReadAll(r)
	} else {
		data, err = readText(r, st.Size())
	}
	if err != nil {
		return nil, err
	}
	if maxSize > 0 && int64(len(data)) > maxSize {
		return nil, nil
	}
	return data, nil
}

// readText sniffs the first 8 KiB for a NUL byte before reading the
// rest, so large binary files don't reach the regex pass.
func readText(r io.Reader, sizeHint int64) ([]byte, error) {
	// The buffer starts one byte past the stat size, enough to see a
	// small file end where it should, and only widens to the full
	// window if there turns out to be more.
	data := make([]byte, min(sizeHint, binarySniffSize-1)+1)
	n, err := io.ReadFull(r, data)
	if err == nil && n < binarySniffSize {
		data = append(data, make([]byte, binarySniffSize-n)...)
		var more int
		more, err = io.ReadFull(r, data[n:])
		n += more
	}
	atEOF := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	if err != nil && !atEOF {
		return nil, err
	}
	data = data[:n]
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, nil
	}
	if !atEOF {
		rest, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		data = append(data, rest...)
	}
	return data, nil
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
