package main

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// scan walks root and writes one line per detected secret. It
// returns true if at least one secret was found.
//
// Files are processed by `workers` goroutines fed from a channel.
// Regex matching dominates the cost (>80% of CPU on real
// repositories) and is single-threaded per call, so giving each core
// its own file pays for itself trivially. Output order matches the
// walker's lexical order: the walker tags each file with a sequence
// number, workers preserve it, and the collector reorders results
// before writing so the output is deterministic across runs.
func scan(root string, maxSize int64, workers int, scanBinary bool, ignore *ignoreMatcher, out, errOut io.Writer) (bool, error) {
	info, err := os.Stat(root)
	if err != nil {
		return false, err
	}

	// Single-file target: no need to spin up the pool.
	if !info.IsDir() {
		return scanFile(root, root, maxSize, scanBinary, out)
	}

	// WalkDir does not follow a root that is itself a symlink;
	// resolve it so `portcullis-scan link-to-dir` scans the target
	// tree instead of silently scanning nothing.
	if lst, err := os.Lstat(root); err == nil && lst.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			return false, err
		}
		root = resolved
	}

	// Workers and the walker write diagnostics concurrently; plain
	// io.Writers are not safe for that.
	errOut = &syncWriter{w: errOut}

	type job struct {
		seq  int
		path string
	}

	jobs := make(chan job, workers*4)
	results := make(chan fileResult, workers*4)

	// Files that could not be read are logged and counted; a
	// non-zero count fails the scan so a permission problem can't
	// masquerade as a clean result.
	var readErrs atomic.Int64
	reportReadError := func(path string, err error) {
		fmt.Fprintf(errOut, "portcullis-scan: %s: %v\n", path, err)
		readErrs.Add(1)
	}

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for j := range jobs {
				buf, err := scanFileBytes(j.path, root, maxSize, scanBinary)
				if err != nil {
					reportReadError(j.path, err)
				}
				results <- fileResult{seq: j.seq, buf: buf}
			}
		})
	}

	// Walker: emit a job per regular file and close the queue when
	// done so workers can drain.
	walkErrCh := make(chan error, 1)
	go func() {
		defer close(jobs)
		seq := 0
		walkErrCh <- filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				reportReadError(path, err)
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if path != root && ignore != nil {
				rel, relErr := filepath.Rel(root, path)
				if relErr == nil {
					rel = filepath.ToSlash(rel)
					if ignore.matches(rel, d.Name(), d.IsDir()) {
						if d.IsDir() {
							return filepath.SkipDir
						}
						return nil
					}
				}
			}
			if !d.Type().IsRegular() {
				return nil
			}
			jobs <- job{seq: seq, path: path}
			seq++
			return nil
		})
	}()

	// Reaper: close `results` once all workers drain.
	go func() {
		wg.Wait()
		close(results)
	}()

	found, writeErr := writeOrderedResults(out, results)
	walkErr := <-walkErrCh
	if writeErr != nil {
		return found, writeErr
	}
	if walkErr != nil {
		return found, walkErr
	}
	if count := readErrs.Load(); count > 0 {
		return found, fmt.Errorf("%d file(s) could not be read", count)
	}
	return found, nil
}

type fileResult struct {
	seq int
	buf []byte // nil when the file produced no matches
}

// writeOrderedResults emits chunks in walker (sequence) order. Out-of-order
// results are stashed in a small reorder buffer keyed by seq;
// each contiguous run is flushed as soon as the missing prefix
// arrives. On a write error we keep draining results — returning
// early would leave the walker and workers blocked on full
// channels — and report the first error once everything exits.
func writeOrderedResults(out io.Writer, results <-chan fileResult) (bool, error) {
	pending := make(map[int][]byte)
	nextSeq := 0
	var found bool
	var writeErr error
	write := func(buf []byte) {
		if len(buf) == 0 {
			return
		}
		found = true
		if writeErr != nil {
			return
		}
		if _, err := out.Write(buf); err != nil {
			writeErr = err
		}
	}
	for r := range results {
		if r.seq != nextSeq {
			pending[r.seq] = r.buf
			continue
		}
		write(r.buf)
		nextSeq++
		for {
			buf, ok := pending[nextSeq]
			if !ok {
				break
			}
			delete(pending, nextSeq)
			write(buf)
			nextSeq++
		}
	}
	return found, writeErr
}

// syncWriter serializes writes to an io.Writer shared by several
// goroutines.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
