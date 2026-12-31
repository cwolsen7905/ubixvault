package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cwolsen7905/ubixvault/internal/snapshot"
)

// snapshotTimeFormat stamps snapshot file names; it sorts by time as text.
const snapshotTimeFormat = "20060102T150405Z"

// saveSnapshotFile writes what fetch produces to path and returns the file it
// ended up in. The data goes to a temporary file beside it, is checked, and only
// then takes the final name, so a failed or partial download never replaces or
// passes for a good backup.
//
// With keep > 0 each snapshot gets its own file, named path with now's time before
// the extension, and after a successful save only the newest keep remain.
func saveSnapshotFile(path string, keep int, now time.Time, fetch func(io.Writer) error) (string, error) {
	partial := "." + filepath.Base(path) + ".partial-"
	if keep > 0 {
		base, ext := splitExt(path)
		path = base + "-" + now.UTC().Format(snapshotTimeFormat) + ext
	} else if fi, err := os.Stat(path); err == nil && !fi.Mode().IsRegular() {
		return path, writeSnapshotStream(path, fetch) // a pipe or /dev/stdout: nothing to replace
	}

	removeStalePartials(filepath.Dir(path), partial, now)
	tmp, err := os.CreateTemp(filepath.Dir(path), partial+"*") // mode 0600
	if err != nil {
		return "", fmt.Errorf("create snapshot file: %w", err)
	}
	defer func() {
		_ = tmp.Close()           // no-op after the close below
		_ = os.Remove(tmp.Name()) // no-op after the rename
	}()
	if err := fetch(tmp); err != nil {
		return "", err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("check snapshot: %w", err)
	}
	if err := snapshot.Verify(tmp); err != nil {
		return "", fmt.Errorf("the snapshot received is not complete, nothing was saved: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("write snapshot: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("write snapshot: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", fmt.Errorf("write snapshot: %w", err)
	}
	return path, nil
}

// stalePartialAge is how old an unfinished snapshot must be before it counts as left
// behind by a run that was killed, rather than one still going.
const stalePartialAge = 24 * time.Hour

// removeStalePartials deletes the unfinished files of killed runs, which would
// otherwise fill the volume. It is best effort: a backup must not fail over it.
func removeStalePartials(dir, prefix string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) || !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > stalePartialAge {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func writeSnapshotStream(path string, fetch func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0) //nolint:gosec // G304: operator-provided output path
	if err != nil {
		return fmt.Errorf("open %q: %w", path, err)
	}
	if err := fetch(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// pruneSnapshots deletes all but the newest keep of the timestamped snapshots
// saveSnapshotFile makes for path, and returns how many it deleted. Any other
// file is left alone.
func pruneSnapshots(path string, keep int) (int, error) {
	base, ext := splitExt(path)
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return 0, fmt.Errorf("list snapshots: %w", err)
	}
	var names []string
	for _, e := range entries {
		stamp, ok := strings.CutPrefix(e.Name(), filepath.Base(base)+"-")
		if !ok || !e.Type().IsRegular() {
			continue
		}
		stamp, ok = strings.CutSuffix(stamp, ext)
		if !ok {
			continue
		}
		if _, err := time.Parse(snapshotTimeFormat, stamp); err == nil {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	deleted := 0
	for ; len(names) > keep; names = names[1:] {
		err := os.Remove(filepath.Join(filepath.Dir(path), names[0]))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return deleted, fmt.Errorf("delete old snapshot: %w", err)
		}
		deleted++
	}
	return deleted, nil
}

func splitExt(path string) (base, ext string) {
	ext = filepath.Ext(path)
	return strings.TrimSuffix(path, ext), ext
}
