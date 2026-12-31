package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const goodSnapshot = "ubixvault-snapshot v1\n" + `{"key":"core/keyring","value":"AA=="}` + "\n"

func fetchText(s string) func(io.Writer) error {
	return func(w io.Writer) error { _, err := io.WriteString(w, s); return err }
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestFailedSnapshotKeepsTheLastGoodOne(t *testing.T) {
	broken := errors.New("connection lost")
	for name, fetch := range map[string]func(io.Writer) error{
		"refused":  func(io.Writer) error { return broken },
		"cut off":  func(w io.Writer) error { _, _ = io.WriteString(w, goodSnapshot[:40]); return broken },
		"empty":    fetchText(""),
		"mid-line": fetchText(goodSnapshot + `{"key":"b","val`),
		// What a server before 1.11 sent when storage failed part way, with a 200.
		"error at the end": fetchText(goodSnapshot + `{"errors":["internal error"]}` + "\n"),
		"no keyring":       fetchText("ubixvault-snapshot v1\n" + `{"key":"a","value":"AA=="}` + "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "v.snapshot")
			if err := os.WriteFile(path, []byte("last good"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := saveSnapshotFile(path, 0, time.Now(), fetch); err == nil {
				t.Fatal("no error")
			}
			if got, _ := os.ReadFile(path); string(got) != "last good" { //nolint:gosec // G304: a path under t.TempDir
				t.Fatalf("the last good snapshot was replaced with %q", got)
			}
			if got := dirNames(t, dir); !reflect.DeepEqual(got, []string{"v.snapshot"}) {
				t.Fatalf("left behind: %v", got)
			}
		})
	}
}

func TestSnapshotReplacesTheOldFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.snapshot")
	for range 2 {
		got, err := saveSnapshotFile(path, 0, time.Now(), fetchText(goodSnapshot))
		if err != nil || got != path {
			t.Fatalf("save = %q, %v", got, err)
		}
	}
	if got, _ := os.ReadFile(path); string(got) != goodSnapshot { //nolint:gosec // G304: a path under t.TempDir
		t.Fatalf("saved %q", got)
	}
}

func TestSnapshotHistory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.snapshot")
	others := []string{"v.snapshot", "v-before-upgrade.snapshot", "w-20200101T000000Z.snapshot", "v-20200101T000000Z.txt"}
	for _, n := range others {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)
	for i := range 4 {
		if _, err := saveSnapshotFile(path, 2, start.Add(time.Duration(i)*6*time.Hour), fetchText(goodSnapshot)); err != nil {
			t.Fatal(err)
		}
		if _, err := pruneSnapshots(path, 2); err != nil {
			t.Fatal(err)
		}
	}
	got := strings.Join(dirNames(t, dir), " ")
	want := "v-20200101T000000Z.txt v-20270101T060000Z.snapshot v-20270101T120000Z.snapshot v-before-upgrade.snapshot v.snapshot w-20200101T000000Z.snapshot"
	if got != want {
		t.Fatalf("files:\n got %s\nwant %s", got, want)
	}
}

func TestPartialsOfKilledRunsAreRemoved(t *testing.T) {
	for _, keep := range []int{0, 2} {
		dir, now := t.TempDir(), time.Now()
		for name, age := range map[string]time.Duration{
			".v.snapshot.partial-1": 25 * time.Hour, // left behind
			".v.snapshot.partial-2": time.Hour,      // may still be going
			".w.snapshot.partial-3": 25 * time.Hour, // another vault's
		} {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := saveSnapshotFile(filepath.Join(dir, "v.snapshot"), keep, now, fetchText(goodSnapshot)); err != nil {
			t.Fatal(err)
		}
		got := dirNames(t, dir)
		if len(got) != 3 || got[0] != ".v.snapshot.partial-2" || got[1] != ".w.snapshot.partial-3" {
			t.Fatalf("keep %d: files = %v", keep, got)
		}
	}
}
