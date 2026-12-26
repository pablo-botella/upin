package upin

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestHostsSetAndRemove(t *testing.T) {
	const bom = "\xEF\xBB\xBF"
	set := func(address string, names ...string) func(HostsFile) (bool, error) {
		return func(h HostsFile) (bool, error) { return h.Set(address, names...) }
	}
	remove := func(names ...string) func(HostsFile) (bool, error) {
		return func(h HostsFile) (bool, error) { return h.Remove(names...) }
	}
	tests := []struct {
		name    string
		comment bool
		before  string
		do      func(HostsFile) (bool, error)
		after   string
	}{
		{"add to CRLF", false, "# top\r\n\r\n 127.0.0.1\t localhost  # me\r\n", set("10.0.0.5", "box", "b2"),
			"# top\r\n\r\n 127.0.0.1\t localhost  # me\r\n10.0.0.5\tbox b2\r\n"},
		{"add to LF", false, "127.0.0.1 localhost\n", set("10.0.0.5", "box"),
			"127.0.0.1 localhost\n10.0.0.5\tbox\n"},
		{"last line without ending", false, "a\r\n127.0.0.1 localhost", set("10.0.0.5", "box"),
			"a\r\n127.0.0.1 localhost\r\n10.0.0.5\tbox\r\n"},
		{"byte order mark", false, bom + "127.0.0.1 box\n", set("10.0.0.5", "box"),
			bom + "10.0.0.5\tbox\n"},
		{"mixed endings stay", false, "a\nb\r\n10.0.0.5 box", remove("other"), "a\nb\r\n10.0.0.5 box"},
		{"already there", false, "10.0.0.5  BOX other", set("10.0.0.5", "box"), "10.0.0.5  BOX other"},
		{"shadowed by an earlier line", false, "127.0.0.1 box\n192.0.2.1 box\n", set("192.0.2.1", "box"),
			"192.0.2.1 box\n"},
		{"repeated", false, "10.0.0.5 box box\n10.0.0.5 box\n", set("10.0.0.5", "box"), "10.0.0.5 box\n"},
		{"leaves the others of the line", false, "127.0.0.1\tone  box   two # c\n", set("10.0.0.5", "box"),
			"127.0.0.1\tone   two # c\n10.0.0.5\tbox\n"},
		{"families live together", false, "::1 box\n127.0.0.1 box\n", set("10.0.0.5", "box"),
			"::1 box\n10.0.0.5\tbox\n"},
		{"same IPv6, other spelling", false, "0:0:0:0:0:0:0:1 box\n", set("::1", "box"), "0:0:0:0:0:0:0:1 box\n"},
		{"repeated in the call", false, "", set("10.0.0.5", "box", "BOX"), "10.0.0.5\tbox" + (&hostsText{}).eol()},
		{"commented out is not there", false, "# 10.0.0.5 box\n", set("10.0.0.5", "box"),
			"# 10.0.0.5 box\n10.0.0.5\tbox\n"},
		{"remove from both families", false, "::1 box\nx\n127.0.0.1 box a\n", remove("box"), "x\n127.0.0.1 a\n"},
		{"remove what is not there", false, "127.0.0.1 a\n", remove("box"), "127.0.0.1 a\n"},

		{"comment a whole line", true, "127.0.0.1\tbox # c\r\n", remove("box"), "# 127.0.0.1\tbox # c\r\n"},
		{"comment part of a line", true, "127.0.0.1 box other", remove("box"),
			"# 127.0.0.1 box" + (&hostsText{}).eol() + "127.0.0.1 other"},
		{"same comment only once", true, "# 127.0.0.1 box\n127.0.0.1 box\n", remove("box"), "# 127.0.0.1 box\n"},
		{"change and comment", true, "127.0.0.1 box\n", set("10.0.0.5", "box"),
			"# 127.0.0.1 box\n10.0.0.5\tbox\n"},
		{"change back", true, "# 127.0.0.1 box\n10.0.0.5\tbox\n", set("127.0.0.1", "box"),
			"127.0.0.1 box\n# 10.0.0.5\tbox\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeT(t, t.TempDir(), "hosts", []byte(tt.before))
			old := time.Now().Add(-time.Hour)
			if err := os.Chtimes(path, old, old); err != nil {
				t.Fatal(err)
			}
			h := HostsFile{Path: path, Comment: tt.comment}
			changed, err := tt.do(h)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(readT(t, path)); got != tt.after {
				t.Errorf("got  %q\nwant %q", got, tt.after)
			}
			if want := tt.before != tt.after; changed != want {
				t.Errorf("changed is %v", changed)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if written := time.Since(info.ModTime()) < 30*time.Minute; written != changed {
				t.Errorf("changed is %v and written is %v", changed, written)
			}
			// Doing it again never changes anything.
			if again, err := tt.do(h); err != nil || again {
				t.Errorf("second time: changed %v, %v", again, err)
			}
			if files := globT(t, filepath.Dir(path)); len(files) != 1 {
				t.Errorf("files left behind: %v", files)
			}
		})
	}
}

func TestHostsList(t *testing.T) {
	path := writeT(t, t.TempDir(), "hosts", []byte(
		"# 10.0.0.1 no\r\n\r\n127.0.0.1\tlocalhost box # me\r\nnot an entry\r\n10.0.0.9\r\nfe80::1%lo0 localhost"))
	got, err := HostsFile{Path: path}.List()
	if err != nil {
		t.Fatal(err)
	}
	want := []HostsEntry{
		{"127.0.0.1", []string{"localhost", "box"}, "me", 3},
		{"fe80::1%lo0", []string{"localhost"}, "", 6},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

func TestHostsMissingFile(t *testing.T) {
	h := HostsFile{Path: filepath.Join(t.TempDir(), "hosts")}
	if _, err := h.List(); err == nil {
		t.Error("List: no error")
	}
	if _, err := h.Remove("box"); err == nil {
		t.Error("Remove: no error")
	}
	if changed, err := h.Set("10.0.0.5", "box"); err != nil || !changed {
		t.Errorf("Set: %v, %v", changed, err)
	}
	if got := strings.TrimSpace(string(readT(t, h.Path))); got != "10.0.0.5\tbox" {
		t.Errorf("got %q", got)
	}
}

func TestHostsBadInput(t *testing.T) {
	before := "127.0.0.1 a\n"
	path := writeT(t, t.TempDir(), "hosts", []byte(before))
	h := HostsFile{Path: path}
	for _, address := range []string{"", "box", "10.0.0", "10.0.0.5/24"} {
		if _, err := h.Set(address, "box"); err == nil {
			t.Errorf("address %q accepted", address)
		}
	}
	for _, name := range []string{"", "a b", "a#b", "a\nb", "10.0.0.6", "a..b", "-a", "\u00f1", "*.example.com", strings.Repeat("a", 64)} {
		if _, err := h.Set("10.0.0.5", name); err == nil {
			t.Errorf("name %q accepted by Set", name)
		}
		if _, err := h.Remove(name); err == nil {
			t.Errorf("name %q accepted by Remove", name)
		}
	}
	if _, err := h.Set("10.0.0.5"); err == nil {
		t.Error("no names accepted")
	}
	if got := string(readT(t, path)); got != before {
		t.Errorf("the file changed: %q", got)
	}
	utf16 := writeT(t, t.TempDir(), "hosts", []byte{0xFF, 0xFE, '1', 0})
	if _, err := (HostsFile{Path: utf16}).Set("10.0.0.5", "box"); err == nil {
		t.Error("a UTF-16 file was accepted")
	}
}

// The file of the system is only read.
func TestHostsSystemFile(t *testing.T) {
	if _, err := os.Stat(SystemHostsPath()); err != nil {
		t.Skip(err)
	}
	if _, err := (HostsFile{}).List(); err != nil {
		t.Error(err)
	}
}

func TestHostsReplace(t *testing.T) {
	entry := func(line int, address string, names ...string) HostsEntry {
		return HostsEntry{Address: address, Names: names, Line: line}
	}
	tests := []struct {
		name    string
		comment bool
		before  string
		old     HostsEntry
		address string
		names   []string
		after   string
		err     error
	}{
		{"address", false, "# top\r\n 10.0.0.5  box b2  # mine\r\n::1 box\r\n", entry(2, "10.0.0.5", "box", "b2"),
			"10.0.0.9", []string{"box", "b2"}, "# top\r\n 10.0.0.9\tbox b2  # mine\r\n::1 box\r\n", nil},
		{"names", false, "10.0.0.5 box b2\n", entry(1, "10.0.0.5", "box", "b2"),
			"10.0.0.5", []string{"box", "b3"}, "10.0.0.5\tbox b3\n", nil},
		{"other family", false, "10.0.0.5 box\n::1 box\n", entry(1, "10.0.0.5", "box"),
			"::2", []string{"box"}, "::2\tbox\n", nil},
		{"takes the name from another line", false, "10.0.0.5 box\n10.0.0.6 b2 b3\n", entry(1, "10.0.0.5", "box"),
			"10.0.0.5", []string{"box", "b3"}, "10.0.0.5\tbox b3\n10.0.0.6 b2\n", nil},
		{"same thing", false, "10.0.0.5  BOX b2", entry(1, "10.0.0.5", "BOX", "b2"),
			"10.0.0.5", []string{"box", "b2"}, "10.0.0.5  BOX b2", nil},
		{"take out", false, "a\n10.0.0.5 box # c\nb\n", entry(2, "10.0.0.5", "box"), "", nil, "a\nb\n", nil},
		{"take out only that line", false, "10.0.0.5 box\n::1 box\n", entry(2, "::1", "box"), "", nil,
			"10.0.0.5 box\n", nil},
		{"comment and change", true, "10.0.0.5 box", entry(1, "10.0.0.5", "box"), "10.0.0.9", []string{"box"},
			"# 10.0.0.5 box" + (&hostsText{}).eol() + "10.0.0.9\tbox", nil},
		{"comment out", true, "10.0.0.5 box\n", entry(1, "10.0.0.5", "box"), "", nil, "# 10.0.0.5 box\n", nil},
		{"the line moved", false, "x\n10.0.0.5 box\n", entry(1, "10.0.0.5", "box"), "10.0.0.9", []string{"box"},
			"x\n10.0.0.5 box\n", ErrHostsChanged},
		{"the line changed", false, "10.0.0.5 box b2\n", entry(1, "10.0.0.5", "box"), "", nil,
			"10.0.0.5 box b2\n", ErrHostsChanged},
		{"no such line", false, "10.0.0.5 box\n", entry(7, "10.0.0.5", "box"), "", nil, "10.0.0.5 box\n",
			ErrHostsChanged},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hosts")
			if err := os.WriteFile(path, []byte(tt.before), 0644); err != nil {
				t.Fatal(err)
			}
			changed, err := HostsFile{Path: path, Comment: tt.comment}.Replace(tt.old, tt.address, tt.names...)
			if !errors.Is(err, tt.err) || (tt.err == nil && err != nil) {
				t.Fatalf("error %v, want %v", err, tt.err)
			}
			after, _ := os.ReadFile(path)
			if string(after) != tt.after {
				t.Errorf("file %q, want %q", after, tt.after)
			}
			if changed != (tt.before != tt.after) {
				t.Errorf("changed = %v", changed)
			}
		})
	}
	h := HostsFile{Path: filepath.Join(t.TempDir(), "hosts")}
	os.WriteFile(h.Path, []byte("10.0.0.5 box\n"), 0644)
	for _, bad := range [][]string{{"nothing", "box"}, {"10.0.0.9", "not a name"}, {"10.0.0.9", "10.0.0.1"}} {
		if _, err := h.Replace(entry(1, "10.0.0.5", "box"), bad[0], bad[1]); err == nil || errors.Is(err, ErrHostsChanged) {
			t.Errorf("Replace(%q) = %v, want an error about the value", bad, err)
		}
	}
}
