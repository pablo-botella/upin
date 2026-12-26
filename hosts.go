package upin

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// HostsFile is a hosts file. The zero value is the one of the system.
//
// What an operation does not have to change is written back byte by byte:
// comments, blank lines, odd spacing and the line ending of each line. When
// there is nothing to change the file is not written at all, so no
// privileges are needed either. The change replaces the file in one go.
type HostsFile struct {
	Path    string // default: SystemHostsPath
	Comment bool   // comment out the entries taken out instead of deleting them
}

// HostsEntry is one active line of a hosts file.
type HostsEntry struct {
	Address string   `json:"address"` // as written in the file
	Names   []string `json:"names"`
	Comment string   `json:"comment"` // text after '#' on the same line, if any
	Line    int      `json:"line"`    // line number in the file, from 1
}

func (h HostsFile) path() string {
	if h.Path != "" {
		return h.Path
	}
	return SystemHostsPath()
}

// List returns the active entries of the file, in order. Lines commented
// out and lines that are not an address and its names are not listed.
func (h HostsFile) List() ([]HostsEntry, error) {
	text, err := readHosts(h.path())
	if err != nil {
		return nil, err
	}
	entries := []HostsEntry{}
	for i, l := range text.lines {
		addr, names, ok := parseHostsLine(l.body)
		if !ok {
			continue
		}
		e := HostsEntry{Address: addr.text, Names: names, Line: i + 1}
		if _, comment, ok := strings.Cut(l.body, "#"); ok {
			e.Comment = strings.TrimSpace(comment)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// Set makes each name resolve to the address, and reports whether the file
// had to be changed. When it ends, each name is there once for the family of
// the address (IPv4 or IPv6) and with that address: entries of the same
// family that give it another one are taken out. The other family is left
// alone, since a name may have one address of each. A file that does not
// exist is created.
//
// It fails with ErrNotElevated when the system denies the change for lack
// of privileges.
func (h HostsFile) Set(address string, names ...string) (changed bool, err error) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return false, fmt.Errorf("invalid IP address %q", address)
	}
	if names, err = checkHostsNames(names); err != nil {
		return false, err
	}
	text, err := readHosts(h.path())
	if errors.Is(err, fs.ErrNotExist) {
		text, err = &hostsText{}, nil
	}
	if err != nil {
		return false, err
	}

	var present []string
	text.takeOut(h.Comment, func(a netip.Addr, name string) bool {
		name = strings.ToLower(name)
		if a.Is4() != addr.Is4() || !slices.Contains(names, name) {
			return false
		}
		if a != addr || slices.Contains(present, name) {
			return true
		}
		present = append(present, name)
		return false
	})
	missing := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(present, n) })
	if h.Comment {
		missing = text.uncomment(addr, missing)
	}
	if len(missing) > 0 {
		text.add(address + "\t" + strings.Join(missing, " "))
	}
	return h.write(text)
}

// Remove takes out the entries of the names, in both families, and reports
// whether the file had to be changed. It fails with ErrNotElevated when the
// system denies the change for lack of privileges.
func (h HostsFile) Remove(names ...string) (changed bool, err error) {
	if names, err = checkHostsNames(names); err != nil {
		return false, err
	}
	text, err := readHosts(h.path())
	if err != nil {
		return false, err
	}
	text.takeOut(h.Comment, func(_ netip.Addr, name string) bool {
		return slices.Contains(names, strings.ToLower(name))
	})
	return h.write(text)
}

// ErrHostsChanged is returned by Replace when the line it was asked to
// change is no longer the one it was told.
var ErrHostsChanged = errors.New("the hosts file is not as it was read: read it again")

// Replace changes one entry: the line old.Line, which has to give
// old.Address to old.Names still, ends up giving address to names, and
// reports whether the file had to be changed. The line keeps its place, the
// spacing in front of it and its comment. With no names the line is taken
// out, and address is not looked at.
//
// As with Set, each name ends up once for the family of the address: other
// entries of that family that give it another address lose it.
//
// It fails with ErrHostsChanged when the line is not what old says, and
// with ErrNotElevated when the system denies the change for lack of
// privileges.
func (h HostsFile) Replace(old HostsEntry, address string, names ...string) (changed bool, err error) {
	var addr netip.Addr
	if len(names) > 0 {
		if addr, err = netip.ParseAddr(address); err != nil {
			return false, fmt.Errorf("invalid IP address %q", address)
		}
		if names, err = checkHostsNames(names); err != nil {
			return false, err
		}
	}
	text, err := readHosts(h.path())
	if err != nil {
		return false, err
	}
	i := old.Line - 1
	if i < 0 || i >= len(text.lines) {
		return false, ErrHostsChanged
	}
	line := text.lines[i]
	was, wasNames, ok := parseHostsLine(line.body)
	if !ok || was.text != old.Address || !slices.Equal(wasNames, old.Names) {
		return false, ErrHostsChanged
	}
	if len(names) > 0 && was.Addr == addr && slices.EqualFunc(wasNames, names, strings.EqualFold) {
		return false, nil
	}

	var put []hostsLine
	if h.Comment && !text.hasComment(nil, was.Addr, wasNames) {
		c := hostsLine{"# " + line.body, line.eol}
		if c.eol == "" && len(names) > 0 {
			c.eol = text.eol()
		}
		put = append(put, c)
	}
	if len(names) > 0 {
		active, _, _ := strings.Cut(line.body, "#")
		lead := active[:len(active)-len(strings.TrimLeft(active, " \t\r\v\f"))]
		tail := active[len(strings.TrimRight(active, " \t\r\v\f")):]
		body := lead + address + "\t" + strings.Join(names, " ") + tail + line.body[len(active):]
		put = append(put, hostsLine{body, line.eol})
	}
	text.lines = slices.Concat(text.lines[:i], put, text.lines[i+1:])
	if len(names) > 0 {
		text.takeOut(h.Comment, func(a netip.Addr, name string) bool {
			return a.Is4() == addr.Is4() && a != addr && slices.Contains(names, strings.ToLower(name))
		})
	}
	return h.write(text)
}

// checkHostsNames validates the names and returns them in lower case and
// without repetitions.
func checkHostsNames(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, errors.New("at least one host name is required")
	}
	var out []string
	for _, name := range names {
		if !isHostsName(name) {
			return nil, fmt.Errorf("invalid host name %q", name)
		}
		if name = strings.ToLower(name); !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out, nil
}

func isHostsName(name string) bool {
	if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// ---

type hostsLine struct {
	body string // without the line ending
	eol  string // "\n", "\r\n" or "" on a last line without it
}

type hostsText struct {
	original []byte
	exists   bool
	bom      string
	lines    []hostsLine
	ending   string // the first line ending read, "" when there is none
}

const utf8BOM = "\xEF\xBB\xBF"

func readHosts(path string) (*hostsText, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("%s: not a text file, or one in UTF-16, which no system reads as a hosts file", path)
	}
	t := &hostsText{original: data, exists: true}
	rest := string(data)
	if strings.HasPrefix(rest, utf8BOM) {
		t.bom, rest = utf8BOM, rest[len(utf8BOM):]
	}
	for rest != "" {
		i := strings.IndexByte(rest, '\n')
		if i < 0 {
			t.lines = append(t.lines, hostsLine{rest, ""})
			break
		}
		l := hostsLine{rest[:i], "\n"}
		if strings.HasSuffix(l.body, "\r") {
			l = hostsLine{l.body[:i-1], "\r\n"}
		}
		if t.ending == "" {
			t.ending = l.eol
		}
		t.lines = append(t.lines, l)
		rest = rest[i+1:]
	}
	return t, nil
}

func (t *hostsText) bytes() []byte {
	var b bytes.Buffer
	b.WriteString(t.bom)
	for _, l := range t.lines {
		b.WriteString(l.body)
		b.WriteString(l.eol)
	}
	return b.Bytes()
}

// eol returns the line ending the file uses.
func (t *hostsText) eol() string {
	if t.ending != "" {
		return t.ending
	}
	if runtime.GOOS == "windows" {
		return "\r\n"
	}
	return "\n"
}

// hostsAddr is an address with its spelling in the file.
type hostsAddr struct {
	netip.Addr
	text string
}

// parseHostsLine reads an active line: an address and at least one name.
func parseHostsLine(body string) (addr hostsAddr, names []string, ok bool) {
	active, _, _ := strings.Cut(body, "#")
	fields := strings.Fields(active)
	if len(fields) < 2 {
		return hostsAddr{}, nil, false
	}
	a, err := netip.ParseAddr(fields[0])
	if err != nil {
		return hostsAddr{}, nil, false
	}
	return hostsAddr{a, fields[0]}, fields[1:], true
}

// uncommented returns a line commented out without its mark.
func uncommented(body string) (string, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(body), "#")
	return strings.TrimSpace(rest), ok
}

// takeOut removes from the active lines the names that out answers true
// for. A line left without names goes away. With comment, what is taken out
// stays as a comment, unless the same comment is there already.
func (t *hostsText) takeOut(comment bool, out func(netip.Addr, string) bool) {
	var lines []hostsLine
	for _, l := range t.lines {
		addr, names, ok := parseHostsLine(l.body)
		if !ok {
			lines = append(lines, l)
			continue
		}
		var removed []string
		drop := make([]bool, len(names))
		for i, name := range names {
			if out(addr.Addr, name) {
				drop[i] = true
				removed = append(removed, name)
			}
		}
		if len(removed) == 0 {
			lines = append(lines, l)
			continue
		}
		all := len(removed) == len(names)
		if comment && !t.hasComment(lines, addr.Addr, removed) {
			c := hostsLine{"# " + addr.text + " " + strings.Join(removed, " "), l.eol}
			if all {
				c.body = "# " + l.body
			} else if c.eol == "" {
				c.eol = t.eol()
			}
			lines = append(lines, c)
		}
		if !all {
			lines = append(lines, hostsLine{dropNames(l.body, drop), l.eol})
		}
	}
	t.lines = lines
}

// hasComment reports whether the address with exactly those names is
// already commented out, in the file or among the lines written so far.
func (t *hostsText) hasComment(written []hostsLine, addr netip.Addr, names []string) bool {
	for _, l := range append(slices.Clone(written), t.lines...) {
		if text, ok := uncommented(l.body); ok {
			a, n, ok := parseHostsLine(text)
			if ok && a.Addr == addr && slices.EqualFunc(n, names, strings.EqualFold) {
				return true
			}
		}
	}
	return false
}

// dropNames removes names by position from a line, with the spacing in
// front of each, and leaves the rest of the line as it is.
func dropNames(body string, drop []bool) string {
	active, _, _ := strings.Cut(body, "#")
	var b strings.Builder
	field := -2 // becomes -1 on the address and 0 on the first name
	for rest := active; rest != ""; {
		n := len(rest) - len(strings.TrimLeft(rest, " \t\r\v\f"))
		gap, word := rest[:n], rest[n:]
		if word == "" {
			b.WriteString(gap)
			break
		}
		if i := strings.IndexAny(word, " \t\r\v\f"); i >= 0 {
			word = word[:i]
		}
		if field++; field < 0 || !drop[field] {
			b.WriteString(gap + word)
		}
		rest = rest[n+len(word):]
	}
	b.WriteString(body[len(active):])
	return b.String()
}

// uncomment brings back the lines commented out that give the address to
// some of the names and to no other, and returns the names still missing.
func (t *hostsText) uncomment(addr netip.Addr, missing []string) []string {
	for i, l := range t.lines {
		text, ok := uncommented(l.body)
		if !ok {
			continue
		}
		a, names, ok := parseHostsLine(text)
		if !ok || a.Addr != addr {
			continue
		}
		all := !slices.ContainsFunc(names, func(n string) bool {
			return !slices.Contains(missing, strings.ToLower(n))
		})
		if !all {
			continue
		}
		t.lines[i].body = text
		missing = slices.DeleteFunc(missing, func(m string) bool {
			return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, m) })
		})
	}
	return missing
}

// add writes a line at the end.
func (t *hostsText) add(body string) {
	eol := t.eol()
	if n := len(t.lines); n > 0 && t.lines[n-1].eol == "" {
		t.lines[n-1].eol = eol
	}
	t.lines = append(t.lines, hostsLine{body, eol})
}

// write replaces the file when the text is no longer the one read.
func (h HostsFile) write(t *hostsText) (changed bool, err error) {
	data := t.bytes()
	if t.exists && bytes.Equal(data, t.original) {
		return false, nil
	}
	path := h.path()
	err = replaceFile(path, data)
	if errors.Is(err, fs.ErrPermission) && !IsElevated() {
		return false, fmt.Errorf("%w to change %s", ErrNotElevated, path)
	}
	if err != nil {
		return false, fmt.Errorf("writing %s: %w", path, err)
	}
	return true, nil
}

// replaceFile writes the data to a temporary file in the same folder, and
// puts it in the place of path, with the permissions of the old file.
func replaceFile(path string, data []byte) error {
	// A link is kept: what changes is the file it leads to.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	temp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = swapFile(temp, path)
	}
	if err != nil {
		os.Remove(temp)
	}
	return err
}
