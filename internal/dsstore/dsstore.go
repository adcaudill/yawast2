// Package dsstore reads the file names recorded in macOS .DS_Store files.
//
// Finder stores per-folder view settings in .DS_Store: a "buddy allocator"
// file whose DSDB B-tree holds records keyed by the names of the folder's
// files and subfolders. A .DS_Store left on a web server therefore lists
// content that may not be linked anywhere.
//
// The format is undocumented by Apple; this follows the descriptions by
// Mark Mentovai and Wim Lewis (https://metacpan.org/dist/Mac-Finder-DSStore)
// and Sebastian Neef's analysis (https://0day.work/parsing-the-ds_store-file-format/).
// Input is untrusted: every offset is bounds-checked and work is bounded.
package dsstore

import (
	"encoding/binary"
	"errors"
	"sort"
	"unicode/utf16"
)

// ErrFormat reports data that is not a readable .DS_Store.
var ErrFormat = errors.New("not a valid .DS_Store file")

// Magic is the start of every .DS_Store file.
var Magic = []byte{0, 0, 0, 1, 'B', 'u', 'd', '1'}

// Entry is a name recorded in a .DS_Store.
type Entry struct {
	Name string
	// Dir reports that the entry has folder view settings (records only
	// folders have), so it is certainly a directory. Entries without them
	// may be files or folders.
	Dir bool
}

// Limits on work, so a crafted file cannot loop or exhaust memory.
const (
	maxNodes   = 4096
	maxRecords = 100000
	maxNameLen = 1024 // UTF-16 code units; HFS+ and APFS allow 255
)

// folderCodes are record types Finder writes only for folders (window and
// view settings, list-view disclosure state).
var folderCodes = map[string]bool{
	"bwsp": true, "lsvp": true, "lsvP": true, "lsvC": true, "lsvo": true, "lsvt": true,
	"icvp": true, "icvo": true, "icvt": true, "vSrn": true, "fwi0": true, "fwsw": true,
	"fwvh": true, "dscl": true, "vstl": true, "pict": true, "BKGD": true, "ICVO": true, "LSVO": true,
}

// Parse returns the distinct names in a .DS_Store, sorted, excluding "."
// (the folder itself).
func Parse(data []byte) ([]Entry, error) {
	if len(data) < 36 || string(data[:8]) != string(Magic) {
		return nil, ErrFormat
	}
	// Offsets in the file are relative to byte 4.
	file := data[4:]
	be := binary.BigEndian
	rootOff, rootSize, rootOff2 := be.Uint32(file[4:]), be.Uint32(file[8:]), be.Uint32(file[12:])
	if rootOff != rootOff2 {
		return nil, ErrFormat
	}
	root, ok := slice(file, rootOff, rootSize)
	if !ok {
		return nil, ErrFormat
	}

	// Allocator root: block addresses, then a directory of named blocks.
	r := reader{b: root}
	nBlocks := r.u32()
	r.u32() // unknown
	if !r.ok() || nBlocks > 1<<16 {
		return nil, ErrFormat
	}
	blocks := make([]uint32, nBlocks)
	for i := range blocks {
		blocks[i] = r.u32()
	}
	// The address list is padded to a multiple of 256 entries.
	if pad := (256 - int(nBlocks)%256) % 256; pad > 0 {
		r.skip(pad * 4)
	}
	dsdb := -1
	for n := r.u32(); n > 0 && r.ok(); n-- {
		name := r.bytes(int(r.u8()))
		id := r.u32()
		if string(name) == "DSDB" {
			dsdb = int(id)
		}
	}
	if !r.ok() || dsdb < 0 {
		return nil, ErrFormat
	}
	block := func(id uint32) ([]byte, bool) {
		if int(id) >= len(blocks) {
			return nil, false
		}
		addr := blocks[id]
		off, shift := addr&^0x1f, addr&0x1f
		if shift < 5 || shift > 24 {
			return nil, false
		}
		return slice(file, off, 1<<shift)
	}

	hdr, ok := block(uint32(dsdb))
	if !ok {
		return nil, ErrFormat
	}
	h := reader{b: hdr}
	rootNode := h.u32()
	if !h.ok() {
		return nil, ErrFormat
	}

	p := parser{block: block, names: map[string]bool{}, dirs: map[string]bool{}, visited: map[uint32]bool{}}
	if err := p.node(rootNode, 0); err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(p.names))
	for n := range p.names {
		if n != "." && n != "" {
			out = append(out, Entry{Name: n, Dir: p.dirs[n]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

type parser struct {
	block   func(uint32) ([]byte, bool)
	names   map[string]bool
	dirs    map[string]bool
	visited map[uint32]bool
	records int
}

// node reads a B-tree node: a leaf (first word 0) holds records; an
// internal node alternates child pointers and records, ending with a child.
func (p *parser) node(id uint32, depth int) error {
	if p.visited[id] || len(p.visited) >= maxNodes || depth > 32 {
		return ErrFormat // a cycle, or more than any real folder needs
	}
	p.visited[id] = true
	b, ok := p.block(id)
	if !ok {
		return ErrFormat
	}
	r := reader{b: b}
	next, count := r.u32(), r.u32()
	if !r.ok() {
		return ErrFormat
	}
	for range count {
		if next != 0 {
			if err := p.node(r.u32(), depth+1); err != nil {
				return err
			}
		}
		if err := p.record(&r); err != nil {
			return err
		}
	}
	if next != 0 {
		return p.node(next, depth+1)
	}
	return nil
}

func (p *parser) record(r *reader) error {
	if p.records++; p.records > maxRecords {
		return ErrFormat
	}
	n := r.u32()
	if n > maxNameLen {
		return ErrFormat
	}
	units := make([]uint16, n)
	for i := range units {
		units[i] = r.u16()
	}
	code := r.bytes(4)
	typ := string(r.bytes(4))
	switch typ {
	case "long", "shor", "bool", "type":
		r.skip(4)
	case "comp", "dutc":
		r.skip(8)
	case "blob", "book":
		r.skip(int(r.u32()))
	case "ustr":
		r.skip(int(r.u32()) * 2)
	default:
		return ErrFormat
	}
	if !r.ok() {
		return ErrFormat
	}
	name := string(utf16.Decode(units))
	p.names[name] = true
	if folderCodes[string(code)] {
		p.dirs[name] = true
	}
	return nil
}

func slice(b []byte, off, size uint32) ([]byte, bool) {
	end := uint64(off) + uint64(size)
	if end > uint64(len(b)) {
		return nil, false
	}
	return b[off:end], true
}

// reader reads big-endian values; after any out-of-range read, bad is set
// and further reads return zero.
type reader struct {
	b   []byte
	i   int
	bad bool
}

func (r *reader) ok() bool { return !r.bad }

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b)-r.i {
		r.bad = true
		return nil
	}
	s := r.b[r.i : r.i+n]
	r.i += n
	return s
}

func (r *reader) u8() uint8 {
	if s := r.take(1); s != nil {
		return s[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if s := r.take(2); s != nil {
		return binary.BigEndian.Uint16(s)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if s := r.take(4); s != nil {
		return binary.BigEndian.Uint32(s)
	}
	return 0
}

func (r *reader) bytes(n int) []byte { return r.take(n) }
func (r *reader) skip(n int)         { r.take(n) }
