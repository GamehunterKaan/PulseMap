package main

import (
	"bytes"
	"encoding/binary"
)

// Machine types and each one's 32-bit image-relative relocation (the PE/COFF specification).
const (
	machineAMD64 = 0x8664
	machineARM64 = 0xaa64
	relAMD64     = 3 // IMAGE_REL_AMD64_ADDR32NB
	relARM64     = 2 // IMAGE_REL_ARM64_ADDR32NB
	rtIcon       = 3
	rtGroupIcon  = 14
	langEnUS     = 0x409
)

// resourceObject is a COFF object holding one .rsrc section with the .ico's images as RT_ICON
// 1..n and their directory as RT_GROUP_ICON 1: Gio loads icon 1 for its window, and Explorer
// shows the first icon group. Go's linker takes one such object per architecture (a second
// .rsrc is refused) and adds the section's address to each data entry through its relocation.
func resourceObject(machine uint16, ico []byte) []byte {
	imgs, _ := icoImages(ico)
	n := len(imgs)

	// The group: GRPICONDIR then a GRPICONDIRENTRY per image, the .ico's entries with the
	// file offset replaced by the RT_ICON's id.
	var group bytes.Buffer
	group.Write(ico[:6])
	for i := 0; i < n; i++ {
		group.Write(ico[6+16*i : 6+16*i+12])
		_ = binary.Write(&group, binary.LittleEndian, uint16(i+1))
	}

	// Layout: the root, the two type directories, a language directory per resource, the data
	// entries, then the data itself, 8-byte aligned.
	dir := func(entries int) int { return 16 + 8*entries }
	root := 0
	iconDir := root + dir(2)
	groupDir := iconDir + dir(n)
	langDirs := groupDir + dir(1) // n+1 of them, one entry each
	entries := langDirs + (n+1)*dir(1)
	payload := append(append([][]byte{}, imgs...), group.Bytes())
	offs := make([]int, len(payload))
	end := align8(entries + 16*len(payload))
	for i, p := range payload {
		offs[i] = end
		end = align8(end + len(p))
	}

	sec := make([]byte, end)
	le16 := func(at int, v uint16) { binary.LittleEndian.PutUint16(sec[at:], v) }
	le32 := func(at int, v uint32) { binary.LittleEndian.PutUint32(sec[at:], v) }
	header := func(at, ids int) { le16(at+14, uint16(ids)) } // all else 0: no named entries
	entry := func(dirAt, i int, id uint32, to int, sub bool) {
		at := dirAt + 16 + 8*i
		le32(at, id)
		v := uint32(to)
		if sub {
			v |= 0x80000000
		}
		le32(at+4, v)
	}
	header(root, 2)
	entry(root, 0, rtIcon, iconDir, true) // ids ascending
	entry(root, 1, rtGroupIcon, groupDir, true)
	header(iconDir, n)
	for i := 0; i < n; i++ {
		entry(iconDir, i, uint32(i+1), langDirs+i*dir(1), true)
	}
	header(groupDir, 1)
	entry(groupDir, 0, 1, langDirs+n*dir(1), true)
	var relocs []uint32
	for i := range payload {
		ld := langDirs + i*dir(1)
		header(ld, 1)
		e := entries + 16*i
		entry(ld, 0, langEnUS, e, false)
		le32(e, uint32(offs[i])) // the data's offset in the section; the linker adds its address
		le32(e+4, uint32(len(payload[i])))
		relocs = append(relocs, uint32(e))
		copy(sec[offs[i]:], payload[i])
	}

	rel := uint16(relAMD64)
	if machine == machineARM64 {
		rel = relARM64
	}
	const fileHeader, sectionHeader = 20, 40
	rawAt := fileHeader + sectionHeader
	relocAt := rawAt + len(sec)
	symAt := relocAt + 10*len(relocs)

	var b bytes.Buffer
	le := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	le(machine)
	le(uint16(1))     // sections
	le(uint32(0))     // time stamp: 0, so the file is reproducible
	le(uint32(symAt)) // symbol table
	le(uint32(1))     // symbols
	le(uint16(0))     // optional header
	le(uint16(0))     // characteristics
	b.WriteString(".rsrc\x00\x00\x00")
	le([2]uint32{0, 0}) // virtual size, address
	le(uint32(len(sec)))
	le(uint32(rawAt))
	le(uint32(relocAt))
	le(uint32(0)) // line numbers
	le(uint16(len(relocs)))
	le(uint16(0))
	le(uint32(0x40000040)) // initialised data, readable
	b.Write(sec)
	for _, r := range relocs {
		le(r)         // where
		le(uint32(0)) // symbol 0: the section
		le(rel)
	}
	b.WriteString(".rsrc\x00\x00\x00")
	le(uint32(0))  // value
	le(int16(1))   // section 1
	le(uint16(0))  // type
	b.WriteByte(3) // IMAGE_SYM_CLASS_STATIC
	b.WriteByte(0) // no aux symbols
	le(uint32(4))  // an empty string table
	return b.Bytes()
}

func align8(n int) int { return (n + 7) &^ 7 }
