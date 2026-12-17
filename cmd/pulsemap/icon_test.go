package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The exe built for each architecture carries the icon (D167): RT_GROUP_ICON 1 lists every
// image of scripts/icon/pulsemap.ico, and each RT_ICON holds exactly that image's bytes, read
// back through the linker's relocations. Cross-builds, so it runs on any machine.
func TestExeCarriesIcon(t *testing.T) {
	ico, err := os.ReadFile(filepath.Join("..", "..", "scripts", "icon", "pulsemap.ico"))
	if err != nil {
		t.Fatal(err)
	}
	want := icoImages(ico)
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			exe := filepath.Join(t.TempDir(), "pulsemap.exe")
			build := exec.Command("go", "build", "-o", exe, ".")
			build.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+arch, "CGO_ENABLED=0")
			if out, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build: %v\n%s", err, out)
			}
			f, err := pe.Open(exe)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			icons, groups := resources(t, f)
			group, ok := groups[1]
			if !ok || len(groups) != 1 {
				t.Fatalf("icon groups %v, want only 1", keys(groups))
			}
			if n := int(binary.LittleEndian.Uint16(group[4:])); n != len(want) || len(icons) != len(want) {
				t.Fatalf("group lists %d images, the exe has %d, the .ico %d", n, len(icons), len(want))
			}
			for i, img := range want {
				id := binary.LittleEndian.Uint16(group[6+14*i+12:])
				if !bytes.Equal(icons[uint32(id)], img) {
					t.Errorf("icon %d (the .ico's image %d) differs from the .ico", id, i)
				}
			}
		})
	}
}

// resources reads the exe's RT_ICON and RT_GROUP_ICON data by id (first language).
func resources(t *testing.T, f *pe.File) (icons, groups map[uint32][]byte) {
	s := f.Section(".rsrc")
	if s == nil {
		t.Fatal("no .rsrc section")
	}
	data, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	u32 := func(at uint32) uint32 { return binary.LittleEndian.Uint32(data[at:]) }
	entries := func(dir uint32) (ids, to []uint32) {
		n := uint32(binary.LittleEndian.Uint16(data[dir+12:])) + uint32(binary.LittleEndian.Uint16(data[dir+14:]))
		for i := uint32(0); i < n; i++ {
			ids = append(ids, u32(dir+16+8*i))
			to = append(to, u32(dir+20+8*i))
		}
		return ids, to
	}
	read := func(typeDir uint32) map[uint32][]byte {
		out := map[uint32][]byte{}
		ids, to := entries(typeDir &^ 0x80000000)
		for i, id := range ids {
			_, langs := entries(to[i] &^ 0x80000000)
			e := langs[0]
			rva, size := u32(e), u32(e+4)
			off := rva - s.VirtualAddress
			if rva < s.VirtualAddress || uint64(off)+uint64(size) > uint64(len(data)) {
				t.Fatalf("resource %d: address %#x, %d bytes, outside .rsrc (were its relocations applied?)", id, rva, size)
			}
			out[id] = data[off : off+size]
		}
		return out
	}
	ids, to := entries(0)
	for i, id := range ids {
		switch id {
		case 3:
			icons = read(to[i])
		case 14:
			groups = read(to[i])
		}
	}
	return icons, groups
}

func icoImages(ico []byte) [][]byte {
	var imgs [][]byte
	for i := 0; i < int(binary.LittleEndian.Uint16(ico[4:])); i++ {
		e := ico[6+16*i:]
		size, off := binary.LittleEndian.Uint32(e[8:]), binary.LittleEndian.Uint32(e[12:])
		imgs = append(imgs, ico[off:off+size])
	}
	return imgs
}

func keys(m map[uint32][]byte) []uint32 {
	var k []uint32
	for id := range m {
		k = append(k, id)
	}
	return k
}
