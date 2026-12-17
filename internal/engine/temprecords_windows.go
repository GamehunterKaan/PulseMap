package engine

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
)

// tempRecords creates an uncached capture's records file: a new, randomly named file in the temp
// folder that Windows deletes when its last handle closes, so a crash or kill leaves nothing
// behind (D15, D201).
func tempRecords() (*os.File, error) {
	const fileFlagDeleteOnClose = 0x04000000 // FILE_FLAG_DELETE_ON_CLOSE
	var nonce [8]byte
	rand.Read(nonce[:])
	path := filepath.Join(os.TempDir(), "pulsemap-"+hex.EncodeToString(nonce[:])+".records")
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.CREATE_NEW, fileFlagDeleteOnClose, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
