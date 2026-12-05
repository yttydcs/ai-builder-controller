package agentplatform

import (
	"syscall"
	"unsafe"
)

var getStorageDiskFreeSpace = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW")

func localDiskQuota(directory string) (*StorageQuota, error) {
	name, err := syscall.UTF16PtrFromString(directory)
	if err != nil {
		return nil, err
	}
	var available, total, free uint64
	ok, _, err := getStorageDiskFreeSpace.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&available)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&free)))
	if ok == 0 {
		return nil, err
	}
	return &StorageQuota{TotalBytes: total, FreeBytes: available, UsedBytes: total - free}, nil
}
