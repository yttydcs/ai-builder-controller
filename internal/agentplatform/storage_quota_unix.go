//go:build linux || darwin

package agentplatform

import "syscall"

func localDiskQuota(directory string) (*StorageQuota, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(directory, &stat); err != nil {
		return nil, err
	}
	block := uint64(stat.Bsize)
	return &StorageQuota{TotalBytes: stat.Blocks * block, FreeBytes: uint64(stat.Bavail) * block, UsedBytes: (stat.Blocks - stat.Bfree) * block}, nil
}
