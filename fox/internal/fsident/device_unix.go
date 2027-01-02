//go:build unix

package fsident

import (
	"os"
	"syscall"
)

func sameDevice(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	sa, okA := a.Sys().(*syscall.Stat_t)
	sb, okB := b.Sys().(*syscall.Stat_t)
	if !okA || !okB || sa == nil || sb == nil {
		return true
	}
	return sa.Dev == sb.Dev
}
