//go:build !unix

package fsident

import "os"

func sameDevice(a, b os.FileInfo) bool {
	return a != nil && b != nil
}
