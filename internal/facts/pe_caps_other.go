//go:build !linux

package facts

// File capabilities are a Linux feature.
func fileCaps(string) (uint64, bool, bool) { return 0, false, false }
