//go:build !linux

package client

import "context"

// MountSupported reports whether FUSE snapshot mounting is supported on this OS.
func MountSupported() bool {
	return false
}

// RunMount returns ErrMountUnsupported on non-Linux platforms.
func RunMount(ctx context.Context, opts MountOptions) error {
	return ErrMountUnsupported
}
