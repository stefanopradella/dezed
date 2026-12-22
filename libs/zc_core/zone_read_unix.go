//go:build unix

package main

import (
	"os"
	"syscall"
)

// Recheck the type after opening without blocking on a concurrently added FIFO.
const zoneReadFlags = os.O_RDONLY | syscall.O_NONBLOCK
