//go:build !unix

package main

import "os"

const zoneReadFlags = os.O_RDONLY
