//go:build !(darwin || linux || freebsd || netbsd || openbsd)

package cputime

import "time"

// Thread is unavailable here; callers fall back to wall-clock time
func Thread() (time.Duration, bool) { return 0, false }
