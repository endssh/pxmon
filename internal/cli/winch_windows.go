//go:build windows

package cli

import (
	"os"

	"pxmon/internal/cluster"
)

func installWinchHandler(fd int, resize chan<- cluster.InteractiveShellSize) chan os.Signal {
	return nil
}

func closeWinchHandler(sigCh chan os.Signal, resize chan cluster.InteractiveShellSize) {
	if resize != nil {
		close(resize)
	}
}
