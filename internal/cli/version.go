package cli

import (
	"fmt"
	"io"
	"runtime"
)

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "GoSentinel %s (commit: %s, built: %s, go: %s, %s/%s)\n",
		Version, Commit, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
