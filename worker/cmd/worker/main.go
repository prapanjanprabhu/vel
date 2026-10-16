// Command worker is the stateless regional check worker. It has no database
// access. Step 2 provides process lifecycle only; the mTLS job loop is
// added in Step 6.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/vel-app/vel/pkg/buildinfo"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("worker started; idle until the job loop is implemented", "version", buildinfo.Version)
	<-ctx.Done()
	log.Info("worker stopped")
}
