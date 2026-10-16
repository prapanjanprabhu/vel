// Command agent is the Vel server agent. It is outbound-only and opens no
// listening socket. Step 2 provides process lifecycle only; enrollment,
// metrics and signed auto-heal arrive in Steps 13-14.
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

	log.Info("agent started; idle until enrollment is implemented", "version", buildinfo.Version)
	<-ctx.Done()
	log.Info("agent stopped")
}
