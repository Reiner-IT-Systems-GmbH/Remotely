//go:build headless

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	desktopapp "github.com/rhw/remotely/client/internal/app"
)

// Headless mode: loopback HTMX UI without a Wails window.
//   go run -tags headless .
//   REMOTELY_OPEN_BROWSER=1 go run -tags headless .
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	_, uiURL := startDesktop(ctx)
	log.Printf("Remotely desktop UI at %s", uiURL)
	if os.Getenv("REMOTELY_OPEN_BROWSER") == "1" {
		if err := desktopapp.OpenUI(uiURL); err != nil {
			log.Printf("open browser: %v", err)
		}
	} else {
		log.Printf("Open %s in a browser (or set REMOTELY_OPEN_BROWSER=1)", uiURL)
	}
	<-ctx.Done()
}
