package main

import (
	"context"
	"log"

	desktopapp "github.com/rhw/remotely/client/internal/app"
)

func startDesktop(ctx context.Context) (*desktopapp.DesktopApp, string) {
	cachePath := desktopapp.DefaultCachePath()

	d, err := desktopapp.NewDesktop(cachePath)
	if err != nil {
		log.Fatalf("desktop init: %v", err)
	}
	_ = desktopapp.RegisterDeepLink()

	uiURL, err := d.StartLoopback(ctx)
	if err != nil {
		log.Fatalf("loopback: %v", err)
	}
	return d, uiURL
}
