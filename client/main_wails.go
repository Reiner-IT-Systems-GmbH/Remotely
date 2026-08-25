//go:build desktop || dev

package main

import (
	"context"
	"embed"
	"log"
	"strconv"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	desktopapp "github.com/rhw/remotely/client/internal/app"
)

//go:embed frontend/dist
var assets embed.FS

type WailsApp struct {
	desktop *desktopapp.DesktopApp
	url     string
}

func (a *WailsApp) GetUIURL() string { return a.url }

func (a *WailsApp) Sync() error {
	return a.desktop.SyncNow(context.Background())
}

func main() {
	ctx := context.Background()
	d, uiURL := startDesktop(ctx)
	wailsApp := &WailsApp{desktop: d, url: uiURL}

	err := wails.Run(&options.App{
		Title:  "Remotely",
		Width:  1280,
		Height: 800,
		AssetServer: &assetserver.Options{
			Assets:  assets,
			Handler: nil,
		},
		BackgroundColour: &options.RGBA{R: 9, G: 9, B: 11, A: 255},
		OnStartup: func(ctx context.Context) {
			log.Printf("Remotely desktop UI at %s", uiURL)
			wailsruntime.WindowExecJS(ctx, "window.location.replace("+strconv.Quote(uiURL)+")")
		},
		Bind:    []interface{}{wailsApp},
		Mac:     &mac.Options{TitleBar: mac.TitleBarDefault()},
		Windows: &windows.Options{WebviewIsTransparent: false},
	})
	if err != nil {
		log.Fatal(err)
	}
}
