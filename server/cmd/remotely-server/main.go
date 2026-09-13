package main

import (
	"context"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/rhw/remotely/server/internal/mysql"
	"github.com/rhw/remotely/server/internal/sqlite"
	"github.com/rhw/remotely/server/pkg/app"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/store"
	"github.com/rhw/remotely/server/web"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	addr := getenv("LISTEN_ADDR", ":8080")
	driver := getenv("DATABASE_DRIVER", "sqlite")

	var st store.Store
	var err error
	switch driver {
	case "mysql":
		st, err = mysql.OpenFromEnv()
	default:
		path := getenv("SQLITE_PATH", "./data/remotely.db")
		st, err = sqlite.Open(path)
	}
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	if _, err := st.EnsureAdmin(ctx,
		getenv("INITIAL_ADMIN_EMAIL", "admin@localhost"),
		getenv("INITIAL_ADMIN_PASSWORD", "admin"),
		getenv("INITIAL_ADMIN_NAME", "Admin"),
	); err != nil {
		log.Fatalf("bootstrap: %v", err)
	}

	staticFS, _ := fs.Sub(web.Static, "static")
	application := app.New(st, app.Config{
		Addr:       addr,
		TrustProxy: getenv("TRUST_PROXY", "") == "true",
		Capabilities: models.Capabilities{
			Desktop: false, Offline: false, VaultUnlock: false, Connect: false,
		},
	}, staticFS)

	if err := application.ListenAndServe(ctx); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
