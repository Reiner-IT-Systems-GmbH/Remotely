//go:build !desktop && !dev && !headless

package main

import "fmt"

// Stub for plain `go build` and Wails binding generation (tag: bindings).
// Real UI: `wails dev` / `wails build`. Headless: `go run -tags headless .`
func main() {
	fmt.Println("Remotely: use `wails dev` or `wails build` for the desktop app.")
	fmt.Println("Headless loopback UI: go run -tags headless .")
}
