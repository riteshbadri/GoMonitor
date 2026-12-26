package main

import (
	"context"
	"gomonitor/internal/app"
	"log/slog"
	"os"
)

func main() {
	mode := "api"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	ctx := context.Background()
	if err := app.Run(ctx, mode); err != nil {
		slog.Error("service stopped", "mode", mode, "error", err)
		os.Exit(1)
	}
}
