package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

func main() {
	uuid.EnableRandPool()

	if len(os.Args) != 2 {
		log.Fatal("Usage: traefik-forward-auth-waf /path/to/config.yml")
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatalf("Failed to read config file: %v", err)
	}

	cfg, parsedRules, err := loadConfig(data)
	if err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}

	logger, err := buildLogger(cfg.Server.LogLevel)
	if err != nil {
		log.Fatalf("Failed to build logger: %v", err)
	}
	defer logger.Sync()

	geo, err := OpenGeoIP(cfg.Server.DbPath, cfg.Server.AsnDbPath)
	if err != nil {
		log.Fatalf("Failed to open GeoIP databases: %v", err)
	}
	defer geo.Close()

	server, err := NewServer(cfg, parsedRules, geo, logger)
	if err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}

	httpServer := server.newHTTPServer()
	fmt.Fprintf(os.Stdout, "Starting server on %s\n", httpServer.Addr)

	// Graceful shutdown on SIGINT/SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	serverErr := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
		close(serverErr)
	}()

	select {
	case err := <-serverErr:
		if err != nil {
			log.Fatalf("Server failed: %v", err)
		}
	case <-ctx.Done():
		logger.Info("Shutting down gracefully", zap.String("signal", "terminated"))
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("Graceful shutdown failed", zap.Error(err))
		}
		<-serverErr
	}
}

// buildLogger configures the structured JSON logger. Log levels follow the
// configuration; decision logs never include header values, cookies or
// credentials.
func buildLogger(level string) (*zap.Logger, error) {
	config := zap.NewProductionConfig()
	switch strings.ToLower(level) {
	case "debug":
		config.Level = zap.NewAtomicLevelAt(zap.DebugLevel)
	case "info":
		config.Level = zap.NewAtomicLevelAt(zap.InfoLevel)
	case "warn":
		config.Level = zap.NewAtomicLevelAt(zap.WarnLevel)
	case "error":
		config.Level = zap.NewAtomicLevelAt(zap.ErrorLevel)
	default:
		config.Level = zap.NewAtomicLevelAt(zap.InfoLevel)
	}
	return config.Build()
}
