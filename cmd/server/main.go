package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/oauth"
	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/server"
	"github.com/mm-bupt/dsh-mm-config-connect-server/internal/store"
)

func main() {
	logger := log.New(os.Stdout, "[connect-server] ", log.LstdFlags|log.LUTC)

	listenAddr := envOr("LISTEN_ADDR", ":8080")
	dataDir := envOr("DATA_DIR", "/data")
	storePath := filepath.Join(dataDir, "store.json")
	trustProxy := envBool("TRUST_PROXY", true)
	publicBaseURL := strings.TrimSpace(os.Getenv("PUBLIC_BASE_URL"))
	tlsCertFile := strings.TrimSpace(os.Getenv("TLS_CERT_FILE"))
	tlsKeyFile := strings.TrimSpace(os.Getenv("TLS_KEY_FILE"))

	st, generatedPassword, err := store.Open(storePath, store.OpenOptions{
		InitAdminUsername:     envOr("ADMIN_USERNAME", "admin"),
		InitAdminPassword:     strings.TrimSpace(os.Getenv("ADMIN_PASSWORD")),
		ForceResetAdmin:       envBool("ADMIN_PASSWORD_FORCE_RESET", false),
		InitGiteeClientID:     strings.TrimSpace(os.Getenv("GITEE_CLIENT_ID")),
		InitGiteeClientSecret: strings.TrimSpace(os.Getenv("GITEE_CLIENT_SECRET")),
		InitGiteeScope:        strings.TrimSpace(os.Getenv("GITEE_SCOPE")),
		InitPublicBaseURL:     publicBaseURL,
	})
	if err != nil {
		logger.Fatalf("failed to open store %s: %v", storePath, err)
	}
	if generatedPassword != "" {
		logger.Printf("=================================================================")
		logger.Printf("INITIAL ADMIN CREDENTIALS GENERATED (shown once):")
		logger.Printf("  Username: %s", st.AdminUsername())
		logger.Printf("  Password: %s", generatedPassword)
		logger.Printf("Please log in to /admin and change the password immediately.")
		logger.Printf("=================================================================")
	}

	mgr := oauth.NewManager()
	srv := server.New(server.Options{
		Store:         st,
		OAuth:         mgr,
		PublicBaseURL: publicBaseURL,
		TrustProxy:    trustProxy,
		Logger:        logger,
	})

	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	stopGC := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				srv.Cleanup()
			case <-stopGC:
				return
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		if tlsCertFile != "" && tlsKeyFile != "" {
			httpServer.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			logger.Printf("listening on https://%s (TLS enabled)", listenAddr)
			errCh <- httpServer.ListenAndServeTLS(tlsCertFile, tlsKeyFile)
		} else {
			logger.Printf("listening on http://%s (trustProxy=%v)", listenAddr, trustProxy)
			errCh <- httpServer.ListenAndServe()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Printf("received signal %v, shutting down...", sig)
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatalf("server error: %v", err)
		}
	}

	close(stopGC)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
	if err := st.Flush(); err != nil {
		logger.Printf("flush store error: %v", err)
	}
	logger.Printf("shutdown complete")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}
