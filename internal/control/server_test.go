package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewServer(t *testing.T) {
	cfg := &Config{Addr: ":8080"}
	server := NewServer(cfg, nil)
	if server == nil {
		t.Fatal("Expected server not to be nil")
	}
}

func TestHealthCheck(t *testing.T) {
	cfg := &Config{Addr: ":8080"}
	server := NewServer(cfg, nil)

	req := httptest.NewRequest("GET", "/healthz", nil)
	rr := httptest.NewRecorder()

	server.Router.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}
}

func TestGracefulShutdown(t *testing.T) {
	cfg := &Config{Addr: ":18080"}
	server := NewServer(cfg, nil)

	go func() {
		_ = server.ListenAndServe()
	}()

	// Allow some time to start
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := server.Shutdown(ctx)
	if err != nil {
		t.Fatalf("Expected clean shutdown, got error: %v", err)
	}
}
