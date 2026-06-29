package control

import (
	"context"
	"database/sql"
	"net/http"
)

type Config struct {
	Addr string
}

type Server struct {
	Config     *Config
	DB         *sql.DB
	Router     *http.ServeMux
	httpServer *http.Server
}

func NewServer(cfg *Config, db *sql.DB) *Server {
	mux := http.NewServeMux()
	httpSrv := &http.Server{
		Addr: cfg.Addr,
	}

	srv := &Server{
		Config:     cfg,
		DB:         db,
		Router:     mux,
		httpServer: httpSrv,
	}

	srv.setupRoutes()
	return srv
}

func (s *Server) setupRoutes() {
	// Register health check directly
	s.Router.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	// Setup middleware chain: RateLimit -> CORS -> Auth -> RBAC -> Handler
	var handler http.Handler = s.Router
	handler = rbacMiddleware(handler)
	handler = authMiddleware(handler)
	handler = corsMiddleware(handler)
	handler = rateLimitMiddleware(handler)

	s.httpServer.Handler = handler
}

func (s *Server) ListenAndServe() error {
	return s.httpServer.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

// Middleware skeletons (stubs)
func rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}

func rbacMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}
