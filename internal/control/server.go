package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/antiddos/scrubbing-gateway/internal/control/auth"
	"github.com/antiddos/scrubbing-gateway/internal/control/crypto"
	"github.com/antiddos/scrubbing-gateway/internal/control/handlers"
	"github.com/antiddos/scrubbing-gateway/internal/control/middleware"
	"github.com/antiddos/scrubbing-gateway/internal/control/policy"
)

type Config struct {
	Addr       string `json:"addr"`
	DBURL      string `json:"db_url"`
	JWTSecret  string `json:"jwt_secret"`
	EncryptKey string `json:"encrypt_key"`
}

func LoadConfig(path string) (*Config, error) {
	cfg := &Config{
		Addr:      ":8080",
		DBURL:     "postgres://postgres:postgres@localhost:5432/antiddos?sslmode=disable",
		JWTSecret: "my_super_secret_key_123456789",
	}

	if path != "" {
		content, err := os.ReadFile(path)
		if err == nil {
			lines := strings.Split(string(content), "\n")
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					k := strings.TrimSpace(parts[0])
					v := strings.TrimSpace(parts[1])
					if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
						v = v[1 : len(v)-1]
					}
					switch k {
					case "addr":
						cfg.Addr = v
					case "db_url":
						cfg.DBURL = v
					case "jwt_secret":
						cfg.JWTSecret = v
					case "encrypt_key":
						cfg.EncryptKey = v
					}
				}
			}
		}
	}

	if envAddr := os.Getenv("ANTIDDOS_ADDR"); envAddr != "" {
		cfg.Addr = envAddr
	}
	if envDB := os.Getenv("DATABASE_URL"); envDB != "" {
		cfg.DBURL = envDB
	}
	if envJWT := os.Getenv("ANTIDDOS_JWT_SECRET"); envJWT != "" {
		cfg.JWTSecret = envJWT
	}
	if envKey := os.Getenv("ANTIDDOS_ENCRYPTION_KEY"); envKey != "" {
		cfg.EncryptKey = envKey
	}

	return cfg, nil
}

type Server struct {
	Config     *Config
	DB         *sql.DB
	Router     *http.ServeMux
	httpServer *http.Server
	authSvc    *auth.Auth
	encSvc     *crypto.Encryptor
	compSvc    *policy.Compiler
}

func NewServer(cfg *Config, db *sql.DB) *Server {
	mux := http.NewServeMux()
	httpSrv := &http.Server{
		Addr: cfg.Addr,
	}

	jwtSecret := []byte(cfg.JWTSecret)
	authSvc := auth.NewAuth(db, jwtSecret)
	encSvc, _ := crypto.NewEncryptor()
	compSvc := policy.NewCompiler(db, nil)

	s := &Server{
		Config:     cfg,
		DB:         db,
		Router:     mux,
		httpServer: httpSrv,
		authSvc:    authSvc,
		encSvc:     encSvc,
		compSvc:    compSvc,
	}

	s.setupRoutes()
	return s
}

func (s *Server) setupRoutes() {
	hc := &handlers.HandlerContext{
		DB:        s.DB,
		Auth:      s.authSvc,
		Encryptor: s.encSvc,
		Compiler:  s.compSvc,
	}

	// 1. Public endpoints
	publicMux := http.NewServeMux()
	publicMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})
	publicMux.HandleFunc("/api/v1/auth/register", s.handleRegister)
	publicMux.HandleFunc("/api/v1/auth/login", s.handleLogin)

	// 2. Private endpoints
	privateMux := http.NewServeMux()
	privateMux.HandleFunc("/api/v1/services", hc.HandleServices)
	privateMux.HandleFunc("/api/v1/rules", hc.HandleRules)
	privateMux.HandleFunc("/api/v1/whitelist", hc.HandleWhitelist)
	privateMux.HandleFunc("/api/v1/blacklist", hc.HandleBlacklist)
	privateMux.HandleFunc("/api/v1/udp-ports", hc.HandleUDPPorts)
	privateMux.HandleFunc("/api/v1/snapshots", hc.HandleSnapshots)
	privateMux.HandleFunc("/api/v1/agent/snapshot", hc.HandleAgentSnapshot)
	privateMux.HandleFunc("/api/v1/admin/impersonate", hc.HandleImpersonate)
	privateMux.HandleFunc("/api/v1/admin/nodes", hc.HandleNodes)
	privateMux.HandleFunc("/api/v1/alerts", hc.HandleAlerts)
	privateMux.HandleFunc("/api/v1/audit-logs", hc.HandleAuditLogs)
	privateMux.HandleFunc("/api/v1/telegram-configs", hc.HandleTelegramConfig)

	authMidd := authMiddleware(s.authSvc)
	privateStack := authMidd(
		middleware.ImpersonationGuard()(
			middleware.SetDBSession(s.DB)(
				privateMux,
			),
		),
	)

	// Split public and private traffic in main Mux
	mainMux := http.NewServeMux()
	mainMux.Handle("/healthz", publicMux)
	mainMux.Handle("/api/v1/auth/", publicMux)
	mainMux.Handle("/api/v1/", privateStack)

	// Global stack: RateLimiter -> CORS -> Main Mux
	var globalStack http.Handler = mainMux
	globalStack = corsMiddleware(globalStack)
	globalStack = middleware.RateLimiter(100, 200)(globalStack)

	s.httpServer.Handler = globalStack
}

func (s *Server) ListenAndServe() error {
	return s.httpServer.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

type RegisterReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req RegisterReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_, err := s.authSvc.Register(req.Username, req.Password, req.Role)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"message":"Registered successfully"}`))
}

type LoginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req LoginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	token, err := s.authSvc.Login(req.Username, req.Password)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"token":"` + token + `"}`))
}

// Global middlewares
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Audit-Reason")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func authMiddleware(authSvc *auth.Auth) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenStr := r.Header.Get("Authorization")
			if len(tokenStr) > 7 && tokenStr[:7] == "Bearer " {
				tokenStr = tokenStr[7:]
			}
			claims, err := authSvc.ValidateJWT(tokenStr)
			if err != nil {
				// Proceed without claims, RBAC handlers will restrict if required
				next.ServeHTTP(w, r)
				return
			}
			r = r.WithContext(middleware.GetContextWithClaims(r.Context(), claims))
			next.ServeHTTP(w, r)
		})
	}
}
