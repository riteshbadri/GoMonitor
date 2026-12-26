package app

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

type Config struct {
	DB    *pgxpool.Pool
	Redis *redis.Client
	Key   []byte
}
type claims struct {
	UserID string `json:"uid"`
	jwt.RegisteredClaims
}
type Monitor struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	URL         string     `json:"url"`
	Interval    int        `json:"intervalSeconds"`
	Timeout     int        `json:"timeoutSeconds"`
	Expected    []int      `json:"expectedStatusCodes"`
	Keyword     string     `json:"expectedKeyword"`
	Enabled     bool       `json:"enabled"`
	Status      string     `json:"status"`
	LastChecked *time.Time `json:"lastCheckedAt"`
	ResponseMS  *int       `json:"responseTimeMs"`
	Uptime      float64    `json:"uptime"`
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func Run(ctx context.Context, mode string) error {
	db, err := pgxpool.New(ctx, env("DATABASE_URL", "postgres://gomonitor:gomonitor@localhost:5432/gomonitor?sslmode=disable"))
	if err != nil {
		return err
	}
	defer db.Close()
	rdb := redis.NewClient(&redis.Options{Addr: env("REDIS_ADDR", "localhost:6379"), Password: os.Getenv("REDIS_PASSWORD")})
	defer rdb.Close()
	secret := env("JWT_SECRET", "development-change-me")
	if strings.EqualFold(env("APP_ENV", "development"), "production") && (len(secret) < 32 || secret == "development-change-me" || secret == "change-this-in-production") {
		return errors.New("production requires a unique JWT_SECRET of at least 32 characters")
	}
	if strings.EqualFold(env("APP_ENV", "development"), "production") {
		origin, parseErr := url.Parse(env("CORS_ORIGIN", "http://localhost:5173"))
		if parseErr != nil || origin.Scheme != "https" || origin.Host == "" || origin.Path != "" {
			return errors.New("production requires CORS_ORIGIN to be the exact public HTTPS origin")
		}
		dbURL, dbErr := url.Parse(env("DATABASE_URL", ""))
		var dbPassword string
		hasPassword := false
		if dbErr == nil && dbURL.User != nil {
			dbPassword, hasPassword = dbURL.User.Password()
		}
		if dbErr != nil || !hasPassword || dbPassword == "gomonitor" || dbURL.Query().Get("sslmode") == "disable" {
			return errors.New("production requires a unique database password and TLS-enabled DATABASE_URL")
		}
		if redisPassword := os.Getenv("REDIS_PASSWORD"); len(redisPassword) < 24 || redisPassword == "development-redis-password" {
			return errors.New("production requires a unique REDIS_PASSWORD of at least 24 characters")
		}
	}
	c := Config{DB: db, Redis: rdb, Key: []byte(secret)}
	if mode == "migrate" {
		return migrate(ctx, db)
	}
	if err = db.Ping(ctx); err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	if err = rdb.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("redis: %w", err)
	}
	switch mode {
	case "api":
		return c.serve()
	case "scheduler":
		return c.scheduler(ctx)
	case "worker":
		return c.worker(ctx)
	case "processor":
		return c.processor(ctx)
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
}
func migrate(ctx context.Context, db *pgxpool.Pool) error { _, err := db.Exec(ctx, schema); return err }

const schema = `CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS users(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),name text NOT NULL,email text NOT NULL UNIQUE,password_hash text NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE users ADD COLUMN IF NOT EXISTS google_sub text;
CREATE UNIQUE INDEX IF NOT EXISTS users_google_sub_idx ON users(google_sub) WHERE google_sub IS NOT NULL;
CREATE TABLE IF NOT EXISTS monitors(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,name text NOT NULL,url text NOT NULL,interval_seconds int NOT NULL CHECK(interval_seconds BETWEEN 30 AND 86400),timeout_seconds int NOT NULL CHECK(timeout_seconds BETWEEN 1 AND 60),expected_status_codes jsonb NOT NULL DEFAULT '[200]',expected_keyword text,enabled boolean NOT NULL DEFAULT true,current_status text NOT NULL DEFAULT 'PENDING',last_checked_at timestamptz,next_check_at timestamptz NOT NULL DEFAULT now(),last_response_ms int,consecutive_failures int NOT NULL DEFAULT 0,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS monitors_due_idx ON monitors(next_check_at) WHERE enabled;
CREATE TABLE IF NOT EXISTS monitoring_results(id uuid PRIMARY KEY,job_id uuid NOT NULL UNIQUE,monitor_id uuid NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,status text NOT NULL,http_status_code int,response_time_ms int NOT NULL,error_message text,checked_at timestamptz NOT NULL,worker_id text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS results_monitor_time_idx ON monitoring_results(monitor_id,checked_at DESC);
CREATE TABLE IF NOT EXISTS incidents(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),monitor_id uuid NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,status text NOT NULL,failure_reason text NOT NULL,started_at timestamptz NOT NULL,recovered_at timestamptz,failed_checks_count int NOT NULL DEFAULT 2,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident_per_monitor ON incidents(monitor_id) WHERE status='OPEN';
CREATE TABLE IF NOT EXISTS notification_settings(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),user_id uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,telegram_chat_id text,telegram_enabled boolean NOT NULL DEFAULT false,email_enabled boolean NOT NULL DEFAULT false,failure_threshold int NOT NULL DEFAULT 2,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS status_pages(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,slug text NOT NULL UNIQUE,title text NOT NULL,description text NOT NULL DEFAULT '',is_public boolean NOT NULL DEFAULT false,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS public_services(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),slug text NOT NULL UNIQUE,name text NOT NULL,url text NOT NULL,category text NOT NULL,enabled boolean NOT NULL DEFAULT true,interval_seconds int NOT NULL DEFAULT 180 CHECK(interval_seconds BETWEEN 180 AND 3600),next_check_at timestamptz NOT NULL DEFAULT now(),current_status text NOT NULL DEFAULT 'PENDING',last_checked_at timestamptz,last_response_ms int,created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS public_services_due_idx ON public_services(next_check_at) WHERE enabled;
CREATE TABLE IF NOT EXISTS public_service_checks(id uuid PRIMARY KEY,job_id uuid NOT NULL UNIQUE,service_id uuid NOT NULL REFERENCES public_services(id) ON DELETE CASCADE,status text NOT NULL,http_status_code int,response_time_ms int NOT NULL,error_message text,checked_at timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS public_checks_service_time_idx ON public_service_checks(service_id,checked_at DESC);
INSERT INTO public_services(slug,name,url,category) VALUES
('google','Google','https://www.google.co.in/','Search'),('youtube','YouTube','https://www.youtube.com/','Media'),('whatsapp','WhatsApp','https://www.whatsapp.com/','Messaging'),('instagram','Instagram','https://www.instagram.com/','Social'),('facebook','Facebook','https://www.facebook.com/','Social'),('amazon-in','Amazon India','https://www.amazon.in/','Shopping'),('flipkart','Flipkart','https://www.flipkart.com/','Shopping'),('myntra','Myntra','https://www.myntra.com/','Shopping'),('ajio','AJIO','https://www.ajio.com/','Shopping'),('meesho','Meesho','https://www.meesho.com/','Shopping'),('jiomart','JioMart','https://www.jiomart.com/','Shopping'),('bigbasket','bigbasket','https://www.bigbasket.com/','Shopping'),('nykaa','Nykaa','https://www.nykaa.com/','Shopping'),('tatacliq','Tata CLiQ','https://www.tatacliq.com/','Shopping'),('snapdeal','Snapdeal','https://www.snapdeal.com/','Shopping'),('firstcry','FirstCry','https://www.firstcry.com/','Shopping'),('lenskart','Lenskart','https://www.lenskart.com/','Shopping'),('reliance-digital','Reliance Digital','https://www.reliancedigital.in/','Shopping'),('croma','Croma','https://www.croma.com/','Shopping'),('pepperfry','Pepperfry','https://www.pepperfry.com/','Shopping'),('zomato','Zomato','https://www.zomato.com/','Food delivery'),('swiggy','Swiggy','https://www.swiggy.com/','Food delivery'),('irctc','IRCTC','https://www.irctc.co.in/','Travel'),('makemytrip','MakeMyTrip','https://www.makemytrip.com/','Travel'),('bookmyshow','BookMyShow','https://in.bookmyshow.com/','Entertainment'),('paytm','Paytm','https://paytm.com/','Payments'),('phonepe','PhonePe','https://www.phonepe.com/','Payments'),('razorpay','Razorpay','https://razorpay.com/','Payments'),('sbi','SBI','https://sbi.bank.in/','Banking'),('hdfc','HDFC Bank','https://www.hdfc.bank.in/','Banking'),('icici','ICICI Bank','https://www.icici.bank.in/','Banking'),('axis','Axis Bank','https://www.axis.bank.in/','Banking'),('airtel','Airtel','https://www.airtel.in/','Telecom'),('jio','Jio','https://www.jio.com/','Telecom'),('hotstar','JioHotstar','https://www.hotstar.com/in/','Media'),('sonyliv','SonyLIV','https://www.sonyliv.com/','Media'),('tata-neu','Tata Neu','https://www.tataneu.com/','Shopping'),('reliance','Reliance Industries','https://www.ril.com/','Business'),('microsoft','Microsoft','https://www.microsoft.com/','Technology'),('github','GitHub','https://github.com/','Developer tools'),('reddit','Reddit','https://www.reddit.com/','Social'),('netflix','Netflix','https://www.netflix.com/in/','Media'),('spotify','Spotify','https://www.spotify.com/','Media'),
('bank-of-baroda','Bank of Baroda','https://bankofbaroda.bank.in/','Banking'),('bank-of-india','Bank of India','https://bankofindia.bank.in/','Banking'),('bank-of-maharashtra','Bank of Maharashtra','https://bankofmaharashtra.bank.in/','Banking'),('canara-bank','Canara Bank','https://www.canarabank.bank.in/','Banking'),('central-bank-of-india','Central Bank of India','https://centralbank.bank.in/','Banking'),('indian-bank','Indian Bank','https://indianbank.bank.in/','Banking'),('indian-overseas-bank','Indian Overseas Bank','https://www.iob.bank.in/','Banking'),('punjab-and-sind-bank','Punjab & Sind Bank','https://punjabandsind.bank.in/','Banking'),('punjab-national-bank','Punjab National Bank','https://pnb.bank.in/','Banking'),('uco-bank','UCO Bank','https://www.uco.bank.in/','Banking'),('union-bank-of-india','Union Bank of India','https://www.unionbankonline.bank.in/','Banking'),('kotak-mahindra-bank','Kotak Mahindra Bank','https://www.kotak.bank.in/','Banking'),('indusind-bank','IndusInd Bank','https://www.indusind.bank.in/','Banking'),('idfc-first-bank','IDFC FIRST Bank','https://www.idfcfirst.bank.in/','Banking'),('yes-bank','YES BANK','https://www.yes.bank.in/','Banking'),('federal-bank','Federal Bank','https://www.federal.bank.in/','Banking'),('bandhan-bank','Bandhan Bank','https://www.bandhan.bank.in/','Banking'),('rbl-bank','RBL Bank','https://www.rbl.bank.in/','Banking'),('idbi-bank','IDBI Bank','https://www.idbi.bank.in/','Banking'),('au-small-finance-bank','AU Small Finance Bank','https://www.au.bank.in/','Banking')
 ,('india-post','India Post','https://indiapost.gov.in/','Government')
ON CONFLICT(slug) DO UPDATE SET name=EXCLUDED.name,url=EXCLUDED.url,category=EXCLUDED.category;
DELETE FROM public_services WHERE slug='tiktok';`

func (c Config) newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { write(w, 200, map[string]string{"status": "ok"}) })
	if webRoot := strings.TrimSpace(os.Getenv("WEB_ROOT")); webRoot != "" {
		mux.HandleFunc("/", serveFrontend(webRoot))
	}
	mux.HandleFunc("POST /api/v1/auth/register", c.register)
	mux.HandleFunc("POST /api/v1/auth/login", c.login)
	mux.Handle("POST /api/v1/auth/logout", c.auth(http.HandlerFunc(c.logout)))
	mux.HandleFunc("GET /api/v1/auth/google/start", c.googleStart)
	mux.HandleFunc("GET /api/v1/auth/google/callback", c.googleCallback)
	mux.HandleFunc("POST /api/v1/auth/google/exchange", c.googleExchange)
	mux.Handle("GET /api/v1/auth/me", c.auth(http.HandlerFunc(c.me)))
	mux.Handle("PUT /api/v1/auth/me", c.auth(http.HandlerFunc(c.updateMe)))
	mux.Handle("GET /api/v1/monitors", c.auth(http.HandlerFunc(c.monitors)))
	mux.Handle("POST /api/v1/monitors", c.auth(http.HandlerFunc(c.createMonitor)))
	mux.Handle("/api/v1/monitors/", c.auth(http.HandlerFunc(c.monitorRoute)))
	mux.Handle("GET /api/v1/incidents", c.auth(http.HandlerFunc(c.incidents)))
	mux.Handle("POST /api/v1/assistant", c.auth(http.HandlerFunc(c.assistant)))
	mux.Handle("POST /api/v1/assistant/confirm-monitor", c.auth(http.HandlerFunc(c.confirmAssistantMonitor)))
	mux.Handle("POST /api/v1/assistant/confirm-delete", c.auth(http.HandlerFunc(c.confirmAssistantDelete)))
	mux.HandleFunc("POST /api/v1/public/check", c.publicCheck)
	mux.HandleFunc("GET /api/v1/public/services", c.publicServices)
	mux.HandleFunc("GET /api/v1/public/status/", c.publicStatus)
	return mux
}

func (c Config) serve() error {
	mux := c.newMux()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		if origin := r.Header.Get("Origin"); origin != "" && origin == env("CORS_ORIGIN", "http://localhost:5173") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		csp := "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
		if os.Getenv("WEB_ROOT") != "" && !strings.HasPrefix(r.URL.Path, "/api/") {
			csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
		}
		w.Header().Set("Content-Security-Policy", csp)
		if strings.EqualFold(env("APP_ENV", "development"), "production") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/auth/") || strings.HasPrefix(r.URL.Path, "/api/v1/monitors") || strings.HasPrefix(r.URL.Path, "/api/v1/incidents") || strings.HasPrefix(r.URL.Path, "/api/v1/assistant") || r.URL.Path == "/api/v1/public/check" || r.URL.Path == "/api/v1/public/services" {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.Method == http.MethodOptions {
			if r.Header.Get("Origin") != env("CORS_ORIGIN", "http://localhost:5173") {
				write(w, http.StatusForbidden, map[string]string{"error": "request origin is not allowed"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if limitedRoute := r.URL.Path == "/api/v1/auth/login" || r.URL.Path == "/api/v1/auth/register" || r.URL.Path == "/api/v1/auth/google/start" || r.URL.Path == "/api/v1/auth/google/exchange" || r.URL.Path == "/api/v1/public/check"; limitedRoute {
			limit := int64(10)
			if r.URL.Path == "/api/v1/auth/login" || r.URL.Path == "/api/v1/auth/register" {
				limit = 8
			}
			if r.URL.Path == "/api/v1/public/check" {
				limit = 10
			}
			ip, _, splitErr := net.SplitHostPort(r.RemoteAddr)
			if splitErr != nil {
				ip = r.RemoteAddr
			}
			key := "gomonitor:ratelimit:" + r.URL.Path + ":" + ip
			count, rateErr := c.Redis.Incr(r.Context(), key).Result()
			if rateErr == nil && count == 1 {
				rateErr = c.Redis.Expire(r.Context(), key, time.Minute).Err()
			}
			if rateErr != nil {
				write(w, http.StatusServiceUnavailable, map[string]string{"error": "request temporarily unavailable"})
				return
			}
			if count > limit {
				w.Header().Set("Retry-After", "60")
				write(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests; wait a minute and retry"})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	s := &http.Server{Addr: env("API_ADDR", ":8080"), Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	slog.Info("api listening", "addr", s.Addr)
	if certFile := strings.TrimSpace(os.Getenv("TLS_CERT_FILE")); certFile != "" {
		keyFile := strings.TrimSpace(os.Getenv("TLS_KEY_FILE"))
		if keyFile == "" {
			return errors.New("TLS_KEY_FILE is required with TLS_CERT_FILE")
		}
		s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				return nil, fmt.Errorf("load TLS certificate: %w", err)
			}
			return &cert, nil
		}}
		if httpAddr := strings.TrimSpace(os.Getenv("HTTP_ADDR")); httpAddr != "" {
			go func() {
				origin := strings.TrimRight(env("PUBLIC_ORIGIN", ""), "/")
				httpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
						http.FileServer(http.Dir(env("ACME_WEBROOT", "/var/www/acme"))).ServeHTTP(w, r)
						return
					}
					if origin == "" {
						http.Error(w, "HTTPS origin is not configured", http.StatusServiceUnavailable)
						return
					}
					http.Redirect(w, r, origin+r.URL.RequestURI(), http.StatusPermanentRedirect)
				})
				if err := (&http.Server{Addr: httpAddr, Handler: httpHandler, ReadHeaderTimeout: 5 * time.Second}).ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					slog.Error("HTTP redirect and ACME listener stopped", "error", err)
				}
			}()
		}
		return s.ListenAndServeTLS("", "")
	}
	return s.ListenAndServe()
}

func serveFrontend(root string) http.HandlerFunc {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	files := http.FileServer(http.Dir(absRoot))
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			write(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			write(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		if clean == "/" {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(absRoot, "index.html"))
			return
		}
		candidate := filepath.Join(absRoot, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
		rel, relErr := filepath.Rel(absRoot, candidate)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			http.NotFound(w, r)
			return
		}
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			if strings.HasPrefix(clean, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			files.ServeHTTP(w, r)
			return
		}
		if path.Ext(clean) != "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, filepath.Join(absRoot, "index.html"))
	}
}
func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func body(r *http.Request, v any) error {
	mediaType, _, typeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if typeErr != nil || mediaType != "application/json" {
		return errors.New("content type must be application/json")
	}
	d := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF {
		return errors.New("request body must contain one JSON value")
	}
	return nil
}
func (c Config) register(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Email, Password string }
	if body(r, &in) != nil {
		write(w, 400, map[string]string{"error": "invalid request"})
		return
	}
	in.Email = strings.TrimSpace(in.Email)
	if len(in.Password) < 12 || len(in.Password) > 72 || !strings.Contains(in.Email, "@") || strings.TrimSpace(in.Name) == "" {
		write(w, 400, map[string]string{"error": "Provide a name, valid email, and password between 12 and 72 bytes"})
		return
	}
	hash, e := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if e != nil {
		write(w, 500, map[string]string{"error": "could not hash password"})
		return
	}
	id := uuid.NewString()
	_, e = c.DB.Exec(r.Context(), `INSERT INTO users(id,name,email,password_hash) VALUES($1,$2,lower($3),$4)`, id, strings.TrimSpace(in.Name), strings.TrimSpace(in.Email), string(hash))
	if e != nil {
		write(w, 409, map[string]string{"error": "email is already registered"})
		return
	}
	write(w, 201, map[string]any{"authenticated": false, "user": map[string]string{"id": id, "name": strings.TrimSpace(in.Name), "email": strings.ToLower(in.Email)}})
}
func (c Config) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email, Password string }
	if body(r, &in) != nil {
		write(w, 400, map[string]string{"error": "invalid request"})
		return
	}
	in.Email = strings.TrimSpace(in.Email)
	var id, name, email, hash string
	e := c.DB.QueryRow(r.Context(), `SELECT id::text,name,email,password_hash FROM users WHERE email=lower($1)`, in.Email).Scan(&id, &name, &email, &hash)
	if e != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil {
		write(w, 401, map[string]string{"error": "email or password is incorrect"})
		return
	}
	token, e := c.token(r.Context(), id)
	if e != nil {
		write(w, 500, map[string]string{"error": "could not start a session"})
		return
	}
	c.setSessionCookie(w, token)
	write(w, 200, map[string]any{"authenticated": true, "user": map[string]string{"id": id, "name": name, "email": email}})
}
func randomOpaque() (string, error) {
	b := make([]byte, 32)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func (c Config) googleStart(w http.ResponseWriter, r *http.Request) {
	clientID := os.Getenv("GOOGLE_CLIENT_ID")
	if clientID == "" || os.Getenv("GOOGLE_CLIENT_SECRET") == "" {
		c.googleRedirect(w, r, "", "Google sign-in is not configured")
		return
	}
	state, err := randomOpaque()
	if err != nil {
		http.Error(w, "could not start Google sign-in", http.StatusInternalServerError)
		return
	}
	redirectURI := env("GOOGLE_REDIRECT_URL", "http://localhost:5173/api/v1/auth/google/callback")
	http.SetCookie(w, &http.Cookie{Name: "gomonitor_google_state", Value: state, Path: "/api/v1/auth/google", HttpOnly: true, Secure: strings.HasPrefix(redirectURI, "https://"), SameSite: http.SameSiteLaxMode, MaxAge: 600})
	params := url.Values{"client_id": {clientID}, "redirect_uri": {redirectURI}, "response_type": {"code"}, "scope": {"openid email profile"}, "state": {state}}
	http.Redirect(w, r, "https://accounts.google.com/o/oauth2/v2/auth?"+params.Encode(), http.StatusFound)
}
func (c Config) googleCallback(w http.ResponseWriter, r *http.Request) {
	clearState := &http.Cookie{Name: "gomonitor_google_state", Value: "", Path: "/api/v1/auth/google", HttpOnly: true, Secure: strings.HasPrefix(env("GOOGLE_REDIRECT_URL", "http://localhost:5173/api/v1/auth/google/callback"), "https://"), SameSite: http.SameSiteLaxMode, MaxAge: -1}
	http.SetCookie(w, clearState)
	if r.URL.Query().Get("error") != "" {
		c.googleRedirect(w, r, "", "Google sign-in was cancelled")
		return
	}
	stateCookie, err := r.Cookie("gomonitor_google_state")
	state := r.URL.Query().Get("state")
	if err != nil || state == "" || len(stateCookie.Value) != len(state) || subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(state)) != 1 {
		c.googleRedirect(w, r, "", "Google sign-in state check failed; please try again")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		c.googleRedirect(w, r, "", "Google did not return an authorization code")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	form := url.Values{"code": {code}, "client_id": {os.Getenv("GOOGLE_CLIENT_ID")}, "client_secret": {os.Getenv("GOOGLE_CLIENT_SECRET")}, "redirect_uri": {env("GOOGLE_REDIRECT_URL", "http://localhost:5173/api/v1/auth/google/callback")}, "grant_type": {"authorization_code"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://oauth2.googleapis.com/token", strings.NewReader(form.Encode()))
	if err != nil {
		c.googleRedirect(w, r, "", "Could not complete Google sign-in")
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(req)
	if err != nil {
		slog.Error("Google token exchange failed", "error", err)
		c.googleRedirect(w, r, "", "Could not contact Google; please try again")
		return
	}
	defer resp.Body.Close()
	var tokenResponse struct {
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokenResponse) != nil || tokenResponse.AccessToken == "" {
		c.googleRedirect(w, r, "", "Google authorization could not be verified")
		return
	}
	infoReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://openidconnect.googleapis.com/v1/userinfo", nil)
	if err != nil {
		c.googleRedirect(w, r, "", "Could not read the Google account")
		return
	}
	infoReq.Header.Set("Authorization", "Bearer "+tokenResponse.AccessToken)
	infoResp, err := (&http.Client{Timeout: 12 * time.Second}).Do(infoReq)
	if err != nil {
		c.googleRedirect(w, r, "", "Could not read the Google account")
		return
	}
	defer infoResp.Body.Close()
	var info struct {
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if infoResp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(infoResp.Body, 1<<20)).Decode(&info) != nil || info.Subject == "" || !info.EmailVerified || !strings.Contains(info.Email, "@") {
		c.googleRedirect(w, r, "", "Google did not provide a verified email address")
		return
	}
	userID, err := c.googleUser(ctx, info.Subject, strings.TrimSpace(strings.ToLower(info.Email)), strings.TrimSpace(info.Name))
	if err != nil {
		slog.Error("could not resolve Google account", "error", err)
		c.googleRedirect(w, r, "", "Could not create or link the GoMonitor account")
		return
	}
	appToken, err := c.token(ctx, userID)
	if err != nil {
		c.googleRedirect(w, r, "", "Could not create a GoMonitor session")
		return
	}
	exchangeCode, err := randomOpaque()
	if err != nil {
		c.googleRedirect(w, r, "", "Could not create a GoMonitor session")
		return
	}
	if err = c.Redis.Set(ctx, "gomonitor:oauth:google:"+exchangeCode, appToken, time.Minute).Err(); err != nil {
		slog.Error("could not store Google sign-in exchange", "error", err)
		c.googleRedirect(w, r, "", "Could not create a GoMonitor session")
		return
	}
	c.googleRedirect(w, r, exchangeCode, "")
}
func (c Config) googleUser(ctx context.Context, subject, email, name string) (string, error) {
	var id, linkedSubject string
	err := c.DB.QueryRow(ctx, `SELECT id::text,google_sub FROM users WHERE google_sub=$1`, subject).Scan(&id, &linkedSubject)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	err = c.DB.QueryRow(ctx, `SELECT id::text,COALESCE(google_sub,'') FROM users WHERE email=lower($1)`, email).Scan(&id, &linkedSubject)
	if err == nil {
		if linkedSubject != "" && linkedSubject != subject {
			return "", errors.New("email is linked to another Google account")
		}
		if _, err = c.DB.Exec(ctx, `UPDATE users SET google_sub=$1,updated_at=now() WHERE id=$2 AND google_sub IS NULL`, subject, id); err != nil {
			return "", err
		}
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if name == "" {
		name = strings.Split(email, "@")[0]
	}
	password := make([]byte, 32)
	if _, err = cryptorand.Read(password); err != nil {
		return "", err
	}
	passwordHash, err := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	id = uuid.NewString()
	_, err = c.DB.Exec(ctx, `INSERT INTO users(id,name,email,password_hash,google_sub) VALUES($1,$2,lower($3),$4,$5)`, id, name, email, string(passwordHash), subject)
	if err != nil {
		return "", err
	}
	return id, nil
}
func (c Config) googleRedirect(w http.ResponseWriter, r *http.Request, exchangeCode, message string) {
	frontend, err := url.Parse(env("GOOGLE_FRONTEND_URL", "http://localhost:5173"))
	if err != nil {
		http.Error(w, "invalid frontend URL", http.StatusInternalServerError)
		return
	}
	query := frontend.Query()
	query.Del("google_code")
	query.Del("google_error")
	if exchangeCode != "" {
		query.Set("google_code", exchangeCode)
	}
	if message != "" {
		query.Set("google_error", message)
	}
	frontend.RawQuery = query.Encode()
	http.Redirect(w, r, frontend.String(), http.StatusFound)
}
func (c Config) googleExchange(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if body(r, &in) != nil || in.Code == "" || len(in.Code) > 128 {
		write(w, 400, map[string]string{"error": "invalid Google sign-in code"})
		return
	}
	token, err := c.Redis.GetDel(r.Context(), "gomonitor:oauth:google:"+in.Code).Result()
	if err != nil {
		write(w, 401, map[string]string{"error": "Google sign-in code expired or already used; try again"})
		return
	}
	c.setSessionCookie(w, token)
	write(w, 200, map[string]bool{"authenticated": true})
}
func (c Config) token(ctx context.Context, id string) (string, error) {
	const sessionLifetime = 8 * time.Hour
	jti := uuid.NewString()
	now := time.Now()
	registered := jwt.RegisteredClaims{Issuer: "gomonitor", Subject: id, ID: jti, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(sessionLifetime))}
	value, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims{UserID: id, RegisteredClaims: registered}).SignedString(c.Key)
	if err != nil {
		return "", err
	}
	if err = c.Redis.Set(ctx, "gomonitor:session:"+jti, id, sessionLifetime).Err(); err != nil {
		return "", err
	}
	return value, nil
}
func secureCookies() bool {
	return strings.EqualFold(env("APP_ENV", "development"), "production") || strings.EqualFold(os.Getenv("COOKIE_SECURE"), "true")
}
func sessionCookieName() string {
	if secureCookies() {
		return "__Host-gomonitor_session"
	}
	return "gomonitor_session"
}
func (c Config) setSessionCookie(w http.ResponseWriter, token string) {
	maxAge := 8 * 60 * 60
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName(), Value: token, Path: "/", HttpOnly: true, Secure: secureCookies(), SameSite: http.SameSiteLaxMode, MaxAge: maxAge, Expires: time.Now().Add(time.Duration(maxAge) * time.Second)})
}
func clearSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{"gomonitor_session", "__Host-gomonitor_session"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", HttpOnly: true, Secure: strings.HasPrefix(name, "__Host-"), SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(0, 0)})
	}
}
func (c Config) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := ""
		cookieAuth := false
		if authorization := r.Header.Get("Authorization"); strings.HasPrefix(authorization, "Bearer ") {
			p = strings.TrimPrefix(authorization, "Bearer ")
		} else if cookie, err := r.Cookie(sessionCookieName()); err == nil {
			p = cookie.Value
			cookieAuth = true
		}
		parsed, err := jwt.ParseWithClaims(p, &claims{}, func(t *jwt.Token) (any, error) {
			if t.Method != jwt.SigningMethodHS256 {
				return nil, errors.New("bad signing method")
			}
			return c.Key, nil
		}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithIssuer("gomonitor"), jwt.WithExpirationRequired())
		if err != nil || parsed == nil || !parsed.Valid {
			message := "authentication required"
			if errors.Is(err, jwt.ErrTokenExpired) {
				message = "session expired; sign in again"
			}
			write(w, 401, map[string]string{"error": message})
			return
		}
		claims, ok := parsed.Claims.(*claims)
		if !ok || claims.UserID == "" || claims.ID == "" || claims.Subject != claims.UserID {
			write(w, 401, map[string]string{"error": "authentication required"})
			return
		}
		activeUser, err := c.Redis.Get(r.Context(), "gomonitor:session:"+claims.ID).Result()
		if err != nil || activeUser != claims.UserID {
			write(w, 401, map[string]string{"error": "session expired; sign in again"})
			return
		}
		if cookieAuth && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && r.Header.Get("Origin") != env("CORS_ORIGIN", "http://localhost:5173") {
			write(w, 403, map[string]string{"error": "request origin is not allowed"})
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), userKey{}, claims.UserID))
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, claims.ID))
		next.ServeHTTP(w, r)
	})
}

type userKey struct{}
type sessionKey struct{}

func uid(r *http.Request) string { return r.Context().Value(userKey{}).(string) }
func (c Config) logout(w http.ResponseWriter, r *http.Request) {
	if jti, ok := r.Context().Value(sessionKey{}).(string); ok {
		_ = c.Redis.Del(r.Context(), "gomonitor:session:"+jti).Err()
	}
	clearSessionCookies(w)
	w.WriteHeader(http.StatusNoContent)
}
func (c Config) me(w http.ResponseWriter, r *http.Request) {
	var u struct{ ID, Name, Email string }
	e := c.DB.QueryRow(r.Context(), `SELECT id::text,name,email FROM users WHERE id=$1`, uid(r)).Scan(&u.ID, &u.Name, &u.Email)
	if e != nil {
		write(w, 404, map[string]string{"error": "user not found"})
		return
	}
	write(w, 200, map[string]string{"id": u.ID, "name": u.Name, "email": u.Email})
}
func (c Config) updateMe(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if body(r, &in) != nil || strings.TrimSpace(in.Name) == "" || !strings.Contains(in.Email, "@") {
		write(w, 400, map[string]string{"error": "provide a name and valid email address"})
		return
	}
	var user struct {
		ID, Name, Email string
	}
	e := c.DB.QueryRow(r.Context(), `UPDATE users SET name=$1,email=lower($2),updated_at=now() WHERE id=$3 RETURNING id::text,name,email`, strings.TrimSpace(in.Name), strings.TrimSpace(in.Email), uid(r)).Scan(&user.ID, &user.Name, &user.Email)
	if e != nil {
		write(w, 409, map[string]string{"error": "email is already in use or profile could not be updated"})
		return
	}
	write(w, 200, map[string]string{"id": user.ID, "name": user.Name, "email": user.Email})
}
func (c Config) monitors(w http.ResponseWriter, r *http.Request) {
	rows, e := c.DB.Query(r.Context(), `SELECT m.id::text,m.name,m.url,m.interval_seconds,m.timeout_seconds,m.expected_status_codes,COALESCE(m.expected_keyword,''),m.enabled,m.current_status,m.last_checked_at,m.last_response_ms,COALESCE(100.0*count(*) FILTER(WHERE x.status='UP')/NULLIF(count(x.id),0),0) FROM monitors m LEFT JOIN monitoring_results x ON x.monitor_id=m.id AND x.checked_at>now()-interval '30 days' WHERE m.user_id=$1 GROUP BY m.id ORDER BY m.created_at DESC`, uid(r))
	if e != nil {
		write(w, 500, map[string]string{"error": "database error"})
		return
	}
	defer rows.Close()
	out := []Monitor{}
	for rows.Next() {
		var m Monitor
		var raw []byte
		_ = rows.Scan(&m.ID, &m.Name, &m.URL, &m.Interval, &m.Timeout, &raw, &m.Keyword, &m.Enabled, &m.Status, &m.LastChecked, &m.ResponseMS, &m.Uptime)
		_ = json.Unmarshal(raw, &m.Expected)
		out = append(out, m)
	}
	write(w, 200, map[string]any{"monitors": out})
}

type monitorInput struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Interval int    `json:"intervalSeconds"`
	Timeout  int    `json:"timeoutSeconds"`
	Expected []int  `json:"expectedStatusCodes"`
	Keyword  string `json:"expectedKeyword"`
	Enabled  *bool  `json:"enabled"`
}

func validate(in *monitorInput) string {
	u, e := url.ParseRequestURI(in.URL)
	if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "URL must be a valid http or https address"
	}
	if strings.TrimSpace(in.Name) == "" {
		return "name is required"
	}
	if in.Interval < 30 || in.Interval > 86400 {
		return "interval must be between 30 and 86400 seconds"
	}
	if in.Timeout < 1 || in.Timeout > 60 {
		return "timeout must be between 1 and 60 seconds"
	}
	if len(in.Expected) == 0 {
		in.Expected = []int{200}
	}
	for _, s := range in.Expected {
		if s < 100 || s > 599 {
			return "expected status codes must be valid HTTP codes"
		}
	}
	return ""
}
func (c Config) createMonitor(w http.ResponseWriter, r *http.Request) {
	var in monitorInput
	if body(r, &in) != nil {
		write(w, 400, map[string]string{"error": "invalid request"})
		return
	}
	if msg := validate(&in); msg != "" {
		write(w, 400, map[string]string{"error": msg})
		return
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	raw, _ := json.Marshal(in.Expected)
	var id string
	e := c.DB.QueryRow(r.Context(), `INSERT INTO monitors(user_id,name,url,interval_seconds,timeout_seconds,expected_status_codes,expected_keyword,enabled,next_check_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()) RETURNING id::text`, uid(r), strings.TrimSpace(in.Name), in.URL, in.Interval, in.Timeout, raw, nullString(in.Keyword), enabled).Scan(&id)
	if e != nil {
		write(w, 500, map[string]string{"error": "could not create monitor"})
		return
	}
	write(w, 201, map[string]string{"id": id, "status": "PENDING"})
}
func nullString(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.TrimSpace(s)
}
func (c Config) monitorRoute(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/monitors/"), "/")
	parts := strings.Split(rest, "/")
	id := parts[0]
	if len(parts) == 2 && parts[1] == "pause" && r.Method == "POST" || len(parts) == 2 && parts[1] == "resume" && r.Method == "POST" {
		enabled := parts[1] == "resume"
		tag, e := c.DB.Exec(r.Context(), `UPDATE monitors SET enabled=$1,updated_at=now() WHERE id=$2 AND user_id=$3`, enabled, id, uid(r))
		if e != nil || tag.RowsAffected() == 0 {
			write(w, 404, map[string]string{"error": "monitor not found"})
			return
		}
		write(w, 200, map[string]bool{"enabled": enabled})
		return
	}
	if len(parts) == 1 && r.Method == "PUT" {
		var in monitorInput
		if e := body(r, &in); e != nil {
			write(w, 400, map[string]string{"error": "invalid request"})
			return
		}
		if msg := validate(&in); msg != "" {
			write(w, 400, map[string]string{"error": msg})
			return
		}
		raw, _ := json.Marshal(in.Expected)
		tag, e := c.DB.Exec(r.Context(), `UPDATE monitors SET name=$1,url=$2,interval_seconds=$3,timeout_seconds=$4,expected_status_codes=$5,expected_keyword=$6,enabled=COALESCE($7,enabled),next_check_at=now(),updated_at=now() WHERE id=$8 AND user_id=$9`, strings.TrimSpace(in.Name), in.URL, in.Interval, in.Timeout, raw, nullString(in.Keyword), in.Enabled, id, uid(r))
		if e != nil {
			slog.Error("could not update monitor", "monitor_id", id, "user_id", uid(r), "error", e)
			write(w, 500, map[string]string{"error": "could not update monitor"})
			return
		}
		if tag.RowsAffected() == 0 {
			write(w, 404, map[string]string{"error": "monitor not found"})
			return
		}
		write(w, 200, map[string]string{"id": id, "status": "updated"})
		return
	}
	if len(parts) == 1 && r.Method == "DELETE" {
		tag, e := c.DB.Exec(r.Context(), `DELETE FROM monitors WHERE id=$1 AND user_id=$2`, id, uid(r))
		if e != nil {
			slog.Error("could not delete monitor", "monitor_id", id, "user_id", uid(r), "error", e)
			write(w, 500, map[string]string{"error": "could not delete monitor"})
			return
		}
		if tag.RowsAffected() == 0 {
			write(w, 404, map[string]string{"error": "monitor not found"})
			return
		}
		w.WriteHeader(204)
		return
	}
	if len(parts) == 2 && parts[1] == "results" {
		rows, e := c.DB.Query(r.Context(), `SELECT id::text,status,http_status_code,response_time_ms,error_message,checked_at FROM monitoring_results WHERE monitor_id=$1 AND EXISTS(SELECT 1 FROM monitors WHERE id=$1 AND user_id=$2) ORDER BY checked_at DESC LIMIT 200`, id, uid(r))
		if e != nil {
			write(w, 500, map[string]string{"error": "database error"})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var rid, status string
			var code int
			var ms int
			var errMsg *string
			var at time.Time
			_ = rows.Scan(&rid, &status, &code, &ms, &errMsg, &at)
			out = append(out, map[string]any{"id": rid, "status": status, "httpStatusCode": code, "responseTimeMs": ms, "error": errMsg, "checkedAt": at})
		}
		write(w, 200, map[string]any{"results": out})
		return
	}
	write(w, 404, map[string]string{"error": "route not found"})
}
func (c Config) incidents(w http.ResponseWriter, r *http.Request) {
	rows, e := c.DB.Query(r.Context(), `SELECT i.id::text,m.name,m.url,i.status,i.failure_reason,i.started_at,i.recovered_at,i.failed_checks_count FROM incidents i JOIN monitors m ON m.id=i.monitor_id WHERE m.user_id=$1 ORDER BY i.started_at DESC LIMIT 200`, uid(r))
	if e != nil {
		write(w, 500, map[string]string{"error": "database error"})
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, u, s, reason string
		var start time.Time
		var recovered *time.Time
		var count int
		_ = rows.Scan(&id, &name, &u, &s, &reason, &start, &recovered, &count)
		out = append(out, map[string]any{"id": id, "monitorName": name, "url": u, "status": s, "reason": reason, "startedAt": start, "recoveredAt": recovered, "failedChecks": count})
	}
	write(w, 200, map[string]any{"incidents": out})
}

func (c Config) publicServices(w http.ResponseWriter, r *http.Request) {
	rows, err := c.DB.Query(r.Context(), `SELECT s.id::text,s.slug,s.name,s.url,s.category,s.current_status,s.last_checked_at,s.last_response_ms,s.interval_seconds,c.error_message FROM public_services s LEFT JOIN LATERAL (SELECT error_message FROM public_service_checks WHERE service_id=s.id ORDER BY checked_at DESC LIMIT 1) c ON true WHERE s.enabled ORDER BY s.category,s.name`)
	if err != nil {
		write(w, http.StatusInternalServerError, map[string]string{"error": "could not load public site status"})
		return
	}
	defer rows.Close()
	services := []map[string]any{}
	for rows.Next() {
		var id, slug, name, target, category, status string
		var lastChecked *time.Time
		var responseMS *int
		var lastError *string
		var interval int
		if err = rows.Scan(&id, &slug, &name, &target, &category, &status, &lastChecked, &responseMS, &interval, &lastError); err != nil {
			write(w, http.StatusInternalServerError, map[string]string{"error": "could not read public site status"})
			return
		}
		services = append(services, map[string]any{"id": id, "slug": slug, "name": name, "url": target, "category": category, "status": status, "lastCheckedAt": lastChecked, "responseTimeMs": responseMS, "lastError": lastError, "intervalSeconds": interval})
	}
	if err = rows.Err(); err != nil {
		write(w, http.StatusInternalServerError, map[string]string{"error": "could not read public site status"})
		return
	}
	write(w, http.StatusOK, map[string]any{"services": services})
}

func (c Config) publicCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL string `json:"url"`
	}
	if body(r, &in) != nil {
		write(w, http.StatusBadRequest, map[string]string{"error": "enter a valid website address"})
		return
	}
	address := strings.TrimSpace(in.URL)
	if address == "" {
		write(w, http.StatusBadRequest, map[string]string{"error": "enter a website address"})
		return
	}
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	target, err := url.ParseRequestURI(address)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" || target.User != nil {
		write(w, http.StatusBadRequest, map[string]string{"error": "enter a valid public HTTP or HTTPS website address"})
		return
	}
	if port := target.Port(); port != "" && port != "80" && port != "443" {
		write(w, http.StatusBadRequest, map[string]string{"error": "custom ports cannot be checked"})
		return
	}
	target.Fragment = ""
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		write(w, http.StatusBadRequest, map[string]string{"error": "enter a valid website address"})
		return
	}
	req.Header.Set("User-Agent", "GoMonitor-Website-Check/1.0")
	started := time.Now()
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil, DialContext: safePublicDial},
		Timeout:   12 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	responseMS := time.Since(started).Milliseconds()
	if err != nil {
		if strings.Contains(err.Error(), "non-public addresses") {
			write(w, http.StatusBadRequest, map[string]any{"status": "BLOCKED", "error": "This address resolves to a private network and cannot be checked."})
			return
		}
		reason := "GoMonitor could not connect to this website from its check server."
		var networkErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &networkErr) && networkErr.Timeout() {
			reason = "The website did not respond before the 12 second timeout."
		}
		write(w, http.StatusOK, map[string]any{"status": "UNREACHABLE", "responseTimeMs": responseMS, "checkedAt": time.Now().UTC(), "error": reason})
		return
	}
	defer resp.Body.Close()
	status := "REACHABLE"
	message := "The website returned an HTTP response."
	if resp.StatusCode >= http.StatusInternalServerError {
		status = "SERVER_ERROR"
		message = "The website responded with a server error."
	}
	write(w, http.StatusOK, map[string]any{"status": status, "httpStatusCode": resp.StatusCode, "responseTimeMs": responseMS, "checkedAt": time.Now().UTC(), "message": message})
}

func (c Config) publicStatus(w http.ResponseWriter, r *http.Request) {
	slug := strings.TrimPrefix(r.URL.Path, "/api/v1/public/status/")
	var id, title, description string
	e := c.DB.QueryRow(r.Context(), `SELECT id::text,title,description FROM status_pages WHERE slug=$1 AND is_public=true`, slug).Scan(&id, &title, &description)
	if e != nil {
		write(w, 404, map[string]string{"error": "status page not found"})
		return
	}
	rows, e := c.DB.Query(r.Context(), `SELECT name,url,current_status,last_response_ms FROM monitors WHERE user_id=(SELECT user_id FROM status_pages WHERE id=$1) AND enabled=true ORDER BY name`, id)
	if e != nil {
		write(w, 500, map[string]string{"error": "database error"})
		return
	}
	defer rows.Close()
	services := []map[string]any{}
	overall := "OPERATIONAL"
	for rows.Next() {
		var name, url, status string
		var ms *int
		_ = rows.Scan(&name, &url, &status, &ms)
		services = append(services, map[string]any{"name": name, "status": status, "responseTimeMs": ms})
		if status == "DOWN" {
			overall = "DEGRADED"
		}
	}
	write(w, 200, map[string]any{"title": title, "description": description, "status": overall, "services": services})
}

type job struct {
	ID              string `json:"id"`
	MonitorID       string `json:"monitorId"`
	PublicServiceID string `json:"publicServiceId,omitempty"`
	URL             string `json:"url"`
	Timeout         int    `json:"timeoutSeconds"`
	Expected        []int  `json:"expectedStatusCodes"`
	Keyword         string `json:"expectedKeyword"`
	Attempt         int    `json:"attempt"`
}

func (c Config) scheduler(ctx context.Context) error {
	if e := c.Redis.XGroupCreateMkStream(ctx, "monitoring:jobs", "monitoring-workers", "0").Err(); e != nil && !strings.Contains(e.Error(), "BUSYGROUP") {
		return e
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			tx, e := c.DB.Begin(ctx)
			if e != nil {
				slog.Error("scheduler could not begin transaction", "error", e)
				continue
			}
			rows, e := tx.Query(ctx, `SELECT id::text,url,timeout_seconds,expected_status_codes,COALESCE(expected_keyword,'') FROM monitors WHERE enabled AND next_check_at<=now() ORDER BY next_check_at FOR UPDATE SKIP LOCKED LIMIT 100`)
			if e != nil {
				slog.Error("scheduler could not query due monitors", "error", e)
				_ = tx.Rollback(ctx)
				continue
			}
			type due struct {
				id, url  string
				timeout  int
				expected []byte
				keyword  string
			}
			ds := []due{}
			for rows.Next() {
				var d due
				_ = rows.Scan(&d.id, &d.url, &d.timeout, &d.expected, &d.keyword)
				ds = append(ds, d)
			}
			rows.Close()
			for _, d := range ds {
				var expected []int
				_ = json.Unmarshal(d.expected, &expected)
				j := job{ID: uuid.NewString(), MonitorID: d.id, URL: d.url, Timeout: d.timeout, Expected: expected, Keyword: d.keyword}
				b, _ := json.Marshal(j)
				if _, e = c.Redis.XAdd(ctx, &redis.XAddArgs{Stream: "monitoring:jobs", Values: map[string]any{"payload": b}}).Result(); e != nil {
					slog.Error("scheduler could not publish monitoring job", "monitor_id", d.id, "error", e)
					continue
				}
				if _, e = tx.Exec(ctx, `UPDATE monitors SET next_check_at=now()+interval_seconds*interval '1 second' WHERE id=$1`, d.id); e != nil {
					slog.Error("scheduler could not update next check", "monitor_id", d.id, "error", e)
				}
			}
			if len(ds) > 0 {
				slog.Info("scheduled monitor checks", "count", len(ds))
			}
			publicRows, queryErr := tx.Query(ctx, `SELECT id::text,url FROM public_services WHERE enabled AND next_check_at<=now() ORDER BY next_check_at FOR UPDATE SKIP LOCKED LIMIT 100`)
			if queryErr != nil {
				slog.Error("scheduler could not query public services", "error", queryErr)
				_ = tx.Rollback(ctx)
				continue
			}
			type publicDue struct{ id, url string }
			publicDueServices := []publicDue{}
			for publicRows.Next() {
				var d publicDue
				if scanErr := publicRows.Scan(&d.id, &d.url); scanErr != nil {
					queryErr = scanErr
					break
				}
				publicDueServices = append(publicDueServices, d)
			}
			publicRows.Close()
			if queryErr != nil {
				slog.Error("scheduler could not read public services", "error", queryErr)
				_ = tx.Rollback(ctx)
				continue
			}
			for _, d := range publicDueServices {
				j := job{ID: uuid.NewString(), PublicServiceID: d.id, URL: d.url, Timeout: 10}
				b, _ := json.Marshal(j)
				if _, e = c.Redis.XAdd(ctx, &redis.XAddArgs{Stream: "monitoring:jobs", Values: map[string]any{"payload": b}}).Result(); e != nil {
					slog.Error("scheduler could not publish public check", "service_id", d.id, "error", e)
					continue
				}
				if _, e = tx.Exec(ctx, `UPDATE public_services SET next_check_at=now()+interval_seconds*interval '1 second' WHERE id=$1`, d.id); e != nil {
					slog.Error("scheduler could not update public service", "service_id", d.id, "error", e)
				}
			}
			if len(publicDueServices) > 0 {
				slog.Info("scheduled public site checks", "count", len(publicDueServices))
			}
			if e := tx.Commit(ctx); e != nil {
				slog.Error("scheduler could not commit", "error", e)
			}
		}
	}
}
func (c Config) worker(ctx context.Context) error {
	workerID := env("WORKER_ID", uuid.NewString())
	if e := c.Redis.XGroupCreateMkStream(ctx, "monitoring:jobs", "monitoring-workers", "0").Err(); e != nil && !strings.Contains(e.Error(), "BUSYGROUP") {
		return e
	}
	transport := &http.Transport{Proxy: nil, DialContext: safePublicDial}
	client := &http.Client{Transport: transport, Timeout: 65 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	go func() {
		for range ticker.C {
			_ = c.Redis.Set(ctx, "gomonitor:worker:"+workerID, time.Now().UTC().Format(time.RFC3339), 25*time.Second).Err()
		}
	}()
	sem := make(chan struct{}, 8)
	for {
		items, e := c.Redis.XReadGroup(ctx, &redis.XReadGroupArgs{Group: "monitoring-workers", Consumer: workerID, Streams: []string{"monitoring:jobs", ">"}, Count: 8, Block: 5 * time.Second}).Result()
		if e != nil && e != redis.Nil {
			return e
		}
		for _, stream := range items {
			for _, msg := range stream.Messages {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return ctx.Err()
				}
				go func(msg redis.XMessage) {
					defer func() { <-sem }()
					raw, _ := msg.Values["payload"].(string)
					var j job
					if json.Unmarshal([]byte(raw), &j) != nil {
						_ = c.Redis.XAck(ctx, "monitoring:jobs", "monitoring-workers", msg.ID).Err()
						return
					}
					res := perform(ctx, client, j, workerID)
					slog.Info("check completed", "monitor_id", j.MonitorID, "public_service_id", j.PublicServiceID, "worker_id", workerID, "status", res.Status, "response_ms", res.ResponseMS, "error", res.Error)
					b, _ := json.Marshal(res)
					_, e := c.Redis.XAdd(ctx, &redis.XAddArgs{Stream: "monitoring:results", Values: map[string]any{"payload": b}}).Result()
					if e == nil {
						if e := c.Redis.XAck(ctx, "monitoring:jobs", "monitoring-workers", msg.ID).Err(); e != nil {
							slog.Error("worker could not acknowledge job", "job_id", j.ID, "error", e)
						}
					} else {
						slog.Error("worker could not publish result", "job_id", j.ID, "error", e)
					}
				}(msg)
			}
		}
	}
}

// Monitoring targets are user supplied. Resolve and validate every destination
// at dial time so private services and DNS-rebinding targets cannot be reached.
func safePublicDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, entry := range ips {
		ip := entry.IP
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 0x40 {
			continue
		}
		dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	return nil, errors.New("monitor target resolves only to non-public addresses")
}

type result struct {
	ID              string    `json:"id"`
	JobID           string    `json:"jobId"`
	MonitorID       string    `json:"monitorId"`
	PublicServiceID string    `json:"publicServiceId,omitempty"`
	WorkerID        string    `json:"workerId"`
	Status          string    `json:"status"`
	Code            int       `json:"httpStatusCode"`
	ResponseMS      int       `json:"responseTimeMs"`
	Error           string    `json:"error"`
	CheckedAt       time.Time `json:"checkedAt"`
}

func perform(ctx context.Context, client *http.Client, j job, wid string) result {
	r := result{ID: uuid.NewString(), JobID: j.ID, MonitorID: j.MonitorID, PublicServiceID: j.PublicServiceID, WorkerID: wid, Status: "DOWN", CheckedAt: time.Now().UTC()}
	start := time.Now()
	tries := 3
	perTry := time.Duration(j.Timeout) * time.Second
	if perTry <= 0 {
		perTry = 10 * time.Second
	}
	budget := 3*perTry + time.Second
	if budget > 65*time.Second {
		budget = 65 * time.Second
	}
	checkCtx, stop := context.WithTimeout(ctx, budget)
	defer stop()
	var lastErr error
	for attempt := 0; attempt < tries; attempt++ {
		reqCtx, cancel := context.WithTimeout(checkCtx, perTry)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, j.URL, nil)
		if err == nil {
			req.Header.Set("User-Agent", "GoMonitor/1.0 (+https://gomonitor.local)")
			var resp *http.Response
			resp, err = client.Do(req)
			if err == nil {
				r.Code = resp.StatusCode
				if j.PublicServiceID != "" {
					if resp.StatusCode < http.StatusInternalServerError {
						r.Status = "UP"
					} else {
						err = fmt.Errorf("website returned HTTP %d", resp.StatusCode)
					}
				} else {
					good := false
					for _, expected := range j.Expected {
						if expected == r.Code {
							good = true
						}
					}
					if j.Keyword != "" {
						b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
						good = good && strings.Contains(string(b), j.Keyword)
					}
					if good {
						r.Status = "UP"
					} else {
						err = fmt.Errorf("unexpected HTTP status %d or response keyword missing", r.Code)
					}
				}
				_ = resp.Body.Close()
			}
		}
		cancel()
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		if attempt < tries-1 {
			timer := time.NewTimer(300 * time.Millisecond)
			select {
			case <-checkCtx.Done():
				timer.Stop()
				lastErr = checkCtx.Err()
				attempt = tries
			case <-timer.C:
			}
		}
	}
	r.ResponseMS = int(time.Since(start).Milliseconds())
	if lastErr == nil {
		r.Status = "UP"
	} else {
		r.Error = lastErr.Error()
	}
	return r
}
func (c Config) processor(ctx context.Context) error {
	if e := c.Redis.XGroupCreateMkStream(ctx, "monitoring:results", "result-processors", "0").Err(); e != nil && !strings.Contains(e.Error(), "BUSYGROUP") {
		return e
	}
	consumer := env("PROCESSOR_ID", uuid.NewString())
	for {
		streams, e := c.Redis.XReadGroup(ctx, &redis.XReadGroupArgs{Group: "result-processors", Consumer: consumer, Streams: []string{"monitoring:results", ">"}, Count: 100, Block: 5 * time.Second}).Result()
		if e != nil && e != redis.Nil {
			return e
		}
		for _, s := range streams {
			for _, msg := range s.Messages {
				raw, _ := msg.Values["payload"].(string)
				var x result
				if e := json.Unmarshal([]byte(raw), &x); e != nil {
					slog.Error("processor received invalid result", "stream_message_id", msg.ID, "error", e)
				} else if e := c.processResult(ctx, x); e != nil {
					slog.Error("processor could not persist result", "job_id", x.JobID, "monitor_id", x.MonitorID, "error", e)
				} else {
					slog.Info("monitor result persisted", "job_id", x.JobID, "monitor_id", x.MonitorID, "status", x.Status)
				}
				_ = c.Redis.XAck(ctx, "monitoring:results", "result-processors", msg.ID).Err()
			}
		}
	}
}
func (c Config) processResult(ctx context.Context, x result) error {
	if x.PublicServiceID != "" {
		return c.processPublicResult(ctx, x)
	}
	tx, e := c.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	tag, e := tx.Exec(ctx, `INSERT INTO monitoring_results(id,job_id,monitor_id,status,http_status_code,response_time_ms,error_message,checked_at,worker_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(job_id) DO NOTHING`, x.ID, x.JobID, x.MonitorID, x.Status, x.Code, x.ResponseMS, nullString(x.Error), x.CheckedAt, x.WorkerID)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return tx.Commit(ctx)
	}
	var old string
	var failures int
	var user string
	var threshold int
	e = tx.QueryRow(ctx, `SELECT current_status,consecutive_failures,user_id::text,COALESCE((SELECT failure_threshold FROM notification_settings WHERE user_id=m.user_id),2) FROM monitors m WHERE id=$1 FOR UPDATE`, x.MonitorID).Scan(&old, &failures, &user, &threshold)
	if e != nil {
		return e
	}
	if x.Status == "UP" {
		_, e = tx.Exec(ctx, `UPDATE monitors SET current_status='UP',last_checked_at=$2,last_response_ms=$3,consecutive_failures=0,updated_at=now() WHERE id=$1`, x.MonitorID, x.CheckedAt, x.ResponseMS)
		if e != nil {
			return e
		}
		_, e = tx.Exec(ctx, `UPDATE incidents SET status='RECOVERED',recovered_at=$2,updated_at=now() WHERE monitor_id=$1 AND status='OPEN'`, x.MonitorID, x.CheckedAt)
	} else {
		failures++
		_, e = tx.Exec(ctx, `UPDATE monitors SET current_status='DOWN',last_checked_at=$2,last_response_ms=$3,consecutive_failures=$4,updated_at=now() WHERE id=$1`, x.MonitorID, x.CheckedAt, x.ResponseMS, failures)
		if e == nil && failures >= threshold {
			_, e = tx.Exec(ctx, `INSERT INTO incidents(monitor_id,status,failure_reason,started_at,failed_checks_count) VALUES($1,'OPEN',$2,$3,$4) ON CONFLICT DO NOTHING`, x.MonitorID, x.Error, x.CheckedAt, failures)
		}
	}
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (c Config) processPublicResult(ctx context.Context, x result) error {
	tx, err := c.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `INSERT INTO public_service_checks(id,job_id,service_id,status,http_status_code,response_time_ms,error_message,checked_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(job_id) DO NOTHING`, x.ID, x.JobID, x.PublicServiceID, x.Status, x.Code, x.ResponseMS, nullString(x.Error), x.CheckedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return tx.Commit(ctx)
	}
	_, err = tx.Exec(ctx, `UPDATE public_services SET current_status=$2,last_checked_at=$3,last_response_ms=$4 WHERE id=$1`, x.PublicServiceID, x.Status, x.CheckedAt, x.ResponseMS)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
