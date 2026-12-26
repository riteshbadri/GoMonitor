package app

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServeFrontend(t *testing.T) {
	root := t.TempDir()
	assetsDir := filepath.Join(root, "assets")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	indexHTML := "<!doctype html><html><body>GoMonitor SPA</body></html>"
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte(indexHTML), 0o644); err != nil {
		t.Fatal(err)
	}
	assetJS := "console.log('ok')"
	if err := os.WriteFile(filepath.Join(assetsDir, "app.js"), []byte(assetJS), 0o644); err != nil {
		t.Fatal(err)
	}

	h := serveFrontend(root)

	t.Run("root serves index with no-cache", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "GoMonitor SPA") {
			t.Fatalf("unexpected body: %q", rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("expected Cache-Control: no-cache, got %q", got)
		}
	})

	t.Run("SPA route falls back to index", func(t *testing.T) {
		for _, p := range []string{"/dashboard", "/public", "/status/example"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, p, nil)
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: expected 200, got %d", p, rec.Code)
			}
			if !strings.Contains(rec.Body.String(), "GoMonitor SPA") {
				t.Fatalf("%s: expected SPA HTML, got %q", p, rec.Body.String())
			}
		}
	})

	t.Run("static asset served with immutable cache", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if rec.Body.String() != assetJS {
			t.Fatalf("unexpected asset body: %q", rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
			t.Fatalf("expected immutable cache header, got %q", rec.Header().Get("Cache-Control"))
		}
	})

	t.Run("missing asset returns 404", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/assets/missing.js", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})

	t.Run("api routes never fall back to SPA", func(t *testing.T) {
		for _, p := range []string{"/api", "/api/v1/does-not-exist"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, p, nil)
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s: expected 404, got %d", p, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "GoMonitor SPA") {
				t.Fatalf("%s: must not serve SPA HTML", p)
			}
		}
	})

	t.Run("directory path does not expose listing", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/assets", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "GoMonitor SPA") {
			t.Fatalf("expected index.html fallback, got %q", rec.Body.String())
		}
	})

	t.Run("path traversal does not escape root", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/../../etc/passwd", nil)
		h.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), "root:") {
			t.Fatal("path traversal leaked file")
		}
	})

	t.Run("non-GET method returns 405", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/dashboard", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", rec.Code)
		}
	})
}

func TestNewMuxNoRouteConflictWithWebRoot(t *testing.T) {
	t.Setenv("WEB_ROOT", t.TempDir())
	var c Config
	mux := c.newMux()
	if mux == nil {
		t.Fatal("expected non-nil mux")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", rec.Code)
	}
}
