//go:build integration

package api_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// TestAPI_TLS_T21 chạy target api thật với chứng chỉ: khoá API đi qua https bằng CA của bản cài, cổng chỉ nói HTTP/1.1
// và không đặt HSTS; gõ http vào cùng cổng thì không được phục vụ.
func TestAPI_TLS_T21(t *testing.T) {
	t.Parallel()
	_, cfg := targetEnv(t)
	pki := testkit.NewPKI(t)
	pair := pki.Server(t)
	cfg.TLSCert, cfg.TLSKey = pair.CertFile, pair.KeyFile
	r := start(t, cfg)

	roots := x509.NewCertPool()
	caPEM, err := os.ReadFile(pki.CAFile)
	if err != nil || !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("đọc CA: %v", err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport}
	// reply là phần của một phản hồi mà bài xét, đọc ra trước khi đóng thân.
	type reply struct {
		code        int
		proto, hsts string
		tls         uint16 // phiên bản TLS; 0 khi không đi qua TLS
		body        string
	}
	// get gửi GET /v1/alerts kèm khoá tới base, đọc hết thân và đóng nó.
	get := func(base string) reply {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/v1/alerts", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+serviceKey.Reveal())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", base, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		out := reply{code: resp.StatusCode, proto: resp.Proto, hsts: resp.Header.Get("Strict-Transport-Security"), body: string(body)}
		if resp.TLS != nil {
			out.tls = resp.TLS.Version
		}
		return out
	}

	secure := "https://" + strings.TrimPrefix(r.url, "http://")
	eventually(t, "kho đã được kiểm", func() bool { return get(secure).code == http.StatusOK })
	got := get(secure)
	if got.tls < tls.VersionTLS12 || got.proto != "HTTP/1.1" {
		t.Errorf("kết nối = %s, TLS %#x", got.proto, got.tls)
	}
	if got.hsts != "" {
		t.Errorf("có HSTS %q", got.hsts)
	}
	if plain := get(r.url); plain.code != http.StatusBadRequest || strings.Contains(plain.body, "alerts") {
		t.Errorf("http vào cổng TLS = %d %q, muốn 400 và không có dữ liệu", plain.code, plain.body)
	}
}

// TestAPI_TLSKeyRefused_T21: khoá mà tài khoản khác đọc được thì target không khởi động, và lỗi nói cách sửa.
func TestAPI_TLSKeyRefused_T21(t *testing.T) {
	t.Parallel()
	_, cfg := targetEnv(t)
	pair := testkit.NewPKI(t).Server(t)
	if err := os.Chmod(pair.KeyFile, 0o644); err != nil { //nolint:gosec // G302: bài cần một khoá mà tài khoản khác đọc được
		t.Fatal(err)
	}
	cfg.TLSCert, cfg.TLSKey = pair.CertFile, pair.KeyFile
	_, err := api.New(t.Context(), cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("api.New = %v, muốn lỗi nói chmod 600", err)
	}
}

// TestAPI_ConnectionLimit_T22: cổng mở được ra mạng nên số kết nối cùng lúc có trần, tính cả kết nối chưa bắt tay.
// Một kết nối nối tới rồi im giữ chỗ duy nhất thì kết nối sau chờ; nó đóng thì kết nối sau được phục vụ.
func TestAPI_ConnectionLimit_T22(t *testing.T) {
	t.Parallel()
	_, cfg := targetEnv(t)
	pki := testkit.NewPKI(t)
	pair := pki.Server(t)
	cfg.TLSCert, cfg.TLSKey = pair.CertFile, pair.KeyFile
	svc, err := api.New(t.Context(), cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	api.SetMaxConns(svc, 1)
	r := launch(t, svc)
	addr := strings.TrimPrefix(r.url, "http://")
	roots := x509.NewCertPool()
	caPEM, err := os.ReadFile(pki.CAFile)
	if err != nil || !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("đọc CA: %v", err)
	}
	// handshake nối và bắt tay trong hạn wait.
	handshake := func(wait time.Duration) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		defer cancel()
		d := tls.Dialer{Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
		return d.DialContext(ctx, "tcp", addr)
	}

	var d net.Dialer
	idle, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = idle.Close() }()
	if c, err := handshake(500 * time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("kết nối vượt trần vẫn được phục vụ")
	}
	_ = idle.Close()
	c, err := handshake(waitLimit)
	if err != nil {
		t.Fatalf("sau khi có chỗ: %v", err)
	}
	_ = c.Close()
}
