package monitor_test

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/monitor"
)

// TestHTTPDoor_Send: gửi đúng một dòng, với token trong header, mã lô, và chỉ tin CA đã khai. Chỉ 200 là được nhận: chuyển hướng thì không đi theo, vì token sẽ đi cùng. Câu lỗi không mang token.
func TestHTTPDoor_Send(t *testing.T) {
	t.Parallel()
	var status int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/ingest" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer bi-mat" || r.Header.Get("Idempotency-Key") != "lo-1" || string(body) != "một dòng\n" {
			t.Errorf("nhận %s %s %v %q", r.Method, r.URL, r.Header, body)
		}
		w.Header().Set("Location", "/noi-khac")
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	door, err := monitor.NewHTTPDoor(srv.URL+"/ingest", ca, "bi-mat")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(door.Close)
	for _, tt := range []struct {
		status int
		taken  bool
	}{{200, true}, {202, false}, {307, false}, {401, false}, {503, false}} {
		status = tt.status
		if err := door.Send(t.Context(), "lo-1", "một dòng"); (err == nil) != tt.taken {
			t.Errorf("trả %d: Send() = %v", tt.status, err)
		}
	}

	stranger, err := monitor.NewHTTPDoor(srv.URL+"/ingest", "", "bi-mat")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stranger.Close)
	if err := stranger.Send(t.Context(), "lo-1", "một dòng"); err == nil || strings.Contains(err.Error(), "bi-mat") {
		t.Errorf("CA lạ: Send() = %v, muốn lỗi không mang token", err)
	}
}

// TestNewHTTPDoor_Address: token đi trong header, nên http trần chỉ được tới chính máy này; địa chỉ có mật khẩu bên trong bị từ chối mà không chép lại.
func TestNewHTTPDoor_Address(t *testing.T) {
	t.Parallel()
	empty := filepath.Join(t.TempDir(), "rong.crt")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		address, ca string
		ok          bool
	}{
		{"https://siem.example/ingest", "", true},
		{"http://127.0.0.1:8444/ingest", "", true},
		{"http://[::1]:8444/ingest", "", true},
		{"http://localhost:8444/ingest", "", true},
		{"http://10.0.0.5:8444/ingest", "", false},
		{"http://localhost.example/ingest", "", false},
		{"ftp://127.0.0.1/ingest", "", false},
		{"127.0.0.1:8444/ingest", "", false},
		{"https://ai-do:mat-khau@127.0.0.1/ingest", "", false},
		{"", "", false},
		{"https://127.0.0.1/ingest", empty, false},
		{"https://127.0.0.1/ingest", empty + ".khong-co", false},
	} {
		door, err := monitor.NewHTTPDoor(tt.address, tt.ca, "t")
		if (err == nil) != tt.ok {
			t.Errorf("NewHTTPDoor(%q, %q) lỗi = %v, muốn được: %v", tt.address, tt.ca, err, tt.ok)
		}
		if err != nil && strings.Contains(err.Error(), "mat-khau") {
			t.Errorf("lỗi chép lại địa chỉ có mật khẩu: %v", err)
		}
		if err == nil {
			door.Close()
		}
	}
}
