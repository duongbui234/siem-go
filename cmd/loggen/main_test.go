package main

import (
	"strings"
	"testing"

	"github.com/duongbui234/mini-siem/internal/loggen"
)

// Thiếu tệp TLS khi có -addr thì dừng với lỗi nêu đúng cờ thiếu, trước khi đọc tệp hay mở kết nối.
func TestCheckDestFlags(t *testing.T) {
	t.Parallel()
	full := loggen.TLSFiles{Cert: "c.crt", Key: "c.key", CA: "ca.crt"}
	tests := []struct {
		name    string
		addr    string
		out     string
		files   loggen.TLSFiles
		wantErr []string // mọi chuỗi phải có trong lỗi; nil = không lỗi
	}{
		{name: "ghi stdout", out: "-"},
		{name: "ghi tệp", out: "/tmp/x.log"},
		{name: "gửi mạng đủ tệp", addr: "localhost:6514", out: "-", files: full},
		{
			name: "thiếu cert", addr: "localhost:6514", out: "-",
			files: loggen.TLSFiles{Key: "c.key", CA: "ca.crt"}, wantErr: []string{"-tls-cert"},
		},
		{
			name: "thiếu key và CA", addr: "localhost:6514", out: "-",
			files: loggen.TLSFiles{Cert: "c.crt"}, wantErr: []string{"-tls-key", "-tls-ca"},
		},
		{
			name: "thiếu cả ba", addr: "localhost:6514", out: "-",
			wantErr: []string{"-tls-cert", "-tls-key", "-tls-ca"},
		},
		{
			name: "-addr cùng -out", addr: "localhost:6514", out: "/tmp/x.log", files: full,
			wantErr: []string{"-addr", "-out"},
		},
		{
			name: "cờ TLS không có -addr", out: "-", files: loggen.TLSFiles{Cert: "c.crt"},
			wantErr: []string{"-addr"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkDestFlags(tt.addr, tt.out, tt.files)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("checkDestFlags() = %v, muốn nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("checkDestFlags() = nil, muốn lỗi chứa %q", tt.wantErr)
			}
			for _, w := range tt.wantErr {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("checkDestFlags() = %q, muốn chứa %q", err, w)
				}
			}
		})
	}
}
