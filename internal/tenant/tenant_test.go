package tenant_test

import (
	"errors"
	"testing"

	"github.com/duongbui234/mini-siem/internal/tenant"
)

// Khoá Kafka do chính mini-siem ghi luôn bắt đầu bằng "tenant_id|" (quy-tac-code mục 8).
// FromRecordKey là cách duy nhất để đọc lại tenant từ khoá đó.
func TestFromRecordKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		key     string
		want    string
		wantErr error
	}{
		{name: "khoá tenant và nguồn", key: "acme|web01", want: "acme"},
		{name: "khoá tenant và thực thể", key: "globex|ip:45.9.1.2", want: "globex"},
		{name: "khoá chỉ có tenant", key: "acme", want: "acme"},
		{name: "slug có gạch ngang và số", key: "acme-2|x", want: "acme-2"},
		{name: "khoá rỗng", key: "", wantErr: tenant.ErrInvalid},
		{name: "phần tenant rỗng", key: "|web01", wantErr: tenant.ErrInvalid},
		{name: "chữ hoa", key: "Acme|web01", wantErr: tenant.ErrInvalid},
		{name: "bắt đầu bằng số", key: "1acme|web01", wantErr: tenant.ErrInvalid},
		{name: "một ký tự", key: "a|web01", wantErr: tenant.ErrInvalid},
		{name: "dài 33 ký tự", key: "a2345678901234567890123456789012x|s", wantErr: tenant.ErrInvalid},
		{name: "ký tự lạ", key: "ac_me|web01", wantErr: tenant.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tenant.FromRecordKey([]byte(tt.key))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("FromRecordKey(%q) lỗi = %v, muốn %v", tt.key, err, tt.wantErr)
			}
			if err == nil && got.String() != tt.want {
				t.Errorf("FromRecordKey(%q) = %q, muốn %q", tt.key, got.String(), tt.want)
			}
		})
	}
}

// Giá trị zero của ID là "chưa có tenant", không phải một tenant hợp lệ.
func TestIDZero(t *testing.T) {
	t.Parallel()
	var id tenant.ID
	if !id.IsZero() {
		t.Errorf("ID{}.IsZero() = false, muốn true")
	}
	got, err := tenant.FromRecordKey([]byte("acme|web01"))
	if err != nil {
		t.Fatalf("FromRecordKey: %v", err)
	}
	if got.IsZero() {
		t.Errorf("FromRecordKey(acme|web01).IsZero() = true, muốn false")
	}
}
