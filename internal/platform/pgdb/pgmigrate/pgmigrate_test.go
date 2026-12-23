package pgmigrate

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/duongbui234/siem-go/migrations"
)

// TestOneSchema_ADR0016: chỉ có một thư mục migration, schema siem. Thêm thư mục thứ hai là thêm
// schema, việc cần ADR mới.
func TestOneSchema_ADR0016(t *testing.T) {
	t.Parallel()
	schemas, err := Schemas(migrations.Postgres())
	if err != nil {
		t.Fatalf("Schemas: %v", err)
	}
	if !slices.Equal(schemas, []string{"siem"}) {
		t.Errorf("Schemas() = %v, muốn [siem]", schemas)
	}
}

// TestUpRequiresEveryServicePassword: thiếu mật khẩu thì dừng trước khi nối, lỗi nêu role thiếu.
func TestUpRequiresEveryServicePassword(t *testing.T) {
	t.Parallel()
	_, err := Up(t.Context(), "postgres://unused", fstest.MapFS{}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "siem_app") {
		t.Errorf("Up không mật khẩu = %v, muốn ErrMissingPassword nêu siem_app", err)
	}
}
