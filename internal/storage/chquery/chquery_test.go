package chquery

import (
	"errors"
	"testing"

	"github.com/duongbui234/mini-siem/internal/tenant"
	"github.com/duongbui234/mini-siem/internal/tenant/tenanttest"
)

// Seam: Query không I/O (LLD 06-13 mục 8.1). Client không có kết nối (conn nil): ca lỗi mà lỡ
// gửi tới máy chủ thì panic, nên test cũng chứng minh lỗi trả về trước khi gửi.
func TestQueryRejectsBeforeSending_F02(t *testing.T) {
	t.Parallel()
	acme := tenanttest.New(t, "acme")
	const okSQL = "SELECT count() FROM events WHERE tenant_id = {tenant:String}"
	tests := []struct {
		name   string
		tenant tenant.ID
		sql    string
		params Params
		want   error
	}{
		{name: "thiếu tenant", tenant: tenant.ID{}, sql: okSQL, want: ErrNoTenant},
		{name: "SQL không lọc tenant", tenant: acme, sql: "SELECT count() FROM events", want: ErrNoTenantParam},
		{name: "tham số tenant viết khác kiểu", tenant: acme, sql: "SELECT 1 WHERE tenant_id = {tenant:LowCardinality(String)}", want: ErrNoTenantParam},
		{name: "ghi đè tenant bằng tham số", tenant: acme, sql: okSQL, params: Params{"tenant": "globex"}, want: ErrReservedParam},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &Client{}
			rows, err := c.Query(t.Context(), tt.tenant, tt.sql, tt.params)
			if !errors.Is(err, tt.want) {
				t.Errorf("Query() lỗi = %v, muốn %v", err, tt.want)
			}
			if rows != nil {
				t.Errorf("Query() rows = %v, muốn nil", rows)
			}
		})
	}
}

func TestScopeAcceptsTenantQuery(t *testing.T) {
	t.Parallel()
	ctx, err := scope(t.Context(), tenanttest.New(t, "acme"),
		"SELECT 1 FROM events WHERE tenant_id = {tenant:String} AND time >= {from:DateTime64(3)}",
		Params{"from": "2026-12-13 00:00:00.000"})
	if err != nil {
		t.Fatalf("scope() = %v, muốn nil", err)
	}
	if ctx == nil {
		t.Fatalf("scope() ctx = nil")
	}
}
