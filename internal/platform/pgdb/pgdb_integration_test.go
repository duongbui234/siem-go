//go:build integration

package pgdb_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/platform/pgdb"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
)

// Seam: pgdb trên PostgreSQL thật của lab (LLD 06-12 mục 8.1).

func TestOpenPingsAndUsesSearchPath(t *testing.T) {
	t.Parallel()
	dsn, schema := testkit.PostgresSchema(t)
	pool, err := pgdb.Open(t.Context(), dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer pool.Close()
	var got string
	if err := pool.QueryRow(t.Context(), "SELECT current_schema()").Scan(&got); err != nil {
		t.Fatalf("truy vấn: %v", err)
	}
	if got != schema {
		t.Errorf("current_schema() = %q, muốn %q", got, schema)
	}
}

// DSN sai mật khẩu: Open trả lỗi trong hạn và lỗi không chứa mật khẩu (T-17).
func TestOpenWrongPasswordFailsFastWithoutLeaking_T17(t *testing.T) {
	t.Parallel()
	const pw = "wrong-MARKER-51c2"
	dsn := logging.Secret(strings.Replace(testkit.PostgresDSN().Reveal(), "lab-only-postgres", pw, 1))
	start := time.Now()
	pool, err := pgdb.Open(t.Context(), dsn)
	if err == nil {
		pool.Close()
		t.Fatalf("Open với mật khẩu sai = nil, muốn lỗi")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("Open mất %v, muốn trả lỗi trong hạn kết nối", elapsed)
	}
	if strings.Contains(err.Error(), pw) {
		t.Errorf("lỗi lộ mật khẩu: %v", err)
	}
}

// Không có máy chủ: Open trả lỗi khi hết hạn của ctx, không treo.
func TestOpenUnreachableRespectsContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	pool, err := pgdb.Open(ctx, "postgres://u:p@127.0.0.1:1/db?sslmode=disable")
	if err == nil {
		pool.Close()
		t.Fatalf("Open tới cổng đóng = nil, muốn lỗi")
	}
}

func TestOpenRejectsMalformedDSNWithoutLeaking_T17(t *testing.T) {
	t.Parallel()
	const pw = "MARKER-a9e0"
	_, err := pgdb.Open(t.Context(), logging.Secret("postgres://u:"+pw+"@host:notaport/db"))
	if err == nil {
		t.Fatalf("Open(DSN hỏng) = nil, muốn lỗi")
	}
	if strings.Contains(err.Error(), pw) {
		t.Errorf("lỗi lộ mật khẩu: %v", err)
	}
}

func TestOpenWithoutDSN(t *testing.T) {
	t.Parallel()
	if _, err := pgdb.Open(t.Context(), ""); !errors.Is(err, pgdb.ErrNoDSN) {
		t.Errorf("Open(\"\") = %v, muốn ErrNoDSN", err)
	}
}
