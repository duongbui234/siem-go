package pgdb_test

import (
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// TestNewPool_MaxConns: trần của pool không phụ thuộc số nhân CPU. Người vận hành khai trong DSN thì theo
// họ, và chỗ gọi chỉ cần vài kết nối thì thắng cả hai.
func TestNewPool_MaxConns(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		dsn  logging.Secret
		opts []pgdb.Option
		want int32
	}{
		{"mặc định", "postgres://siem_app@localhost/siem", nil, 8},
		{"khai trong DSN", "postgres://siem_app@localhost/siem?pool_max_conns=30", nil, 30},
		{"chỗ gọi đặt", "postgres://siem_app@localhost/siem?pool_max_conns=30", []pgdb.Option{pgdb.MaxConns(1)}, 1},
	} {
		pool, err := pgdb.NewPool(t.Context(), c.dsn, c.opts...)
		if err != nil {
			t.Fatalf("%s: NewPool: %v", c.name, err)
		}
		if got := pool.Config().MaxConns; got != c.want {
			t.Errorf("%s: trần = %d, muốn %d", c.name, got, c.want)
		}
		pool.Close()
	}
}
