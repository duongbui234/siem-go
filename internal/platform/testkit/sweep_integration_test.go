//go:build integration

package testkit

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
)

// Dựng thật database PostgreSQL, database ClickHouse và topic mang tên của một lượt bảy giờ trước, như một lượt bị giết
// để lại, rồi dọn: cả ba phải mất, còn thứ cùng loại của lượt đang chạy thì còn nguyên.
func TestSweepStale_RemovesLeftovers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), dropTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
	if err != nil {
		t.Fatalf("kết nối: %v (%s)", err, labHint)
	}
	defer func() { _ = conn.Close(ctx) }()
	adm := kadm.NewClient(client(t))

	old, fresh := nameAt("test", time.Now().Add(-staleAfter-time.Hour), 1), Name(t, "test")
	for _, name := range []string{old, fresh} {
		if _, err := conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Fatalf("tạo database PostgreSQL: %v", err)
		}
		ClickHouseExec(t, "CREATE DATABASE "+name)
		CreateTopic(t, name, 1) // tự đăng ký xoá topic khi bài xong
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), dropTimeout)
			defer cancel()
			c, err := pgx.Connect(ctx, PostgresDSN().Reveal())
			if err == nil {
				defer func() { _ = c.Close(ctx) }()
				_, err = c.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize())
			}
			if err != nil {
				t.Errorf("xoá database PostgreSQL %s: %v", name, err)
			}
			if err := dropClickHouseDatabase(t, name); err != nil {
				t.Errorf("xoá database ClickHouse %s: %v", name, err)
			}
		})
	}

	// left trả những chỗ còn giữ name.
	left := func(name string) []string {
		var where []string
		var found bool
		if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", name).Scan(&found); err != nil {
			t.Fatalf("hỏi PostgreSQL: %v", err)
		}
		if found {
			where = append(where, "postgres")
		}
		if slices.Contains(strings.Fields(ClickHouseExec(t, "SHOW DATABASES")), name) {
			where = append(where, "clickhouse")
		}
		topics, err := adm.ListTopics(ctx)
		if err != nil {
			t.Fatalf("liệt kê topic: %v", err)
		}
		if topics.Has(name) {
			where = append(where, "kafka")
		}
		return where
	}

	// Gói khác đang dọn cùng lúc thì sweepStale đi ra ngay (sweepLock), nên gọi lại tới khi sạch. Topic bị xoá còn
	// hiện thêm một nhịp ở broker.
	for {
		sweepStale(t)
		where := left(old)
		if len(where) == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("đồ cũ %s còn ở %v", old, where)
		case <-time.After(time.Second):
		}
	}
	if where := left(fresh); len(where) != 3 {
		t.Errorf("đồ của lượt đang chạy %s chỉ còn ở %v, muốn đủ cả ba", fresh, where)
	}
}
