// Package testkit dựng phụ thuộc thật cho test integration trên lab Compose đang chạy
// (`make lab-up`): mỗi test có topic, schema, database tên ngẫu nhiên riêng, dọn bằng t.Cleanup
// (ddevtk chốt seam 12/12/2026, LLD 06-12 mục 1.3, LLD 06-13), và CA tạm cho test mTLS (PKI,
// không cần lab). Chỉ import từ tệp _test.go (depguard).
//
// Địa chỉ mặc định theo bảng cổng lab (plan.md mục 7); CI hay máy khác đổi bằng
// SIEM_TEST_KAFKA_BROKERS, SIEM_TEST_POSTGRES_DSN, SIEM_TEST_CLICKHOUSE_ADDR,
// SIEM_TEST_CLICKHOUSE_HTTP.
package testkit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
)

const (
	defaultBrokers = "localhost:19092,localhost:29092,localhost:39092"
	// Mật khẩu lab là giá trị công khai, có trong config/known-public-secrets.txt.
	defaultPostgresDSN = "postgres://siem_lab:lab-only-postgres@localhost:5433/siem?sslmode=disable" //nolint:gosec // G101: mật khẩu lab công khai, không phải bí mật
	labHint            = "lab chưa chạy hoặc sai địa chỉ: chạy `make lab-up`"
	setupTimeout       = 30 * time.Second
)

// Name trả tên ngẫu nhiên "<prefix>_<16 hex>" cho topic, schema của một test.
func Name(t testing.TB, prefix string) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("testkit.Name: %v", err)
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// KafkaBrokers trả danh sách broker của lab.
func KafkaBrokers() []string {
	return strings.Split(envOr("SIEM_TEST_KAFKA_BROKERS", defaultBrokers), ",")
}

// Topic tạo topic tên ngẫu nhiên với số partition cho trước và cấu hình mặc định của
// broker (RF 3, min.insync.replicas 2 trên lab), xoá khi test xong.
func Topic(t testing.TB, partitions int32) string {
	t.Helper()
	cl, err := kgo.NewClient(kgo.SeedBrokers(KafkaBrokers()...))
	if err != nil {
		t.Fatalf("testkit.Topic: client Kafka: %v", err)
	}
	adm := kadm.NewClient(cl)
	t.Cleanup(cl.Close)

	name := Name(t, "test")
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	resp, err := adm.CreateTopic(ctx, partitions, -1, nil, name)
	if err == nil {
		err = resp.Err
	}
	if err != nil {
		t.Fatalf("testkit.Topic: tạo %s: %v (%s)", name, err, labHint)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
		defer cancel()
		if _, err := adm.DeleteTopics(ctx, name); err != nil {
			t.Logf("testkit.Topic: xoá %s: %v", name, err)
		}
	})
	return name
}

// PostgresDSN trả DSN của database siem trên lab, với quyền quản trị của lab.
func PostgresDSN() logging.Secret {
	return logging.Secret(envOr("SIEM_TEST_POSTGRES_DSN", defaultPostgresDSN))
}

// PostgresSchema tạo schema tên ngẫu nhiên, trả DSN có search_path trỏ vào nó,
// và xoá schema (CASCADE) khi test xong.
func PostgresSchema(t testing.TB) (logging.Secret, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
	if err != nil {
		t.Fatalf("testkit.PostgresSchema: kết nối: %v (%s)", err, labHint)
	}
	schema := Name(t, "test")
	// Tên schema do Name sinh (chữ thường, số, gạch dưới) nên Sanitize chỉ là phòng thủ.
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatalf("testkit.PostgresSchema: tạo %s: %v", schema, err)
	}
	_ = conn.Close(ctx) // kết nối chỉ dùng để tạo schema
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
		defer cancel()
		conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
		if err != nil {
			t.Logf("testkit.PostgresSchema: kết nối để xoá %s: %v", schema, err)
			return
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Logf("testkit.PostgresSchema: xoá %s: %v", schema, err)
		}
	})

	u, err := url.Parse(PostgresDSN().Reveal())
	if err != nil {
		t.Fatalf("testkit.PostgresSchema: DSN lab không phải URL: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return logging.Secret(u.String()), schema
}

// PostgresDatabase tạo database tên ngẫu nhiên, trả DSN quản trị trỏ vào nó, và xoá database
// (WITH FORCE, cắt kết nối còn mở) khi test xong. Dùng cho test cần schema có tên cố định của
// ADR-0010 (detection, alertcase) mà không đụng database siem dùng chung của lab. Role là của
// cả cụm nên không dọn: bootstrap của LLD 06-13 tạo chúng lặp lại được.
func PostgresDatabase(t testing.TB) (logging.Secret, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
	if err != nil {
		t.Fatalf("testkit.PostgresDatabase: kết nối: %v (%s)", err, labHint)
	}
	defer func() { _ = conn.Close(ctx) }()
	name := Name(t, "test")
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatalf("testkit.PostgresDatabase: tạo %s: %v", name, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
		defer cancel()
		conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
		if err != nil {
			t.Logf("testkit.PostgresDatabase: kết nối để xoá %s: %v", name, err)
			return
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Logf("testkit.PostgresDatabase: xoá %s: %v", name, err)
		}
	})
	return withDatabase(t, PostgresDSN(), name), name
}

// PostgresDSNAs trả DSN tới database của dsn nhưng đăng nhập bằng user, password khác: test
// quyền dùng nó để kết nối bằng role dịch vụ.
func PostgresDSNAs(t testing.TB, dsn logging.Secret, user string, password logging.Secret) logging.Secret {
	t.Helper()
	u, err := url.Parse(dsn.Reveal())
	if err != nil {
		t.Fatalf("testkit.PostgresDSNAs: DSN không phải URL: %v", err)
	}
	u.User = url.UserPassword(user, password.Reveal())
	return logging.Secret(u.String())
}

func withDatabase(t testing.TB, dsn logging.Secret, name string) logging.Secret {
	t.Helper()
	u, err := url.Parse(dsn.Reveal())
	if err != nil {
		t.Fatalf("testkit: DSN lab không phải URL: %v", err)
	}
	u.Path = "/" + name
	return logging.Secret(u.String())
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
