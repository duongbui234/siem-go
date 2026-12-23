package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: config.Load. Đầu vào là danh sách "KEY=value" và tệp YAML, đầu ra là Config hoặc lỗi.

// TestLoad kiểm từng nguồn cấu hình đổi đúng trường của nó: mặc định, tệp, rồi biến môi trường đè.
func TestLoad(t *testing.T) {
	t.Parallel()
	defaults := config.Config{
		Admin:           config.Admin{Addr: "127.0.0.1:9464"},
		Log:             config.Log{Level: "info"},
		ShutdownTimeout: 30 * time.Second,
		Ingest:          config.Ingest{ListenAddr: "127.0.0.1:6514", QueueBytes: 8 << 20},
		Alertcase:       config.Alertcase{ListenAddr: "127.0.0.1:8086"},
		ClickHouse:      config.ClickHouse{Database: "siem"},
		Sink:            config.Sink{ClickHouseUser: "siem_sink"},
	}
	tests := []struct {
		name string
		env  []string
		yaml string
		want func(c *config.Config)
	}{
		{name: "mặc định", want: func(*config.Config) {}},
		{
			name: "env tách danh sách broker theo dấu phẩy",
			env:  []string{"SIEM_KAFKA_BROKERS=a:9092, b:9092,c:9092"},
			want: func(c *config.Config) { c.Kafka.Brokers = []string{"a:9092", "b:9092", "c:9092"} },
		},
		{
			name: "tệp YAML đọc danh sách broker",
			yaml: "kafka:\n  brokers: [x:1, y:2]\n",
			want: func(c *config.Config) { c.Kafka.Brokers = []string{"x:1", "y:2"} },
		},
		{
			name: "tiền tố topic từ tệp",
			yaml: "kafka:\n  topic_prefix: t7-\n",
			want: func(c *config.Config) { c.Kafka.TopicPrefix = "t7-" },
		},
		{
			name: "tiền tố topic từ env đè tệp, đủ 64 ký tự",
			yaml: "kafka:\n  topic_prefix: t7-\n",
			env:  []string{"SIEM_KAFKA_TOPIC_PREFIX=" + strings.Repeat("aB3._-xy", 8)},
			want: func(c *config.Config) { c.Kafka.TopicPrefix = strings.Repeat("aB3._-xy", 8) },
		},
		{
			name: "env đè tệp",
			yaml: "admin:\n  addr: 0.0.0.0:1\nshutdown_timeout: 5s\n",
			env:  []string{"SIEM_ADMIN_ADDR=:9464", "SIEM_POSTGRES_DSN=postgres://u:p@h/db", "SIEM_LOG_LEVEL=DEBUG"},
			want: func(c *config.Config) {
				c.Admin.Addr = ":9464"
				c.ShutdownTimeout = 5 * time.Second
				c.Postgres.DSN = logging.Secret("postgres://u:p@h/db")
				c.Log.Level = "DEBUG"
			},
		},
		{
			name: "env của Ingest Gateway, số byte đọc từ chuỗi",
			env: []string{
				"SIEM_INGEST_LISTEN_ADDR=:6514", "SIEM_INGEST_TLS_CERT=/c/ingest.crt", "SIEM_INGEST_TLS_KEY=/c/ingest.key",
				"SIEM_INGEST_CLIENT_CA=/c/ca.crt", "SIEM_INGEST_REGISTRY_FILE=/c/registry.yaml",
				"SIEM_INGEST_QUEUE_BYTES=65536", "SIEM_INGEST_GATEWAY_ID=gw-1",
			},
			want: func(c *config.Config) {
				c.Ingest = config.Ingest{
					ListenAddr: ":6514", TLSCert: "/c/ingest.crt", TLSKey: "/c/ingest.key", ClientCA: "/c/ca.crt",
					RegistryFile: "/c/registry.yaml", QueueBytes: 65536, GatewayID: "gw-1",
				}
			},
		},
		{
			name: "env của ClickHouse và Event Sink",
			env: []string{
				"SIEM_CLICKHOUSE_ADDR=ch-1:9000, ch-2:9000", "SIEM_CLICKHOUSE_DATABASE=siem2",
				"SIEM_SINK_CLICKHOUSE_USER=u", "SIEM_SINK_CLICKHOUSE_PASSWORD=p",
			},
			want: func(c *config.Config) {
				c.ClickHouse = config.ClickHouse{Addr: []string{"ch-1:9000", "ch-2:9000"}, Database: "siem2"}
				c.Sink = config.Sink{ClickHouseUser: "u", ClickHousePassword: logging.Secret("p")}
			},
		},
		{
			name: "env của Alert & Case",
			env: []string{
				"SIEM_ALERTCASE_LISTEN_ADDR=:8086", "SIEM_ALERTCASE_API_TOKEN=t0ken", "SIEM_ALERTCASE_API_TENANT=acme",
				"SIEM_ALERTCASE_POSTGRES_DSN=postgres://svc_alertcase:p@h/db",
			},
			want: func(c *config.Config) {
				c.Alertcase = config.Alertcase{
					ListenAddr: ":8086", APIToken: logging.Secret("t0ken"), APITenant: "acme",
					PostgresDSN: logging.Secret("postgres://svc_alertcase:p@h/db"),
				}
			},
		},
		{
			name: "biến lạ và biến không có dấu bằng bị bỏ qua",
			// SIEM_INGEST_TOPIC đã bỏ: tên topic chỉ đổi được bằng tiền tố chung.
			env:  []string{"HOME=/root", "SIEM_UNKNOWN=1", "SIEM_ADMIN_ADDR", "SIEM_INGEST_TOPIC=t1"},
			want: func(*config.Config) {},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := config.Load(tt.env, writeYAML(t, tt.yaml))
			if err != nil {
				t.Fatalf("Load() lỗi = %v, muốn nil", err)
			}
			want := defaults
			tt.want(&want)
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("Load() (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestLoadRejectsInvalid: một lỗi nêu đủ mọi trường sai, để người vận hành sửa một lượt.
func TestLoadRejectsInvalid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		env      []string
		wantKeys []string
	}{
		{name: "mức log lạ", env: []string{"SIEM_LOG_LEVEL=loud"}, wantKeys: []string{"log.level"}},
		{name: "hạn tắt không dương", env: []string{"SIEM_SHUTDOWN_TIMEOUT=0s"}, wantKeys: []string{"shutdown_timeout"}},
		{name: "địa chỉ quản trị thiếu cổng", env: []string{"SIEM_ADMIN_ADDR=localhost"}, wantKeys: []string{"admin.addr"}},
		{name: "broker rỗng giữa danh sách", env: []string{"SIEM_KAFKA_BROKERS=a:1,,b:2"}, wantKeys: []string{"kafka.brokers"}},
		{
			name:     "cấu hình ClickHouse sai",
			env:      []string{"SIEM_CLICKHOUSE_ADDR=a:1,,b:2", "SIEM_CLICKHOUSE_DATABASE=", "SIEM_SINK_CLICKHOUSE_USER="},
			wantKeys: []string{"clickhouse.addr", "clickhouse.database", "sink.clickhouse_user"},
		},
		{
			name:     "cấu hình Ingest sai",
			env:      []string{"SIEM_INGEST_LISTEN_ADDR=6514", "SIEM_INGEST_QUEUE_BYTES=-1"},
			wantKeys: []string{"ingest.listen_addr", "ingest.queue_bytes"},
		},
		{name: "tiền tố topic có ký tự Kafka không nhận", env: []string{"SIEM_KAFKA_TOPIC_PREFIX=a/b"}, wantKeys: []string{"kafka.topic_prefix"}},
		{name: "tiền tố topic dài 65 ký tự", env: []string{"SIEM_KAFKA_TOPIC_PREFIX=" + strings.Repeat("a", 65)}, wantKeys: []string{"kafka.topic_prefix"}},
		{name: "cổng REST thiếu cổng", env: []string{"SIEM_ALERTCASE_LISTEN_ADDR=localhost"}, wantKeys: []string{"alertcase.listen_addr"}},
		{
			name:     "nhiều trường sai cùng lúc",
			env:      []string{"SIEM_LOG_LEVEL=loud", "SIEM_ADMIN_ADDR=x", "SIEM_SHUTDOWN_TIMEOUT=-1s"},
			wantKeys: []string{"log.level", "admin.addr", "shutdown_timeout"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := config.Load(tt.env, "")
			if err == nil {
				t.Fatalf("Load(%q) = nil, muốn lỗi", tt.env)
			}
			for _, k := range tt.wantKeys {
				if !strings.Contains(err.Error(), k) {
					t.Errorf("Load(%q) = %q, muốn nêu %s", tt.env, err, k)
				}
			}
		})
	}
}

// TestLoadMissingFile: chỉ ra một tệp không có là lỗi, không lặng lẽ chạy bằng mặc định.
func TestLoadMissingFile(t *testing.T) {
	t.Parallel()
	if _, err := config.Load(nil, filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Errorf("Load(tệp không tồn tại) = nil, muốn lỗi")
	}
}

// writeYAML ghi content ra tệp tạm và trả đường dẫn; content rỗng thì trả rỗng, tức không có tệp.
func writeYAML(t *testing.T, content string) string {
	t.Helper()
	if content == "" {
		return ""
	}
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
