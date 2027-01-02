package config_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/install"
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
		Ingest:          config.Ingest{HTTPAddr: "127.0.0.1:8444", SyslogTLSAddr: "127.0.0.1:6514", QueueBytes: 8 << 20, TotalQueueBytes: 64 << 20},
		API:             config.API{ListenAddr: "127.0.0.1:8086", ClickHouseUser: "siem_search"},
		Jobs:            config.Jobs{RulesDir: "content/rules", ClickHouseUser: "siem_reader", LookupClickHouseUser: "siem_lookup_writer"},
		ClickHouse:      config.ClickHouse{Database: "siem"},
		Sink:            config.Sink{ClickHouseUser: "siem_writer"},
		// OIDC tắt (không có issuer), nhưng hai trường có mặc định vẫn mang giá trị.
		OIDC: config.OIDC{Scopes: []string{"openid", "profile", "email", "offline_access"}, GroupsClaim: "groups"},
		// Nguồn GeoIP có mặc định; việc tải thì tắt cho tới khi bật.
		Enrich: config.Enrich{GeoIP: config.GeoIP{URL: "https://download.db-ip.com/free"}},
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
			name: "state_dir từ tệp, env đè",
			yaml: "state_dir: tmp/state\n",
			env:  []string{"SIEM_STATE_DIR=/var/lib/siem-go"},
			want: func(c *config.Config) { c.StateDir = "/var/lib/siem-go" },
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
			name: "env của cửa nhận, số byte đọc từ chuỗi",
			env: []string{
				"SIEM_INGEST_HTTP_ADDR=localhost:9444", "SIEM_INGEST_SYSLOG_TLS_ADDR=:6514", "SIEM_INGEST_TLS_CERT=/c/ingest.crt", "SIEM_INGEST_TLS_KEY=/c/ingest.key",
				"SIEM_INGEST_CLIENT_CA=/c/ca.crt",
				"SIEM_INGEST_QUEUE_BYTES=65536", "SIEM_INGEST_TOTAL_QUEUE_BYTES=131072", "SIEM_INGEST_GATEWAY_ID=gw-1",
				"SIEM_INGEST_SYSLOG_TCP_ADDR=:5514", "SIEM_INGEST_SYSLOG_UDP_ADDR=:5515",
			},
			want: func(c *config.Config) {
				c.Ingest = config.Ingest{
					HTTPAddr: "localhost:9444", SyslogTLSAddr: ":6514", TLSCert: "/c/ingest.crt", TLSKey: "/c/ingest.key", ClientCA: "/c/ca.crt",
					QueueBytes: 65536, TotalQueueBytes: 131072, GatewayID: "gw-1", SyslogTCPAddr: ":5514", SyslogUDPAddr: ":5515",
				}
			},
		},
		{
			name: "env của ClickHouse và Event Sink",
			env: []string{
				"SIEM_CLICKHOUSE_ADDR=ch-1:9000, ch-2:9000", "SIEM_CLICKHOUSE_DATABASE=siem2",
				"SIEM_SINK_CLICKHOUSE_USER=u", "SIEM_SINK_CLICKHOUSE_PASSWORD=p",
				"SIEM_JOBS_CLICKHOUSE_USER=r", "SIEM_JOBS_CLICKHOUSE_PASSWORD=q",
			},
			want: func(c *config.Config) {
				c.ClickHouse = config.ClickHouse{Addr: []string{"ch-1:9000", "ch-2:9000"}, Database: "siem2"}
				c.Sink = config.Sink{ClickHouseUser: "u", ClickHousePassword: logging.Secret("p")}
				c.Jobs.ClickHouseUser, c.Jobs.ClickHousePassword = "r", logging.Secret("q")
			},
		},
		{
			name: "mục install từ env, accept_ids tách theo dấu phẩy",
			env: []string{
				"SIEM_INSTALL_ID=6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10", "SIEM_INSTALL_PROFILE=lab",
				"SIEM_INSTALL_DESIGN_EPS=5", "SIEM_INSTALL_DESIGN_LOG_BYTES=310",
				"SIEM_INSTALL_ACCEPT_IDS=0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516, 6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10",
			},
			want: func(c *config.Config) {
				c.Install = config.Install{
					ID: "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10", Profile: install.Lab, DesignEPS: 5, DesignLogBytes: 310,
					AcceptIDs: []string{"0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516", "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10"},
				}
				c.ShutdownDrainDelay = 8 * time.Second // mặc định của kiểu lab
			},
		},
		{
			name: "mục install từ tệp, accept_ids đặt rỗng ở env",
			yaml: "install:\n  id: 6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10\n  profile: single\n  design_eps: 100\n  design_log_bytes: 500\n" +
				"  accept_ids: [0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516]\n",
			env: []string{"SIEM_INSTALL_ACCEPT_IDS="},
			want: func(c *config.Config) {
				c.Install = config.Install{ID: "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10", Profile: install.Single, DesignEPS: 100, DesignLogBytes: 500}
			},
		},
		{
			name: "env của target api",
			env: []string{
				"SIEM_API_LISTEN_ADDR=[::1]:9086", "SIEM_API_TOKEN=t0ken",
				"SIEM_API_POSTGRES_DSN=postgres://siem_app:p@h/db", "SIEM_API_CLICKHOUSE_USER=s", "SIEM_API_CLICKHOUSE_PASSWORD=k",
			},
			want: func(c *config.Config) {
				c.API = config.API{
					ListenAddr: "[::1]:9086", Token: logging.Secret("t0ken"),
					PostgresDSN:    logging.Secret("postgres://siem_app:p@h/db"),
					ClickHouseUser: "s", ClickHousePassword: logging.Secret("k"),
				}
			},
		},
		{
			name: "mục archive từ tệp, khoá bí mật từ env",
			yaml: "archive:\n  endpoint: kho.test:9000\n  region: r\n  bucket: b\n  access_key: a\n  recipient: age1xyz\n  ca_file: /c/ca.crt\n  max_bytes: 9000000000\n  every: 2h\nrecovery:\n  verify_days: 3\n  verify_files: 500\n",
			env:  []string{"SIEM_ARCHIVE_SECRET_KEY=s", "SIEM_ARCHIVE_BUCKET=b2"},
			want: func(c *config.Config) {
				c.Archive = config.Archive{
					Endpoint: "kho.test:9000", Region: "r", Bucket: "b2", AccessKey: "a", SecretKey: "s", Recipient: "age1xyz", CAFile: "/c/ca.crt", MaxBytes: 9e9,
					Every: 2 * time.Hour,
				}
				c.Recovery = config.Recovery{VerifyDays: 3, VerifyFiles: 500}
			},
		},
		{
			name: "cả mục archive từ env",
			env: []string{
				"SIEM_ARCHIVE_ENDPOINT=kho.test", "SIEM_ARCHIVE_REGION=r", "SIEM_ARCHIVE_BUCKET=b", "SIEM_ARCHIVE_ACCESS_KEY=a",
				"SIEM_ARCHIVE_SECRET_KEY=s", "SIEM_ARCHIVE_RECIPIENT=age1xyz", "SIEM_ARCHIVE_CA_FILE=/c/ca.crt", "SIEM_ARCHIVE_MAX_BYTES=5",
			},
			want: func(c *config.Config) {
				c.Archive = config.Archive{
					Endpoint: "kho.test", Region: "r", Bucket: "b", AccessKey: "a", SecretKey: "s", Recipient: "age1xyz", CAFile: "/c/ca.crt", MaxBytes: 5,
				}
			},
		},
		{
			name: "ngoại lệ ra mạng nội bộ, từ env",
			env:  []string{"SIEM_EGRESS_ALLOW=192.168.1.20, 10.0.5.0/24"},
			want: func(c *config.Config) { c.Egress.Allow = []string{"192.168.1.20", "10.0.5.0/24"} },
		},
		{
			name: "sự kiện thử: địa chỉ từ tệp, token từ env",
			yaml: "probe:\n  url: https://127.0.0.1:8445/ingest\n  ca_file: /c/ca.crt\n",
			env:  []string{"SIEM_PROBE_TOKEN=t"},
			want: func(c *config.Config) {
				c.Probe = config.Probe{URL: "https://127.0.0.1:8445/ingest", CAFile: "/c/ca.crt", Token: "t"}
			},
		},
		{
			name: "có địa chỉ mà chưa có token: chưa bật, không phải lỗi",
			env:  []string{"SIEM_PROBE_URL=https://127.0.0.1:8445/ingest", "SIEM_PROBE_TOKEN="},
			want: func(c *config.Config) { c.Probe.URL = "https://127.0.0.1:8445/ingest" },
		},
		{
			name: "tên cố định của tiến trình từ tệp",
			yaml: "instance: may-1.lab_A\n",
			want: func(c *config.Config) { c.Instance = "may-1.lab_A" },
		},
		{
			name: "biến môi trường đè tên trong tệp",
			yaml: "instance: lab\n",
			env:  []string{"SIEM_INSTANCE=" + strings.Repeat("a", 64)},
			want: func(c *config.Config) { c.Instance = strings.Repeat("a", 64) },
		},
		{
			name: "thư mục luật của jobs",
			env:  []string{"SIEM_JOBS_RULES_DIR=/etc/siem/rules"},
			want: func(c *config.Config) { c.Jobs.RulesDir = "/etc/siem/rules" },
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

// TestLoad_DrainDelay: khoảng vẫn nhận việc khi tắt theo kiểu cài khi không khai, và số đã khai thắng ở mọi kiểu, kể cả số 0.
// Kiểu single phải là 0: không có bản nào khác để chuyển việc sang, nên chờ chỉ làm khởi động lại lâu thêm (LLD 15c mục 3.1).
func TestLoad_DrainDelay(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		env  []string
		yaml string
		want time.Duration
	}{
		{name: "chưa khai kiểu cài", want: 0},
		{name: "single", env: []string{"SIEM_INSTALL_PROFILE=single"}, want: 0},
		{name: "lab", env: []string{"SIEM_INSTALL_PROFILE=lab"}, want: 8 * time.Second},
		{name: "cluster", env: []string{"SIEM_INSTALL_PROFILE=cluster"}, want: 8 * time.Second},
		{name: "kiểu cài đọc từ tệp", yaml: "install:\n  profile: cluster\n", want: 8 * time.Second},
		{name: "lab tắt khoảng chờ", env: []string{"SIEM_INSTALL_PROFILE=lab", "SIEM_SHUTDOWN_DRAIN_DELAY=0s"}, want: 0},
		{name: "lab tắt khoảng chờ trong tệp", yaml: "install:\n  profile: lab\nshutdown_drain_delay: 0s\n", want: 0},
		{name: "single tự đặt", env: []string{"SIEM_INSTALL_PROFILE=single", "SIEM_SHUTDOWN_DRAIN_DELAY=3s"}, want: 3 * time.Second},
		{name: "vừa khít hạn tắt", env: []string{"SIEM_SHUTDOWN_DRAIN_DELAY=8s", "SIEM_SHUTDOWN_TIMEOUT=30s"}, want: 8 * time.Second},
		{name: "không chờ thì hạn tắt ngắn vẫn được", env: []string{"SIEM_INSTALL_PROFILE=single", "SIEM_SHUTDOWN_TIMEOUT=5s"}, want: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := ""
			if tt.yaml != "" {
				path = filepath.Join(t.TempDir(), "siem.yaml")
				if err := os.WriteFile(path, []byte(tt.yaml), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := config.Load(tt.env, path)
			if err != nil {
				t.Fatalf("Load() = %v", err)
			}
			if cfg.ShutdownDrainDelay != tt.want {
				t.Errorf("ShutdownDrainDelay = %v, muốn %v", cfg.ShutdownDrainDelay, tt.want)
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
		{name: "instance có dấu cách", env: []string{"SIEM_INSTANCE=may 1"}, wantKeys: []string{"instance"}},
		{name: "instance dài 65 ký tự", env: []string{"SIEM_INSTANCE=" + strings.Repeat("a", 65)}, wantKeys: []string{"instance"}},
		{name: "hạn tắt không dương", env: []string{"SIEM_SHUTDOWN_TIMEOUT=0s"}, wantKeys: []string{"shutdown_timeout"}},
		{name: "khoảng chờ khi tắt âm", env: []string{"SIEM_SHUTDOWN_DRAIN_DELAY=-1s"}, wantKeys: []string{"shutdown_drain_delay"}},
		{
			name:     "hạn tắt không chứa nổi khoảng chờ đã khai",
			env:      []string{"SIEM_SHUTDOWN_DRAIN_DELAY=8s", "SIEM_SHUTDOWN_TIMEOUT=29999ms"},
			wantKeys: []string{"shutdown_timeout", "shutdown_drain_delay"},
		},
		{
			name:     "hạn tắt không chứa nổi khoảng chờ mặc định của kiểu lab",
			env:      []string{"SIEM_INSTALL_PROFILE=lab", "SIEM_SHUTDOWN_TIMEOUT=20s"},
			wantKeys: []string{"shutdown_timeout", "shutdown_drain_delay", "lab and cluster"},
		},
		{name: "địa chỉ quản trị thiếu cổng", env: []string{"SIEM_ADMIN_ADDR=localhost"}, wantKeys: []string{"admin.addr"}},
		{name: "broker rỗng giữa danh sách", env: []string{"SIEM_KAFKA_BROKERS=a:1,,b:2"}, wantKeys: []string{"kafka.brokers"}},
		{
			name: "cấu hình ClickHouse sai",
			env: []string{
				"SIEM_CLICKHOUSE_ADDR=a:1,,b:2", "SIEM_CLICKHOUSE_DATABASE=", "SIEM_SINK_CLICKHOUSE_USER=",
				"SIEM_JOBS_CLICKHOUSE_USER=",
			},
			wantKeys: []string{"clickhouse.addr", "clickhouse.database", "sink.clickhouse_user", "jobs.clickhouse_user"},
		},
		{
			name:     "cấu hình Ingest sai",
			env:      []string{"SIEM_INGEST_SYSLOG_TLS_ADDR=6514", "SIEM_INGEST_QUEUE_BYTES=-1"},
			wantKeys: []string{"ingest.syslog_tls_addr", "ingest.queue_bytes"},
		},
		{
			name:     "trần chung dưới hai lần trần nguồn, một nguồn lấp đầy được",
			env:      []string{"SIEM_INGEST_QUEUE_BYTES=1048576", "SIEM_INGEST_TOTAL_QUEUE_BYTES=2097151"},
			wantKeys: []string{"ingest.total_queue_bytes"},
		},
		{name: "trần chung âm", env: []string{"SIEM_INGEST_TOTAL_QUEUE_BYTES=-1"}, wantKeys: []string{"ingest.total_queue_bytes"}},
		{name: "cửa syslog TCP thường sai dạng", env: []string{"SIEM_INGEST_SYSLOG_TCP_ADDR=5514"}, wantKeys: []string{"ingest.syslog_tcp_addr"}},
		{name: "cửa syslog UDP sai dạng", env: []string{"SIEM_INGEST_SYSLOG_UDP_ADDR=5514"}, wantKeys: []string{"ingest.syslog_udp_addr"}},
		{name: "HTTP nghe mọi địa chỉ khi chưa có TLS", env: []string{"SIEM_INGEST_HTTP_ADDR=0.0.0.0:8444"}, wantKeys: []string{"ingest.http_addr"}},
		{name: "HTTP để trống địa chỉ", env: []string{"SIEM_INGEST_HTTP_ADDR=:8444"}, wantKeys: []string{"ingest.http_addr"}},
		{name: "HTTP nghe địa chỉ mạng nội bộ", env: []string{"SIEM_INGEST_HTTP_ADDR=10.0.0.5:8444"}, wantKeys: []string{"ingest.http_addr"}},
		{name: "HTTP khai bằng tên máy", env: []string{"SIEM_INGEST_HTTP_ADDR=siem.local:8444"}, wantKeys: []string{"ingest.http_addr"}},
		{name: "có chứng chỉ mà thiếu khoá", env: []string{"SIEM_INGEST_TLS_CERT=/c/ingest.crt"}, wantKeys: []string{"ingest.tls_key"}},
		{name: "có khoá mà thiếu chứng chỉ", env: []string{"SIEM_INGEST_TLS_KEY=/c/ingest.key"}, wantKeys: []string{"ingest.tls_cert"}},
		{name: "client_ca không có chứng chỉ", env: []string{"SIEM_INGEST_CLIENT_CA=/c/ca.crt"}, wantKeys: []string{"ingest.client_ca"}},
		{name: "tiền tố topic có ký tự Kafka không nhận", env: []string{"SIEM_KAFKA_TOPIC_PREFIX=a/b"}, wantKeys: []string{"kafka.topic_prefix"}},
		{name: "tiền tố topic dài 65 ký tự", env: []string{"SIEM_KAFKA_TOPIC_PREFIX=" + strings.Repeat("a", 65)}, wantKeys: []string{"kafka.topic_prefix"}},
		{
			name: "mục install sai dạng",
			env: []string{
				"SIEM_INSTALL_ID=00000000-0000-0000-0000-000000000000", "SIEM_INSTALL_PROFILE=prod",
				"SIEM_INSTALL_DESIGN_EPS=-1", "SIEM_INSTALL_DESIGN_LOG_BYTES=-5", "SIEM_INSTALL_ACCEPT_IDS=abc",
			},
			wantKeys: []string{"install.id", "install.profile", "install.design_eps", "install.design_log_bytes", "install.accept_ids"},
		},
		{name: "mã bản cài không phải UUID", env: []string{"SIEM_INSTALL_ID=acme"}, wantKeys: []string{"install.id"}},
		{name: "tải thiết kế không phải số", env: []string{"SIEM_INSTALL_DESIGN_EPS=nhiều"}, wantKeys: []string{"design_eps"}},
		{name: "cổng REST thiếu cổng", env: []string{"SIEM_API_LISTEN_ADDR=localhost"}, wantKeys: []string{"api.listen_addr"}},
		{name: "REST nghe mọi địa chỉ khi chưa có TLS", env: []string{"SIEM_API_LISTEN_ADDR=:8086"}, wantKeys: []string{"api.listen_addr"}},
		{name: "REST nghe địa chỉ mạng", env: []string{"SIEM_API_LISTEN_ADDR=10.0.0.5:8086"}, wantKeys: []string{"api.listen_addr"}},
		{name: "địa chỉ kho đối tượng có scheme", env: []string{"SIEM_ARCHIVE_ENDPOINT=https://kho.test"}, wantKeys: []string{"archive.endpoint"}},
		{name: "địa chỉ kho đối tượng có đường dẫn", env: []string{"SIEM_ARCHIVE_ENDPOINT=kho.test/s3"}, wantKeys: []string{"archive.endpoint"}},
		{name: "khoá bản cài sai dạng", env: []string{"SIEM_INSTALL_KEY=ngan"}, wantKeys: []string{"install.key"}},
		{name: "tin cả một dải ở ingest", env: []string{"SIEM_INGEST_TRUSTED_PROXIES=172.31.86.11,172.31.86.0/24"}, wantKeys: []string{"ingest.trusted_proxies"}},
		{name: "tin một tên máy ở api", env: []string{"SIEM_API_TRUSTED_PROXIES=lb-1"}, wantKeys: []string{"api.trusted_proxies"}},
		{name: "mở cả mạng nội bộ", env: []string{"SIEM_EGRESS_ALLOW=10.0.0.0/8"}, wantKeys: []string{"egress.allow"}},
		{name: "token sự kiện thử mà không có địa chỉ", env: []string{"SIEM_PROBE_TOKEN=t"}, wantKeys: []string{"probe.url"}},
		{name: "trần âm", env: []string{"SIEM_ARCHIVE_MAX_BYTES=-1", "SIEM_RECOVERY_MAX_BYTES=-1"}, wantKeys: []string{"archive.max_bytes", "recovery.max_bytes"}},
		{name: "xuất quá dày", env: []string{"SIEM_ARCHIVE_EVERY=1m"}, wantKeys: []string{"archive.every"}},
		{name: "xuất quá thưa", env: []string{"SIEM_ARCHIVE_EVERY=13h"}, wantKeys: []string{"archive.every"}},
		{name: "khôi phục thử với số vô lý", env: []string{"SIEM_RECOVERY_VERIFY_DAYS=32", "SIEM_RECOVERY_VERIFY_FILES=-1"}, wantKeys: []string{"recovery.verify_days", "recovery.verify_files"}},
		{name: "khoá công khai sai dạng", env: []string{"SIEM_ARCHIVE_RECIPIENT=ssh-ed25519 AAAA"}, wantKeys: []string{"archive.recipient"}},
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

// TestLoad_UnknownKeyRejected bảo vệ lời hứa "gõ sai một khoá trong tệp cấu hình thì chương trình
// không chạy" (LLD 03 mục 3.1). Trước đó khoá lạ bị bỏ qua im lặng: người vận hành gõ tls_crt là
// mất TLS mà không biết, còn tệp giữ tên cũ ingest.listen_addr thì cổng quay về mặc định.
func TestLoad_UnknownKeyRejected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want []string // mọi khoá phải được nêu trong một lỗi
	}{
		{name: "khoá bịa ở gốc", yaml: "khong_co_khoa_nay: 1\n", want: []string{`"khong_co_khoa_nay"`}},
		{name: "khoá bịa trong một mục", yaml: "admin:\n  addr: :9464\n  prot: 1\n", want: []string{`"admin.prot"`}},
		{name: "khoá tên cũ", yaml: "ingest:\n  listen_addr: :6514\n", want: []string{`"ingest.listen_addr"`}},
		{name: "khoá gõ sai", yaml: "ingest:\n  tls_crt: /c/ingest.crt\n", want: []string{`"ingest.tls_crt"`}},
		// Khoá đã bỏ ở ticket 05: tệp cũ phải được báo, không được lặng lẽ bỏ qua.
		{name: "khoá đã bỏ", yaml: "normalizer:\n  registry_file: /c/registry.yaml\n", want: []string{`"normalizer"`}},
		{name: "mục alertcase đã đổi thành api", yaml: "alertcase:\n  listen_addr: :1\n", want: []string{`"alertcase"`}},
		{name: "tệp nguồn đã bỏ của ingest", yaml: "ingest:\n  registry_file: /c/registry.yaml\n", want: []string{`"ingest.registry_file"`}},
		{
			// Khoá có giá trị mặc định mà viết hoa khác đi: tên đúng đã nằm trong cấu hình nên giá
			// trị của người vận hành sẽ bị bỏ, nên cũng phải báo.
			name: "khoá có mặc định viết hoa khác đi",
			yaml: "Admin:\n  addr: :1\n",
			want: []string{`"Admin"`},
		},
		{
			name: "nhiều khoá lạ và một trường sai, nêu hết một lượt",
			yaml: "zzz: 1\ningest:\n  tls_crt: x\nlog:\n  level: loud\n",
			want: []string{`"ingest.tls_crt"`, `"zzz"`, "log.level"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := config.Load(nil, writeYAML(t, tt.yaml))
			if err == nil {
				t.Fatalf("Load(%q) = nil, muốn lỗi nêu %v", tt.yaml, tt.want)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Load(%q) = %q, muốn nêu %s", tt.yaml, err, w)
				}
			}
		})
	}
}

// TestUnknownEnv: biến SIEM_* không chương trình nào đọc được nêu tên để cảnh báo, nhưng không làm
// Load lỗi, vì Kubernetes tự đặt biến kiểu SIEM_API_SERVICE_HOST. Biến chỉ siemctl đọc không bị
// kể: người chạy lab export chúng trong cùng shell với siem-go.
func TestUnknownEnv(t *testing.T) {
	t.Parallel()
	env := []string{
		"HOME=/root",
		"SIEM_ADMIN_ADDR=:9464",
		"SIEM_CLICKHOUSE_ADMIN_USER=u",
		"SIEM_CLICKHOUSE_ADMIN_PASSWORD=p",
		"SIEM_POSTGRES_ADMIN_DSN=postgres://u:p@h/db",
		"SIEM_PASSWORD_SIEM_WRITER=p",
		"SIEM_INGEST_LISTEN_ADDR=:6514", // tên cũ của ingest.syslog_tls_addr
		"SIEM_API_SERVICE_HOST=10.0.0.1",
		"SIEM_ADMIN_ADR=gia-tri-bi-mat",
		"SIEM_ADMIN_ADR=lặp lại",
		"SIEM_KHONG_CO_DAU_BANG",
	}
	want := []string{"SIEM_ADMIN_ADR", "SIEM_API_SERVICE_HOST", "SIEM_INGEST_LISTEN_ADDR"}
	if diff := cmp.Diff(want, config.UnknownEnv(env)); diff != "" {
		t.Errorf("UnknownEnv (-muốn +nhận):\n%s", diff)
	}
	if _, err := config.Load(env, ""); err != nil {
		t.Errorf("Load với biến lạ = %v, muốn nil", err)
	}
}

// TestMissingInstall: mọi mục còn thiếu được nêu trong một lỗi; siemctl không đòi mã bản cài.
func TestMissingInstall(t *testing.T) {
	t.Parallel()
	full := config.Install{ID: "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10", Profile: install.Lab, DesignEPS: 5, DesignLogBytes: 310}
	tests := []struct {
		name   string
		in     config.Install
		needID bool
		want   []string // rỗng là đủ
	}{
		{name: "đủ", in: full, needID: true},
		{name: "siemctl lần đầu chưa có mã", in: config.Install{Profile: install.Lab, DesignEPS: 1, DesignLogBytes: 1}},
		{
			name: "trống cả mục", needID: true,
			want: []string{"install.id", "install.profile", "install.design_eps", "install.design_log_bytes"},
		},
		{name: "chỉ thiếu mã", in: config.Install{Profile: install.Lab, DesignEPS: 1, DesignLogBytes: 1}, needID: true, want: []string{"SIEM_INSTALL_ID"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := config.Config{Install: tt.in}.MissingInstall(tt.needID)
			if len(tt.want) == 0 {
				if err != nil {
					t.Errorf("MissingInstall = %v, muốn nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("MissingInstall = nil, muốn lỗi")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("MissingInstall = %q, muốn nêu %s", err, w)
				}
			}
		})
	}
}

// TestArchive_Enabled: chưa khai gì là "chưa bật"; khai dở là lỗi nêu mọi khoá còn thiếu, kể cả khi chỉ có khoá bí
// mật còn sót trong môi trường. ca_file không bắt buộc.
func TestArchive_Enabled(t *testing.T) {
	t.Parallel()
	full := config.Archive{Endpoint: "e", Region: "r", Bucket: "b", AccessKey: "a", SecretKey: "s", Recipient: "age1x"}
	required := []string{
		"archive.endpoint (SIEM_ARCHIVE_ENDPOINT)", "archive.region (SIEM_ARCHIVE_REGION)", "archive.bucket (SIEM_ARCHIVE_BUCKET)",
		"archive.access_key (SIEM_ARCHIVE_ACCESS_KEY)", "archive.secret_key (SIEM_ARCHIVE_SECRET_KEY)", "archive.recipient (SIEM_ARCHIVE_RECIPIENT)",
	}
	tests := []struct {
		name    string
		in      config.Archive
		on      bool
		missing []string
	}{
		{name: "chưa khai gì"},
		{name: "đủ", in: full, on: true},
		{name: "chỉ có ca_file", in: config.Archive{CAFile: "/c/ca.crt"}, missing: required},
		{name: "chỉ có khoá bí mật", in: config.Archive{SecretKey: "s"}, missing: slices.Delete(slices.Clone(required), 4, 5)},
	}
	for i, change := range []func(*config.Archive){
		func(a *config.Archive) { a.Endpoint = "" }, func(a *config.Archive) { a.Region = "" }, func(a *config.Archive) { a.Bucket = "" },
		func(a *config.Archive) { a.AccessKey = "" }, func(a *config.Archive) { a.SecretKey = "" }, func(a *config.Archive) { a.Recipient = "" },
	} {
		one := full
		change(&one)
		tests = append(tests, struct {
			name    string
			in      config.Archive
			on      bool
			missing []string
		}{name: "thiếu " + required[i], in: one, missing: required[i : i+1]})
	}
	for _, tt := range tests {
		on, err := tt.in.Enabled()
		if on != tt.on || (err == nil) != (len(tt.missing) == 0) {
			t.Errorf("%s: Enabled = %v, %v; muốn %v, thiếu %q", tt.name, on, err, tt.on, tt.missing)
			continue
		}
		for _, key := range required {
			if err != nil && strings.Contains(err.Error(), key) != slices.Contains(tt.missing, key) {
				t.Errorf("%s: lỗi %q, muốn nêu đúng %q", tt.name, err, tt.missing)
			}
		}
	}
}

// TestArchive_ErrorsHideValues_T11: hai chỗ hay bị dán nhầm bí mật là địa chỉ (cả URL có mật khẩu) và khoá công khai
// (dán khoá riêng). Load từ chối cả hai mà không chép lại giá trị, và một lệnh log cả cấu hình cũng không in khoá.
func TestArchive_ErrorsHideValues_T11(t *testing.T) {
	t.Parallel()
	for _, env := range []string{
		"SIEM_ARCHIVE_ENDPOINT=https://ai:BI-MAT@kho.test", "SIEM_ARCHIVE_ENDPOINT=ai:BI-MAT@kho.test",
		"SIEM_ARCHIVE_RECIPIENT=AGE-SECRET-KEY-1BI-MAT", "SIEM_ARCHIVE_RECIPIENT=BI-MAT",
	} {
		_, err := config.Load([]string{env}, "")
		if err == nil || strings.Contains(err.Error(), "BI-MAT") {
			t.Errorf("Load(%s) = %v, muốn lỗi không chép lại giá trị", env, err)
		}
	}
	c, err := config.Load([]string{"SIEM_ARCHIVE_ACCESS_KEY=BI-MAT", "SIEM_ARCHIVE_SECRET_KEY=BI-MAT"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("starting", logging.KeyConfig, c)
	if strings.Contains(logged.String()+fmt.Sprintf("%+v", c), "BI-MAT") {
		t.Errorf("cấu hình in ra khoá: %s", logged.String())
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

// Cửa HTTP chưa có TLS nên chỉ nhận địa chỉ tới được từ chính máy (T-21).
func TestLoad_HTTPLoopbackOnly_T21(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{"127.0.0.1:8444", "127.8.0.1:0", "[::1]:8444", "localhost:8444"} {
		t.Run(addr, func(t *testing.T) {
			t.Parallel()
			if _, err := config.Load([]string{"SIEM_INGEST_HTTP_ADDR=" + addr}, ""); err != nil {
				t.Errorf("Load: %v", err)
			}
		})
	}
}

// Khai chứng chỉ thì cổng HTTP chạy TLS, nên nghe được địa chỉ nào cũng được: trong container nó
// phải nghe ":8444" (T-21).
func TestLoad_HTTPWithTLSAnyAddress_T21(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{":8444", "0.0.0.0:8444", "10.0.0.5:8444", "siem.local:8444"} {
		t.Run(addr, func(t *testing.T) {
			t.Parallel()
			env := []string{"SIEM_INGEST_HTTP_ADDR=" + addr, "SIEM_INGEST_TLS_CERT=/c/ingest.crt", "SIEM_INGEST_TLS_KEY=/c/ingest.key"}
			if _, err := config.Load(env, ""); err != nil {
				t.Errorf("Load: %v", err)
			}
		})
	}
}

// TestListen_NonLoopbackNeedsTLS_T21 giữ cửa của REST và trang web: chưa khai chứng chỉ thì api chỉ được nghe
// loopback, nên mật khẩu, cookie phiên và khoá API không bao giờ đi trên mạng ở dạng rõ. Khai đủ cặp chứng chỉ thì
// nghe địa chỉ nào cũng được. Seam là config.Load: cấu hình sai thì tiến trình thoát trước khi mở cổng nào.
func TestListen_NonLoopbackNeedsTLS_T21(t *testing.T) {
	t.Parallel()
	pair := []string{"SIEM_API_TLS_CERT=/c/ingest.crt", "SIEM_API_TLS_KEY=/c/ingest.key"}
	for _, tt := range []struct {
		name    string
		addr    string
		env     []string
		wantErr string // rỗng: cấu hình hợp lệ
	}{
		{name: "loopback không cần chứng chỉ", addr: "127.0.0.1:8086"},
		{name: "IPv6 loopback không cần chứng chỉ", addr: "[::1]:8086"},
		{name: "mọi địa chỉ, không chứng chỉ", addr: ":8086", wantErr: "api.listen_addr"},
		{name: "mọi địa chỉ IPv4, không chứng chỉ", addr: "0.0.0.0:8086", wantErr: "api.listen_addr"},
		{name: "địa chỉ trong nhà, không chứng chỉ", addr: "192.168.1.10:8086", wantErr: "api.listen_addr"},
		{name: "tên máy, không chứng chỉ", addr: "may-siem:8086", wantErr: "api.listen_addr"},
		{name: "mọi địa chỉ, có chứng chỉ", addr: ":8086", env: pair},
		{name: "địa chỉ trong nhà, có chứng chỉ", addr: "192.168.1.10:8086", env: pair},
		{name: "chỉ có chứng chỉ, thiếu khoá", addr: ":8086", env: pair[:1], wantErr: "api.tls_key"},
		{name: "chỉ có khoá, thiếu chứng chỉ", addr: ":8086", env: pair[1:], wantErr: "api.tls_cert"},
		// Khai dở là lỗi cả khi nghe loopback: người vận hành tưởng đã bật TLS mà cổng vẫn chạy HTTP.
		{name: "loopback mà khai dở", addr: "127.0.0.1:8086", env: pair[:1], wantErr: "api.tls_key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := config.Load(append([]string{"SIEM_API_LISTEN_ADDR=" + tt.addr}, tt.env...), "")
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Load: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("Load = %v, muốn lỗi nêu %q", err, tt.wantErr)
			}
		})
	}
}

// TestLoad_TrustedProxies kiểm ba cách khai của trusted_proxies: không khai và biến rỗng đều là không tin ai (kiểu một máy
// giữ hành vi cũ), danh sách ngăn bởi dấu phẩy thì tách từng địa chỉ, và hai khoá không lẫn vào nhau.
func TestLoad_TrustedProxies(t *testing.T) {
	tests := []struct {
		name            string
		env             []string
		wantIn, wantAPI []string
	}{
		{name: "không khai"},
		{name: "biến rỗng", env: []string{"SIEM_INGEST_TRUSTED_PROXIES=", "SIEM_API_TRUSTED_PROXIES="}},
		{name: "chỉ ingest", env: []string{"SIEM_INGEST_TRUSTED_PROXIES=172.31.86.11, 172.31.86.12/32"}, wantIn: []string{"172.31.86.11", "172.31.86.12/32"}},
		{name: "chỉ api", env: []string{"SIEM_API_TRUSTED_PROXIES=172.31.86.11"}, wantAPI: []string{"172.31.86.11"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := config.Load(tt.env, "")
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !slices.Equal(c.Ingest.TrustedProxies, tt.wantIn) {
				t.Errorf("Ingest.TrustedProxies = %q, want %q", c.Ingest.TrustedProxies, tt.wantIn)
			}
			if !slices.Equal(c.API.TrustedProxies, tt.wantAPI) {
				t.Errorf("API.TrustedProxies = %q, want %q", c.API.TrustedProxies, tt.wantAPI)
			}
		})
	}
}
