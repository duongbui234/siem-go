// Package config đọc cấu hình chung của tiến trình mini-siem một lần lúc khởi động
// và kiểm hợp lệ trước khi mở bất kỳ cổng nào (quy-tac-code mục 6, LLD 06-12 mục 4.1).
//
// Thứ tự nguồn: mặc định, rồi tệp YAML (nếu có), rồi biến môi trường SIEM_* đè lên,
// để triển khai đổi một giá trị mà không phải sửa tệp.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
)

// Config là cấu hình chung. Mỗi target thêm phần của nó dưới khoá riêng ở ticket của nó.
type Config struct {
	// Admin là cổng quản trị (/healthz, /readyz, /metrics).
	Admin Admin `koanf:"admin"`
	// Log điều khiển mức log.
	Log Log `koanf:"log"`
	// ShutdownTimeout là hạn tắt êm sau SIGTERM, mặc định 30 s. Phải nhỏ hơn hạn chờ của
	// nền tảng chạy; ≤ 0 là lỗi vì target sẽ không kịp làm xong việc dở.
	ShutdownTimeout time.Duration `koanf:"shutdown_timeout"`
	// Kafka là địa chỉ cụm Kafka; chỉ bắt buộc với target dùng Kafka (kiểm ở New của target).
	Kafka Kafka `koanf:"kafka"`
	// Postgres là kết nối PostgreSQL; chỉ bắt buộc với target dùng PostgreSQL.
	Postgres Postgres `koanf:"postgres"`
	// Normalizer là phần riêng của target normalizer.
	Normalizer Normalizer `koanf:"normalizer"`
}

// Normalizer cấu hình target normalizer (LLD 06-5 mục 2).
type Normalizer struct {
	// RegistryFile là đường dẫn tệp YAML Registry Phase 1 (06-4 mục 5.1, TD-01), cùng tệp với
	// Ingest Gateway. Không có mặc định; trống thì target normalizer báo lỗi ở New. Tệp sai
	// (YAML hỏng, gói lưu trữ hay múi giờ không hợp lệ) thì target không khởi động.
	RegistryFile string `koanf:"registry_file"`
}

// Admin cấu hình cổng quản trị.
type Admin struct {
	// Addr là host:port của cổng quản trị, mặc định 127.0.0.1:9464 (plan.md mục 7);
	// trong Compose đặt ":9464". Cổng bận thì tiến trình không khởi động.
	Addr string `koanf:"addr"`
}

// Log cấu hình log.
type Log struct {
	// Level là debug, info, warn hoặc error (không phân biệt hoa thường); mặc định info.
	// Giá trị khác thì tiến trình không khởi động (mã 2). debug có thể ghi nhiều, chỉ bật
	// khi điều tra; không mức nào ghi nội dung log của tenant (T-17).
	Level string `koanf:"level"`
}

// Kafka cấu hình client Kafka.
type Kafka struct {
	// Brokers là danh sách host:port; trong biến môi trường ngăn bởi dấu phẩy, khoảng trắng
	// quanh mỗi phần tử bị bỏ. Không có mặc định. Phần tử rỗng là lỗi khởi động; trống cả
	// danh sách thì target cần Kafka báo lỗi ở New; sai địa chỉ thì target không sẵn sàng.
	Brokers []string `koanf:"brokers"`
}

// Postgres cấu hình kết nối PostgreSQL.
type Postgres struct {
	// DSN là chuỗi kết nối dạng URL postgres://; kiểu Secret để tóm tắt cấu hình trong log
	// không lộ mật khẩu. Không có mặc định. Trống thì target cần PostgreSQL báo lỗi ở New;
	// sai thì pgdb.Open trả lỗi sau tối đa 5 s và target không khởi động.
	DSN logging.Secret `koanf:"dsn"`
}

// envKeys ánh xạ biến môi trường sang khoá cấu hình. Bảng tường minh thay vì suy từ dấu "_",
// vì "shutdown_timeout" và "admin.addr" không phân biệt được bằng quy tắc thay ký tự.
var envKeys = map[string]string{
	"SIEM_ADMIN_ADDR":       "admin.addr",
	"SIEM_LOG_LEVEL":        "log.level",
	"SIEM_SHUTDOWN_TIMEOUT": "shutdown_timeout",
	"SIEM_KAFKA_BROKERS":    "kafka.brokers",
	"SIEM_POSTGRES_DSN":     "postgres.dsn",

	"SIEM_NORMALIZER_REGISTRY_FILE": "normalizer.registry_file",
}

var defaults = map[string]any{
	"admin.addr":       "127.0.0.1:9464",
	"log.level":        "info",
	"shutdown_timeout": "30s",
}

// Load đọc cấu hình từ mặc định, tệp YAML path (bỏ qua khi rỗng) và env dạng "KEY=value",
// rồi kiểm hợp lệ. Lỗi liệt kê mọi trường sai một lần, để người vận hành sửa một lượt.
func Load(env []string, path string) (Config, error) {
	k := koanf.New(".")
	if err := k.Load(confmap.Provider(defaults, "."), nil); err != nil {
		return Config{}, fmt.Errorf("load defaults: %w", err)
	}
	if path != "" {
		if err := k.Load(file.Provider(path), yaml.Parser()); err != nil {
			return Config{}, fmt.Errorf("load config file %s: %w", path, err)
		}
	}
	fromEnv := map[string]any{}
	for _, kv := range env {
		name, value, ok := strings.Cut(kv, "=")
		key, known := envKeys[name]
		if !ok || !known {
			continue
		}
		fromEnv[key] = value
		if key == "kafka.brokers" {
			// koanf không tự tách chuỗi thành []string: không tách thì cả "a:9092,b:9092"
			// thành một broker (code-review ticket 02 bắt được).
			brokers := strings.Split(value, ",")
			for i := range brokers {
				brokers[i] = strings.TrimSpace(brokers[i])
			}
			fromEnv[key] = brokers
		}
	}
	if err := k.Load(confmap.Provider(fromEnv, "."), nil); err != nil {
		return Config{}, fmt.Errorf("load environment: %w", err)
	}

	var c Config
	if err := k.UnmarshalWithConf("", &c, koanf.UnmarshalConf{Tag: "koanf"}); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	return c, c.validate()
}

// LogLevel trả mức slog của Log.Level; chỉ gọi sau khi Load đã kiểm hợp lệ.
func (c Config) LogLevel() slog.Level {
	var l slog.Level
	_ = l.UnmarshalText([]byte(c.Log.Level)) // đã kiểm ở validate
	return l
}

func (c Config) validate() error {
	var errs []error
	var l slog.Level
	if err := l.UnmarshalText([]byte(c.Log.Level)); err != nil {
		errs = append(errs, fmt.Errorf("log.level %q: want debug, info, warn or error", c.Log.Level))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, fmt.Errorf("shutdown_timeout %s: must be positive", c.ShutdownTimeout))
	}
	if _, _, err := net.SplitHostPort(c.Admin.Addr); err != nil {
		errs = append(errs, fmt.Errorf("admin.addr %q: want host:port", c.Admin.Addr))
	}
	if slices.Contains(c.Kafka.Brokers, "") {
		errs = append(errs, errors.New("kafka.brokers: empty entry"))
	}
	return errors.Join(errs...)
}
