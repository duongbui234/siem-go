package sink_test

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/mini-siem/internal/platform/kafkax"
	"github.com/duongbui234/mini-siem/internal/sink"
	"github.com/duongbui234/mini-siem/internal/storage/chquery"
)

// Seam: sink.New. Thiếu cấu hình thì tiến trình dừng lúc khởi động với lỗi nêu đúng thứ thiếu.
func TestNew_RejectsMissingConfig(t *testing.T) {
	t.Parallel()
	valid := sink.Config{
		Kafka:      kafkax.Config{Brokers: []string{"127.0.0.1:1"}},
		ClickHouse: chquery.Config{Addr: []string{"127.0.0.1:1"}, Database: "siem", Username: "siem_sink"},
		InstanceID: "sink-1",
	}
	tests := []struct {
		name  string
		spoil func(*sink.Config)
		want  error
	}{
		{"thiếu instance ID", func(c *sink.Config) { c.InstanceID = "" }, sink.ErrNoInstanceID},
		{"thiếu địa chỉ ClickHouse", func(c *sink.Config) { c.ClickHouse.Addr = nil }, chquery.ErrNoAddr},
		{"thiếu broker Kafka", func(c *sink.Config) { c.Kafka.Brokers = nil }, kafkax.ErrNoBrokers},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := valid
			tt.spoil(&cfg)
			if _, err := sink.New(cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry()); !errors.Is(err, tt.want) {
				t.Errorf("New() = %v, muốn %v", err, tt.want)
			}
		})
	}
	// Kafka và ClickHouse không trả lời thì New vẫn được: target tự thử lại trong Run.
	svc, err := sink.New(valid, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New() khi hạ tầng đang dừng = %v, muốn nil", err)
	}
	if err := svc.Close(t.Context()); err != nil {
		t.Errorf("Close() = %v", err)
	}
}
