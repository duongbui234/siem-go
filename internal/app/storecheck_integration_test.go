//go:build integration

package app_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// TestStart_WrongDataVolume (ca nano 5): cấu hình và PostgreSQL mang mã bản cài này, còn kho sự kiện thì là kho khác
// (bản cài khác), kho chưa ghi mã (ổ mới đã tạo bảng) hay kho mất bảng. event-sink, jobs và api đều phải dừng và
// nói mã nào đang được mong, thay vì chạy trên kho rỗng rồi báo khoẻ.
//
// Ổ dữ liệu trống hẳn thì không có cả tài khoản, nên tiến trình chỉ chờ (TD-74); bài không thử được điều đó trên kho
// dùng chung của lab.
func TestStart_WrongDataVolume(t *testing.T) {
	t.Parallel()
	const other = "7a1e4c52-3b9d-4f6a-9c0e-5d2b8f1a6e34"
	for _, tt := range []struct {
		name   string
		damage []string // chạy trên kho đã migrate, %s là tên database
		want   []string
	}{
		{name: "kho của bản cài khác", damage: []string{
			"TRUNCATE TABLE %s.install",
			"INSERT INTO %s.install SETTINGS deduplicate_insert = 'disable' SELECT toUUID('" + other + "')",
		}, want: []string{"belongs to install", other}},
		{
			name: "kho chưa ghi mã", damage: []string{"TRUNCATE TABLE %s.install"},
			want: []string{"holds no install id", "wrong volume or database"},
		},
		{
			name: "kho mất bảng", damage: []string{"DROP TABLE %s.install SYNC"},
			// event-sink hỏi qua system.tables nên nói "chưa có mã"; api và jobs hỏi thẳng bảng nên nói "không có bảng".
			want: []string{"install", "wrong volume or database"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := chtest.Database(t)
			for _, sql := range tt.damage {
				testkit.ClickHouseExec(t, strings.ReplaceAll(sql, "%s", store))
			}
			db := testkit.MigratedPostgres(t)
			identity := testkit.InstallPostgres(t, db)
			names := kafkax.NewNames(testkit.Name(t, "volume") + "-")
			createTopics(t, identity.Profile, names, nil, names.EventsNorm, names.EventsNormDLQ, names.Alert)
			common := []string{
				"SIEM_INSTALL_ID=" + identity.ID.String(),
				"SIEM_INSTALL_PROFILE=" + string(identity.Profile),
				"SIEM_INSTALL_DESIGN_EPS=5",
				"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
				"SIEM_INSTALL_KEY=" + installKey,
				"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
				"SIEM_KAFKA_TOPIC_PREFIX=" + strings.TrimSuffix(names.IngestRaw, "ingest.raw"),
				"SIEM_CLICKHOUSE_ADDR=" + strings.Join(testkit.ClickHouseAddr(), ","),
				"SIEM_CLICKHOUSE_DATABASE=" + store,
			}
			for target, env := range map[string][]string{
				"event-sink": {"SIEM_SINK_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal()},
				"jobs": {
					"SIEM_JOBS_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
					"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
					"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD=" + chtest.Password.Reveal(),
					"SIEM_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal(),
				},
				"api": {
					"SIEM_API_CLICKHOUSE_PASSWORD=" + chtest.Password.Reveal(),
					"SIEM_API_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, db, "siem_api", testkit.PostgresServicePassword).Reveal(),
					"SIEM_API_LISTEN_ADDR=127.0.0.1:0",
				},
			} {
				// Lần lượt, không song song: ba target dùng chung topic và database của ca này.
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				l := newPipeListener()
				err := app.Run(ctx, []string{"-target=" + target}, append(env, common...), &logBuffer{},
					app.WithListen(func(string) (net.Listener, error) { return l, nil }))
				timedOut := ctx.Err() != nil
				cancel()
				_ = l.Close()
				if timedOut {
					t.Errorf("-target=%s vẫn chạy trên kho sai sau một phút (Run = %v)", target, err)
					continue
				}
				if app.ExitCode(err) != 1 {
					t.Errorf("-target=%s: Run = %v (mã %d), muốn lỗi mã 1", target, err, app.ExitCode(err))
					continue
				}
				for _, want := range append(tt.want, identity.ID.String()) {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("-target=%s: lỗi %q thiếu %q", target, err, want)
					}
				}
			}
		})
	}
}
