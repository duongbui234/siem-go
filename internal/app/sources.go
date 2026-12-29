package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/retention"
	"github.com/duongbui234/siem-go/internal/snapshot"
	"github.com/duongbui234/siem-go/internal/source"
)

// Bản chụp nguồn của tiến trình và cầu nối từ nó tới target (LLD 03 mục 3.4). app là gói duy nhất biết
// cả source, snapshot lẫn các target, nên phần đổi kiểu giữa chúng nằm ở đây, không ở target nào.

const (
	// snapshotProbe là tên phần bản chụp trong /readyz.
	snapshotProbe = "snapshot"
	// readyPoll là nhịp đưa trạng thái của bản chụp lên /readyz. Đọc hai biến atomic, nên rẻ.
	readyPoll = 500 * time.Millisecond
	// closeGrace là lâu nhất chờ pool đóng. Một kết nối đang chết dở vì PostgreSQL treo có thể giữ
	// pgxpool.Close tới 15 giây, mà tiến trình sắp thoát thì hệ điều hành đóng kết nối thay.
	closeGrace = time.Second
	// defaultRetentionDays dùng khi bảng không khai lớp thời hạn đó.
	defaultRetentionDays = 90
)

// sourceSnapshot là bản chụp nguồn của một tiến trình cùng pool nó đọc qua, và tệp chặn khẩn của máy.
type sourceSnapshot struct {
	holder  *snapshot.Holder[source.Table]
	blocked *source.Blocklist
	pool    *pgxpool.Pool
}

// openSourceSnapshot dựng bản chụp nguồn, đọc ngay tệp bản chụp và tệp chặn khẩn trên đĩa nếu có. Không kết nối PostgreSQL:
// PostgreSQL chết lúc khởi động không được làm tiến trình thoát. Thiếu state_dir hay postgres.dsn, hay
// DSN hỏng, là *UsageError. dial thay cách nối tới PostgreSQL (nil: mặc định), chỉ test đặt. Người gọi
// gọi close khi xong.
func openSourceSnapshot(ctx context.Context, cfg config.Config, dial func(ctx context.Context, network, addr string) (net.Conn, error),
	log *slog.Logger, reg prometheus.Registerer,
) (*sourceSnapshot, error) {
	if err := snapshotConfig(cfg, "the source snapshot", "the source table is read from it"); err != nil {
		return nil, err
	}
	// Một kết nối là đủ: một Holder không bao giờ chạy hai lượt cùng lúc.
	pool, err := pgdb.NewPool(ctx, cfg.Postgres.DSN, pgdb.MaxConns(1), pgdb.Dialer(dial))
	if err != nil {
		return nil, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	s := &sourceSnapshot{pool: pool, blocked: source.OpenBlocklist(source.BlocklistPath(cfg.StateDir), log)}
	s.holder, err = snapshot.New(snapshot.Config[source.Table]{
		Name: "sources", Dir: cfg.StateDir, Install: cfg.Install.UUID(),
		Loader: source.NewLoader(pool, log), Sizes: source.Table.Sizes,
	}, log, reg)
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// snapshotConfig kiểm hai khoá mà mọi bản chụp cần: state_dir để giữ tệp và postgres.dsn để đọc bảng. file nói bản
// chụp nào cần thư mục, reads nói đọc gì từ PostgreSQL, để người vận hành biết vì sao. Thiếu là *UsageError nêu cả
// hai khoá một lần.
func snapshotConfig(cfg config.Config, file, reads string) error {
	var missing []error
	if cfg.StateDir == "" {
		missing = append(missing, fmt.Errorf("state_dir (SIEM_STATE_DIR) is not set: a directory on this machine for %s", file))
	}
	if cfg.Postgres.DSN == "" {
		missing = append(missing, fmt.Errorf("postgres.dsn (SIEM_POSTGRES_DSN) is not set: %s", reads))
	}
	if err := errors.Join(missing...); err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	return nil
}

// watch trả hàm chạy vòng làm mới bản chụp và vòng đọc lại tệp chặn khẩn, đưa Ready của bản chụp lên
// probe, tới khi ctx huỷ. Hàm trả lỗi khi PostgreSQL thuộc bản cài khác: khi đó cả tiến trình tắt.
func (s *sourceSnapshot) watch(probe *health.Probe) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, stopBlocklist := context.WithCancel(ctx)
		blocklistDone := make(chan struct{})
		go func() {
			defer close(blocklistDone)
			s.blocked.Run(ctx)
		}()
		// Vòng làm mới trả lỗi thì vòng đọc tệp cũng dừng, và hàm chỉ trả về khi cả hai đã dừng.
		defer func() {
			stopBlocklist()
			<-blocklistDone
		}()
		done := make(chan error, 1)
		go func() { done <- s.holder.Run(ctx) }()
		ticker := time.NewTicker(readyPoll)
		defer ticker.Stop()
		for {
			probe.SetReady(s.holder.Ready())
			select {
			case err := <-done:
				return err
			case <-ticker.C:
			}
		}
	}
}

// close đóng pool, chờ nhiều nhất closeGrace.
func (s *sourceSnapshot) close() {
	closed := make(chan struct{})
	go func() {
		s.pool.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(closeGrace):
	}
}

// sourceTable nối bản chụp nguồn vào normalize.Table. Dùng được từ nhiều goroutine.
type sourceTable struct {
	holder *snapshot.Holder[source.Table]
	// zones nhớ *time.Location theo tên múi giờ: time.LoadLocation đọc và phân tích lại dữ liệu múi giờ
	// ở mỗi lần gọi, quá đắt cho đường chạy theo từng bản ghi.
	zones sync.Map
}

// Find thực hiện normalize.Table.
func (t *sourceTable) Find(sourceID string) (normalize.Source, bool) {
	table, _, ok := t.holder.Get()
	if !ok {
		return normalize.Source{}, false
	}
	src, ok := table.Sources[sourceID]
	if !ok {
		return normalize.Source{}, false
	}
	return normalize.Source{
		Parser: src.Parser, Location: t.location(src.Timezone), Policy: policyOf(table, src.StorageClass), NoMask: src.NoMask,
	}, true
}

// Fallback thực hiện normalize.Table: lớp thời hạn 0 của bảng đang giữ.
func (t *sourceTable) Fallback() retention.Policy {
	table, _, ok := t.holder.Get()
	if !ok {
		return retention.Policy{RetentionDays: defaultRetentionDays}
	}
	return policyOf(table, 0)
}

// Refresh thực hiện normalize.Table.
func (t *sourceTable) Refresh(ctx context.Context) error { return t.holder.Refresh(ctx) }

// Loaded thực hiện normalize.Table.
func (t *sourceTable) Loaded() <-chan struct{} { return t.holder.Loaded() }

// location trả múi giờ tên name. Loader đã đổi tên không nạp được thành UTC, nên nhánh lỗi chỉ tới khi
// tệp trên đĩa đến từ một binary có dữ liệu múi giờ khác; khi đó cũng dùng UTC.
func (t *sourceTable) location(name string) *time.Location {
	if loc, ok := t.zones.Load(name); ok {
		return loc.(*time.Location) //nolint:forcetypeassert // map chỉ chứa *time.Location
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		loc = time.UTC
	}
	t.zones.Store(name, loc)
	return loc
}

// policyOf trả lớp thời hạn class của table, 90 ngày khi bảng không khai lớp đó.
func policyOf(table *source.Table, class int) retention.Policy {
	days, ok := table.StorageClasses[class]
	if !ok {
		days = defaultRetentionDays
	}
	return retention.Policy{StorageClass: uint32(class), RetentionDays: days} //nolint:gosec // G115: cột có CHECK 0..7
}
