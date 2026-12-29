package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/snapshot"
)

// parserProbe là tên phần của /readyz nói về bản chụp parser.
const parserProbe = "parsers"

// userParserTable là bản chụp bảng parser người dùng: mỗi parser một tệp đang chạy. Đi xuống đĩa dưới dạng JSON.
type userParserTable struct {
	Files []parsers.File `json:"files"`
}

// Sizes cho snapshot.Holder kiểm trần. Bản cài chưa thêm parser nào là chuyện thường, nên bảng rỗng được nhận.
func (t userParserTable) Sizes() []snapshot.Size {
	return []snapshot.Size{{Name: "parsers", N: len(t.Files), Max: content.MaxParsers, MayBeEmpty: true}}
}

// userParserLoader nối câu đọc của content vào snapshot.Loader. Một Holder gọi nó từ một goroutine.
type userParserLoader struct{ db content.ReadDB }

// Meta thực hiện snapshot.Loader.
func (l userParserLoader) Meta(ctx context.Context) (snapshot.Meta, error) {
	rev, err := content.ReadRevision(ctx, l.db)
	return snapshotMeta(rev), err
}

// Load thực hiện snapshot.Loader.
func (l userParserLoader) Load(ctx context.Context) (userParserTable, snapshot.Meta, error) {
	files, rev, err := content.ReadFiles(ctx, l.db)
	if err != nil {
		return userParserTable{}, snapshot.Meta{}, err
	}
	t := userParserTable{Files: make([]parsers.File, len(files))}
	for i, f := range files {
		t.Files[i] = parsers.File{Name: f.Name, Source: f.Source}
	}
	return t, snapshotMeta(rev), nil
}

// snapshotMeta đổi phiên bản của content sang kiểu mà Holder đọc.
func snapshotMeta(r content.Revision) snapshot.Meta {
	return snapshot.Meta{Install: r.Install, Version: r.Version, Confirmed: r.Confirmed}
}

// parserSnapshot là bản chụp parser người dùng của một tiến trình cùng pool nó đọc qua (LLD 11 mục 3.4).
type parserSnapshot struct {
	holder *snapshot.Holder[userParserTable]
	pool   *pgxpool.Pool
}

// openParserSnapshot dựng bản chụp parser và đọc ngay tệp trên đĩa nếu có. Không kết nối PostgreSQL, như
// openSourceSnapshot, mà nó chạy sau: state_dir và postgres.dsn đã được hàm kia kiểm. Người gọi gọi close khi xong.
func openParserSnapshot(ctx context.Context, cfg config.Config, dial func(ctx context.Context, network, addr string) (net.Conn, error),
	log *slog.Logger, reg prometheus.Registerer,
) (*parserSnapshot, error) {
	pool, err := pgdb.NewPool(ctx, cfg.Postgres.DSN, pgdb.MaxConns(1), pgdb.Dialer(dial))
	if err != nil {
		return nil, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	s := &parserSnapshot{pool: pool}
	s.holder, err = snapshot.New(snapshot.Config[userParserTable]{
		Name: "parsers", Dir: cfg.StateDir, Install: cfg.Install.UUID(),
		Loader: userParserLoader{db: pool}, Sizes: userParserTable.Sizes,
	}, log, reg)
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// watch trả hàm chạy vòng làm mới và đưa Ready của bản chụp lên probe, tới khi ctx huỷ. Lỗi trả về khi PostgreSQL thuộc
// bản cài khác: khi đó cả tiến trình tắt.
func (s *parserSnapshot) watch(probe *health.Probe) func(context.Context) error {
	return func(ctx context.Context) error {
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
func (s *parserSnapshot) close() {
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

// errNoParserSnapshot là lỗi ghép target: target dùng parser người dùng mà tiến trình không mở bản chụp.
var errNoParserSnapshot = errors.New("target needs the parser snapshot but none was opened")

// parserTable nối bản chụp parser vào normalize.UserParsers.
type parserTable struct {
	holder *snapshot.Holder[userParserTable]
}

// Files thực hiện normalize.UserParsers. Con trỏ trỏ vào bản chụp đang giữ, nên chỉ đổi khi bảng được đọc lại.
func (t parserTable) Files() *[]parsers.File {
	table, _, ok := t.holder.Get()
	if !ok {
		return nil
	}
	return &table.Files
}

// Loaded thực hiện normalize.UserParsers.
func (t parserTable) Loaded() <-chan struct{} { return t.holder.Loaded() }
