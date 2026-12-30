package lookup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Việc nền của danh sách tải (LLD 12 mục 3.11.2): một lượt tải các danh sách đã tới hạn, rồi ghép lại bảng. Việc đưa
// bảng vào kho sự kiện và cho nó chạy là của Publisher, như mọi bảng (INV-08).

const (
	// feedRetry là khoảng chờ trước khi hỏi lại một nguồn vừa không nhận được: đủ thưa để không bị chặn, đủ dày để một
	// lần đứt mạng ngắn không kéo tới ngày mai.
	feedRetry = time.Hour
	// feedFailing là số lần liền không tải được thì thành sự cố: một lần hỏng là chuyện thường của mạng.
	feedFailing = 3
)

// FeedProblem là một danh sách đang bật mà việc tải đang hỏng, như người vận hành cần biết.
type FeedProblem struct {
	Name, Title string
	// Rejected khác rỗng là bản mới nhất bị từ chối vì nội dung; rỗng là không tải được Failures lần liền.
	Rejected FeedReason
	Failures int
}

// Downloader tải các danh sách đang bật và ghép chúng thành bảng. Dùng từ một goroutine.
type Downloader struct {
	db      DB
	feeds   []Feed
	shipped []Definition
	client  Doer
	openKey func(name string, sealed []byte) (logging.Secret, error)
	log     *slog.Logger
	now     func() time.Time
}

// DownloaderConfig là những gì một Downloader cần. Mọi trường bắt buộc, trừ OpenKey và Now.
type DownloaderConfig struct {
	DB      DB
	Feeds   []Feed       // các danh sách đi kèm (Feeds)
	Shipped []Definition // các bảng đi kèm, để biết cột của bảng đích
	// Client gọi ra Internet: platform/egress không cho phép địa chỉ nội bộ nào (T-37).
	Client Doer
	// OpenKey mở khoá đã niêm của danh sách name; nil khi bản cài không có khoá bản cài.
	OpenKey func(name string, sealed []byte) (logging.Secret, error)
	Log     *slog.Logger
	Now     func() time.Time // nil là time.Now; test đặt giờ giả
}

// NewDownloader kiểm mỗi danh sách trỏ tới một bảng đi kèm nhận được nó, nên một tệp khai sai làm tiến trình không
// khởi động thay vì hỏng lặng lẽ mỗi lượt.
func NewDownloader(cfg DownloaderConfig) (*Downloader, error) {
	for _, f := range cfg.Feeds {
		i := slices.IndexFunc(cfg.Shipped, func(d Definition) bool { return d.Name == f.Table })
		if i < 0 {
			return nil, fmt.Errorf("list %s fills table %s, which is not a shipped table", f.Name, f.Table)
		}
		if err := feedShape(cfg.Shipped[i]); err != nil {
			return nil, fmt.Errorf("list %s: %w", f.Name, err)
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Downloader{
		db: cfg.DB, feeds: slices.Clone(cfg.Feeds), shipped: slices.Clone(cfg.Shipped), client: cfg.Client,
		openKey: cfg.OpenKey, log: cfg.Log, now: cfg.Now,
	}, nil
}

// due báo danh sách của dòng row tới lượt hỏi nguồn: chưa hỏi lần nào (vừa bật), quá Every kể từ lần hỏi trước, hay quá
// feedRetry khi lần trước không nhận được.
func due(f Feed, row feedRow, now time.Time) bool {
	wait := f.Every
	if row.failures > 0 || row.rejected != "" {
		wait = feedRetry
	}
	return row.checkedAt.IsZero() || !now.Before(row.checkedAt.Add(wait))
}

// Step làm một lượt: tải mọi danh sách tới hạn, ghép lại bảng, và trả các danh sách đang hỏng. commit là giao dịch của
// quyền chạy, nên bản đã mất quyền không ghi gì (INV-14). Một danh sách hỏng không chặn danh sách khác; bản đã nhận
// của nó vẫn ở trong bảng (T-36). Chặn tới khi tải xong hay ctx bị huỷ; lỗi là chuyện của kho, không phải của nguồn.
func (d *Downloader) Step(ctx context.Context, commit Commit) ([]FeedProblem, error) {
	store := NewStore(d.db, d.shipped)
	rows, err := store.feedRows(ctx)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, f := range d.feeds {
		row, known := rows[f.Name]
		if !known || !row.enabled || !due(f, row, d.now()) {
			continue
		}
		row, err := d.fetch(ctx, commit, f, row)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			errs = append(errs, err)
			continue
		}
		rows[f.Name] = row
	}
	for _, table := range d.tables() {
		if err := d.merge(ctx, store, commit, table, rows); err != nil {
			errs = append(errs, err)
		}
	}
	return d.problems(rows), errors.Join(errs...)
}

// fetch tải một lần danh sách f, ghi bản được nhận hay lý do không nhận, và trả dòng sau khi ghi. Lỗi là không ghi được
// hay ctx đã huỷ: một lần tải bị cắt vì tắt tiến trình không được tính là nguồn hỏng.
func (d *Downloader) fetch(ctx context.Context, commit Commit, f Feed, row feedRow) (feedRow, error) {
	list, fetchErr := d.download(ctx, f, row)
	if ctx.Err() != nil {
		return row, ctx.Err()
	}
	at := d.now()
	if fetchErr == nil {
		if err := commit(ctx, func(tx pgx.Tx) error { return saveList(ctx, tx, f.Name, list, at) }); err != nil {
			return row, err
		}
		d.log.InfoContext(ctx, "download list received", logging.KeyFeed, f.Name, logging.KeyCount, len(list.Ranges))
		row.checkedAt, row.failures, row.rejected, row.ranges = at, 0, "", len(list.Ranges)
		return row, nil
	}
	reason := FeedFetch
	if refused, ok := errors.AsType[*FeedError](fetchErr); ok {
		reason = refused.Reason
	}
	if err := commit(ctx, func(tx pgx.Tx) error { return saveFailure(ctx, tx, f.Name, reason, fetchErr.Error(), at) }); err != nil {
		return row, err
	}
	d.log.WarnContext(ctx, "download list not received, the last accepted copy stays in use",
		logging.KeyFeed, f.Name, logging.KeyReason, string(reason), logging.KeyError, fetchErr)
	row.checkedAt = at
	if reason == FeedFetch {
		row.failures++
	} else {
		row.failures, row.rejected = 0, reason
	}
	return row, nil
}

// download mở khoá khi danh sách đòi, rồi tải. Thiếu khoá hay không mở được là một lần không tải được, để nó thành sự cố
// như mọi lần hỏng khác.
func (d *Downloader) download(ctx context.Context, f Feed, row feedRow) (FeedList, error) {
	var key logging.Secret
	if f.NeedsKey() {
		switch {
		case row.sealed == nil:
			return FeedList{}, refuse(FeedFetch, "this list needs a key and none is set: siemctl feed key %s", f.Name)
		case d.openKey == nil:
			return FeedList{}, refuse(FeedFetch, "this install has no install key to open the key of the list")
		}
		opened, err := d.openKey(f.Name, row.sealed)
		if err != nil {
			return FeedList{}, refuse(FeedFetch, "the stored key cannot be opened: %w", err)
		}
		key = opened
	}
	return f.Fetch(ctx, d.client, key, row.ranges)
}

// tables trả tên các bảng mà danh sách đi kèm ghép vào, không trùng.
func (d *Downloader) tables() []string {
	var out []string
	for _, f := range d.feeds {
		out = append(out, f.Table)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// merge ghép bản được nhận của các danh sách đang bật vào bảng table và ghi khi nội dung đổi. Ba lúc không đụng bảng:
// chưa ai bật danh sách nào (bảng có thể do người nạp tay trước khi có danh sách); có danh sách bật mà chưa bản nào
// được nhận (ghép rỗng sẽ đè dữ liệu đang có); và mọi danh sách đã tắt mà bảng không do danh sách làm ra.
func (d *Downloader) merge(ctx context.Context, store *Store, commit Commit, table string, rows map[string]feedRow) error {
	var enabled []string
	used := false
	for _, f := range d.feeds {
		row, known := rows[f.Name]
		if f.Table != table || !known {
			continue
		}
		used = true
		if row.enabled {
			enabled = append(enabled, f.Name)
		}
	}
	if !used {
		return nil
	}
	lists, err := store.storedLists(ctx, enabled)
	if err != nil {
		return err
	}
	if len(enabled) > 0 && len(lists) == 0 {
		return nil
	}
	previous, err := store.latest(ctx, table)
	if err != nil {
		return err
	}
	def, _ := store.definition(table) // NewDownloader đã kiểm bảng có khai
	if len(enabled) == 0 && (previous == nil || previous.Len() == 0 || !slices.Equal(previous.columns, feedColumns(def))) {
		return nil
	}
	merged, err := mergeLists(def, lists, previous, d.now())
	if err != nil {
		return fmt.Errorf("merge the lists into table %s: %w", table, err)
	}
	if previous != nil && previous.sum == merged.sum {
		return nil
	}
	var version int64
	if err := commit(ctx, func(tx pgx.Tx) error {
		version, err = loadFeedTable(ctx, tx, merged)
		return err
	}); err != nil {
		return err
	}
	if version > 0 {
		d.log.InfoContext(ctx, "download lists merged into a new table version",
			logging.KeyLookup, table, logging.KeyVersion, version, logging.KeyCount, merged.Len())
	}
	return nil
}

// problems trả các danh sách đang bật mà việc tải đang hỏng, theo thứ tự khai. Đọc từ trạng thái đã lưu chứ không từ
// lượt này, nên sự cố còn đó qua những lượt không tải gì.
func (d *Downloader) problems(rows map[string]feedRow) []FeedProblem {
	var out []FeedProblem
	for _, f := range d.feeds {
		row := rows[f.Name]
		if !row.enabled || (row.rejected == "" && row.failures < feedFailing) {
			continue
		}
		out = append(out, FeedProblem{Name: f.Name, Title: f.Title, Rejected: row.rejected, Failures: row.failures})
	}
	return out
}
