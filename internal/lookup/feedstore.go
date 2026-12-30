package lookup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Tệp này là mọi câu SQL lên siem.feeds và hàm siem.lookup_load_feed (ADR-0056). Hai bên ghi hai nhóm cột: người (api,
// siemctl) ghi bật, điều khoản và khoá; jobs ghi bản tải và lỗi. PostgreSQL giữ đường ranh đó bằng quyền theo cột, nên
// mỗi câu ở đây chỉ đụng cột của một bên.

// maxFeedError là số byte nhiều nhất của cột error.
const maxFeedError = 1024

// Tên các việc trên danh sách tải trong nhật ký kiểm toán, chung cho siemctl và trang web.
const (
	ActionFeedEnable  = "feed.enable"
	ActionFeedDisable = "feed.disable"
	ActionFeedKey     = "feed.key"
)

// FeedKeyBinding là chỗ mà khoá đã niêm của danh sách name bị buộc vào (secretbox): chép ô sang dòng của danh sách khác
// thì không mở được. Người niêm và người mở phải gọi cùng hàm này.
func FeedKeyBinding(name string) []string { return []string{"download-list", name} }

// FeedState là trạng thái của một danh sách đã từng được bật, như người xem được: không có khoá, không có dữ liệu.
type FeedState struct {
	Name          string
	Enabled       bool
	AcceptedBy    string
	AcceptedAt    time.Time
	AcceptedTerms string // TermsDigest của điều khoản đã nhận
	HasKey        bool
	CheckedAt     time.Time // zero: chưa hỏi nguồn
	ReceivedAt    time.Time // zero: chưa nhận bản nào
	Stated        time.Time // giờ mà tệp tự ghi
	Copyright     string
	Ranges        int
	Failures      int        // số lần liền không tải được
	Rejected      FeedReason // khác rỗng: bản mới nhất bị từ chối vì nội dung
	Error         string
}

// feedStateColumns là mọi cột mà siem_api đọc được (migration 00055); không có key_sealed và body.
const feedStateColumns = `name, enabled, COALESCE(accepted_by, ''), accepted_at, COALESCE(accepted_terms, ''), has_key,
    checked_at, received_at, stated_at, copyright, COALESCE(ranges, 0), failures, COALESCE(rejected, ''), COALESCE(error, '')`

// FeedStates đọc trạng thái mọi danh sách đã từng bật, theo tên. Danh sách chưa ai bật thì không có trong kết quả.
func (s *Store) FeedStates(ctx context.Context) (map[string]FeedState, error) {
	rows, err := s.db.Query(ctx, `SELECT `+feedStateColumns+` FROM siem.feeds`)
	if err != nil {
		return nil, fmt.Errorf("read the download lists: %w", err)
	}
	out := map[string]FeedState{}
	states, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (f FeedState, err error) {
		var accepted, checked, received, stated *time.Time
		err = row.Scan(&f.Name, &f.Enabled, &f.AcceptedBy, &accepted, &f.AcceptedTerms, &f.HasKey,
			&checked, &received, &stated, &f.Copyright, &f.Ranges, &f.Failures, &f.Rejected, &f.Error)
		f.AcceptedAt, f.CheckedAt, f.ReceivedAt, f.Stated = deref(accepted), deref(checked), deref(received), deref(stated)
		return f, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the download lists: %w", err)
	}
	for _, f := range states {
		out[f.Name] = f
	}
	return out, nil
}

// deref trả giá trị của t, hay giờ zero khi cột là NULL.
func deref(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// EnableFeed bật danh sách name, ghi actor là người nhận điều khoản có dấu terms. checked_at về NULL nên jobs tải ngay ở
// lượt sau, kể cả khi danh sách vừa tắt rồi bật lại. Người gọi kiểm name là danh sách đi kèm và ghi kiểm toán trong cùng
// giao dịch.
func (s *Store) EnableFeed(ctx context.Context, name, actor, terms string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO siem.feeds AS f (name, enabled, accepted_by, accepted_at, accepted_terms)
		VALUES ($1, true, $2, now(), $3)
		ON CONFLICT (name) DO UPDATE SET enabled = true, accepted_by = $2, accepted_at = now(), accepted_terms = $3,
			checked_at = NULL`, name, actor, terms)
	if err != nil {
		return fmt.Errorf("enable list %s: %w", name, err)
	}
	return nil
}

// DisableFeed tắt danh sách name; changed là false khi nó không đang bật. Bản đã nhận được giữ, chỉ không còn vào bảng.
func (s *Store) DisableFeed(ctx context.Context, name string) (changed bool, err error) {
	tag, err := s.db.Exec(ctx, "UPDATE siem.feeds SET enabled = false WHERE name = $1 AND enabled", name)
	if err != nil {
		return false, fmt.Errorf("disable list %s: %w", name, err)
	}
	return tag.RowsAffected() > 0, nil
}

// SetFeedKey cất khoá đã niêm của danh sách name, chưa bật nó. checked_at về NULL để jobs thử khoá mới ngay.
func (s *Store) SetFeedKey(ctx context.Context, name string, sealed []byte) error {
	_, err := s.db.Exec(ctx, `INSERT INTO siem.feeds (name, key_sealed) VALUES ($1, $2)
		ON CONFLICT (name) DO UPDATE SET key_sealed = $2, checked_at = NULL`, name, sealed)
	if err != nil {
		return fmt.Errorf("set the key of list %s: %w", name, err)
	}
	return nil
}

// feedRow là phần của một dòng siem.feeds mà jobs cần để quyết việc.
type feedRow struct {
	name      string
	enabled   bool
	checkedAt time.Time
	failures  int
	rejected  FeedReason
	ranges    int
	sealed    []byte
}

// feedRows đọc mọi dòng, kể cả khoá đã niêm. Chỉ tài khoản đọc được mọi cột (siem_app, quản trị) chạy được.
func (s *Store) feedRows(ctx context.Context) (map[string]feedRow, error) {
	rows, err := s.db.Query(ctx, `SELECT name, enabled, checked_at, failures, COALESCE(rejected, ''), COALESCE(ranges, 0),
		key_sealed FROM siem.feeds`)
	if err != nil {
		return nil, fmt.Errorf("read the download lists: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (f feedRow, err error) {
		var checked *time.Time
		err = row.Scan(&f.name, &f.enabled, &checked, &f.failures, &f.rejected, &f.ranges, &f.sealed)
		f.checkedAt = deref(checked)
		return f, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the download lists: %w", err)
	}
	out := make(map[string]feedRow, len(all))
	for _, f := range all {
		out[f.name] = f
	}
	return out, nil
}

// saveList ghi bản vừa được nhận của danh sách name, và xoá lỗi cũ. Danh sách vừa bị tắt giữa chừng thì không ghi gì.
func saveList(ctx context.Context, tx pgx.Tx, name string, list FeedList, at time.Time) error {
	body, err := encodeRanges(list.Ranges)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE siem.feeds SET checked_at = $2, received_at = $2, stated_at = $3, copyright = $4,
		ranges = $5, body = $6, failures = 0, rejected = NULL, error = NULL WHERE name = $1 AND enabled`,
		name, at, list.Stated, list.Copyright, len(list.Ranges), body)
	if err != nil {
		return fmt.Errorf("save list %s: %w", name, err)
	}
	return nil
}

// saveFailure ghi một lần tải không được nhận. Lỗi nội dung đặt rejected và đưa failures về 0 (nguồn vẫn trả lời);
// lỗi đường truyền cộng failures và giữ rejected, vì chỉ một bản được nhận mới xoá được lời từ chối.
func saveFailure(ctx context.Context, tx pgx.Tx, name string, reason FeedReason, message string, at time.Time) error {
	message = strings.ToValidUTF8(message[:min(len(message), maxFeedError)], "")
	query := `UPDATE siem.feeds SET checked_at = $2, failures = failures + 1, error = $3 WHERE name = $1 AND enabled`
	args := []any{name, at, message}
	if reason != FeedFetch {
		query = `UPDATE siem.feeds SET checked_at = $2, failures = 0, rejected = $4, error = $3 WHERE name = $1 AND enabled`
		args = append(args, string(reason))
	}
	if _, err := tx.Exec(ctx, query, args...); err != nil {
		return fmt.Errorf("record the refused download of list %s: %w", name, err)
	}
	return nil
}

// storedLists đọc bản được nhận của các danh sách đang bật trong names; danh sách chưa nhận bản nào thì vắng.
func (s *Store) storedLists(ctx context.Context, names []string) ([]namedRanges, error) {
	rows, err := s.db.Query(ctx, `SELECT name, body FROM siem.feeds
		WHERE name = ANY($1) AND enabled AND body IS NOT NULL ORDER BY name`, names)
	if err != nil {
		return nil, fmt.Errorf("read the accepted lists: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (l namedRanges, err error) {
		var body []byte
		if err := row.Scan(&l.name, &body); err != nil {
			return l, err
		}
		var ranges []netip.Prefix
		if ranges, err = decodeRanges(body); err != nil {
			return l, fmt.Errorf("list %s: %w", l.name, err)
		}
		l.ranges = ranges
		return l, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the accepted lists: %w", err)
	}
	return out, nil
}

// latest đọc bản mới nhất chưa bị loại của bảng name, đang chạy hay còn chờ; nil khi bảng chưa có bản nào.
func (s *Store) latest(ctx context.Context, name string) (*Table, error) {
	var kind Kind
	var sum, body []byte
	err := s.db.QueryRow(ctx, `SELECT l.kind, v.sha256, v.body FROM siem.lookups AS l
		JOIN siem.lookup_versions AS v ON v.name = l.name
		WHERE l.name = $1 AND v.state <> 'rejected' ORDER BY v.version DESC LIMIT 1`, name).Scan(&kind, &sum, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read lookup %q: %w", name, err)
	}
	return Decode(name, kind, body, sum)
}

// loadFeedTable ghi t thành bản mới ở trạng thái "loading" qua hàm siem.lookup_load_feed, đường ghi duy nhất của jobs.
// Trả số bản, hay 0 khi nội dung y bản mới nhất nên không có gì đổi.
func loadFeedTable(ctx context.Context, tx pgx.Tx, t *Table) (int64, error) {
	body, err := t.Encode()
	if err != nil {
		return 0, err
	}
	sum := t.Sum()
	var version *int64
	err = tx.QueryRow(ctx, "SELECT siem.lookup_load_feed($1, $2, $3, $4, $5)", t.name, t.Len(), t.columns, sum[:], body).Scan(&version)
	if err != nil {
		return 0, fmt.Errorf("load the lists into table %s: %w", t.name, err)
	}
	if version == nil {
		return 0, nil
	}
	return *version, nil
}
