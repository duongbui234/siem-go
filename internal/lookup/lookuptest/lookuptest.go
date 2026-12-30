// Package lookuptest giúp bài test đưa bản bảng tra vừa nạp lên "ready" mà không cần kho sự kiện. Chỉ test được import
// (depguard testonly): nó cho bản mới chạy mà không chép đi đâu.
package lookuptest

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/lookup"
)

// warehouse là kho không giữ gì: ghi và xoá đều thành công, danh sách luôn rỗng.
type warehouse struct{}

// Dictionaries trả kho rỗng, nên lượt nào cũng ghi lại bản đang chạy và không xoá gì.
func (warehouse) Dictionaries(context.Context) (usable, failed []string, err error) {
	return nil, nil, nil
}

// Write coi như đã ghi.
func (warehouse) Write(context.Context, string, *lookup.Table) error { return nil }

// Drop coi như đã xoá.
func (warehouse) Drop(context.Context, string) error { return nil }

// Copies trả không bản nào còn dòng, nên lượt không gọi DeleteRows.
func (warehouse) Copies(context.Context) ([]string, error) { return nil, nil }

// DeleteRows coi như đã xoá.
func (warehouse) DeleteRows(context.Context, []string) error { return nil }

// Promote chạy một lượt Publisher thật trên db với kho giả, nên mọi bản "loading" lên "ready" qua đúng hàm
// siem.lookup_ready mà jobs dùng. db là kết nối của siem_app hay của chủ database. Bài hỏng khi lượt chạy lỗi.
func Promote(t testing.TB, db lookup.DB) {
	t.Helper()
	shipped, err := lookup.Shipped(content.Lookups)
	if err != nil {
		t.Fatal(err)
	}
	commit := func(ctx context.Context, f func(pgx.Tx) error) error {
		tx, err := db.Begin(ctx)
		if err != nil {
			return err
		}
		if err := f(tx); err != nil {
			return errors.Join(err, tx.Rollback(ctx))
		}
		return tx.Commit(ctx)
	}
	if err := lookup.NewPublisher(db, shipped, warehouse{}, slog.New(slog.DiscardHandler)).Step(t.Context(), commit); err != nil {
		t.Fatalf("đưa bảng tra lên ready: %v", err)
	}
}
