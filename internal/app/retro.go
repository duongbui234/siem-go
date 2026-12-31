package app

import (
	"context"
	"slices"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/rulesample"
)

// Tệp này nối bảng tra vào việc dò lùi (ADR-0062, LLD 14 mục 3.6). detect không import lookup, nên phép đổi một bản bảng
// thành query.LookupTable và tên cột của danh sách tải nằm ở đây.

// retroLists cài detect.RetroLists trên lookup.Store. Dùng được từ một goroutine, vì current nhớ bản đã tải.
type retroLists struct {
	store   *lookup.Store
	current func(context.Context, []string) (query.Tables, error) // bản đang chạy, từ lookupTables
	columns []match.FeedTable                                     // tên cột của mỗi bảng danh sách tải đi kèm
}

var _ detect.RetroLists = retroLists{}

// newRetroLists dựng retroLists trên db. Lỗi là tệp đi kèm viết sai, tức lỗi của bản dựng.
func newRetroLists(db lookup.DB) (retroLists, error) {
	shipped, err := shippedLookups()
	if err != nil {
		return retroLists{}, err
	}
	current, err := lookupTables(db)
	if err != nil {
		return retroLists{}, err
	}
	columns, err := feedTables()
	if err != nil {
		return retroLists{}, err
	}
	return retroLists{store: lookup.NewStore(db, shipped), current: current, columns: columns}, nil
}

// Lists thực hiện detect.RetroLists.
func (l retroLists) Lists(ctx context.Context) ([]detect.ListVersion, error) {
	versions, err := l.store.FeedVersions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]detect.ListVersion, len(versions))
	for i, v := range versions {
		out[i] = detect.ListVersion{Table: v.Table, Version: v.Version, Created: v.Created}
		if k := slices.IndexFunc(l.columns, func(t match.FeedTable) bool { return t.Name == v.Table }); k >= 0 {
			out[i].Sources, out[i].Added = l.columns[k].Sources, l.columns[k].Added
		}
	}
	return out, nil
}

// At thực hiện detect.RetroLists.
func (l retroLists) At(ctx context.Context, name string, version int64) (query.LookupTable, error) {
	v, err := l.store.At(ctx, name, version)
	if err != nil {
		return nil, err
	}
	return rulesample.BoundTable(v), nil
}

// Current thực hiện detect.RetroLists.
func (l retroLists) Current(ctx context.Context, names []string) (query.Tables, error) {
	return l.current(ctx, names)
}
