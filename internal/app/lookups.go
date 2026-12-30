package app

import (
	"bytes"
	"context"
	"log/slog"
	"slices"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/snapshot"
)

// Tệp này nối bảng tra (internal/lookup) vào ngôn ngữ truy vấn (LLD 12 mục 3.10.4). query không import lookup, nên phần
// đổi một bản bảng thành query.LookupTable nằm ở đây, gói duy nhất biết cả hai.

// shippedLookups trả định nghĩa các bảng tra đi kèm binary. Lỗi là tệp đi kèm viết sai, tức lỗi của bản dựng.
func shippedLookups() ([]lookup.Definition, error) { return lookup.Shipped(content.Lookups) }

// boundTable cài query.LookupTable trên một bản của một bảng. Bản không đổi sau khi dựng, nên dùng đồng thời được.
type boundTable struct{ v lookup.Versioned }

// Version thực hiện query.LookupTable.
func (t boundTable) Version() int64 { return t.v.Number }

// Columns thực hiện query.LookupTable.
func (t boundTable) Columns() []string { return t.v.Columns() }

// Len thực hiện query.LookupTable.
func (t boundTable) Len() int { return t.v.Len() }

// Row thực hiện query.LookupTable.
func (t boundTable) Row(i int) []string { return t.v.Row(i) }

// Find thực hiện query.LookupTable: lookup trả số dòng, câu cần các ô.
func (t boundTable) Find(value string) ([]string, bool) {
	i, ok := t.v.Find(value)
	if !ok {
		return nil, false
	}
	return t.v.Row(i), true
}

// boundTables cài query.Tables trên một tập bản đã đọc.
type boundTables map[string]lookup.Versioned

// Table thực hiện query.Tables.
func (m boundTables) Table(name string) (query.LookupTable, bool) {
	v, ok := m[name]
	if !ok {
		return nil, false
	}
	return boundTable{v}, true
}

// lookupLoader nối lookup.Store vào snapshot.Loader. Một Holder gọi nó từ một goroutine, nên have không cần khoá.
type lookupLoader struct {
	store *lookup.Store
	have  lookup.Image // bản đọc lần trước, để không tải lại thân không đổi
}

// Meta thực hiện snapshot.Loader.
func (l *lookupLoader) Meta(ctx context.Context) (snapshot.Meta, error) {
	rev, err := l.store.Revision(ctx)
	return lookupMeta(rev), err
}

// Load thực hiện snapshot.Loader.
func (l *lookupLoader) Load(ctx context.Context) (lookup.Image, snapshot.Meta, error) {
	image, rev, err := l.store.Image(ctx, l.have)
	if err == nil {
		l.have = image
	}
	return image, lookupMeta(rev), err
}

// lookupMeta đổi phiên bản của các bảng tra sang kiểu mà Holder đọc.
func lookupMeta(r lookup.Revision) snapshot.Meta {
	return snapshot.Meta{Install: r.Install, Version: r.Version, Confirmed: r.Confirmed}
}

// lookupSizes là cỡ mà Holder kiểm trần và kiểm teo: số bảng. Bản cài chưa có bảng nào cũng nhận.
func lookupSizes(i lookup.Image) []snapshot.Size {
	return []snapshot.Size{{Name: "lookup tables", N: len(i.Tables), Max: lookup.MaxTables, MayBeEmpty: true}}
}

// decodeTables dựng các bảng trong names từ bản chụp image, dùng lại bản đã dựng ở have khi nội dung không đổi: dựng một
// triệu dòng mất hàng trăm mili giây, còn bản chụp được đọc lại mỗi phút. Kết quả chỉ giữ những bảng đang cần, nên bộ
// nhớ không lớn theo số lần nạp. Bảng không có hay hỏng thì vắng, và câu cần nó sẽ không gắn được.
func decodeTables(image *lookup.Image, names []string, have boundTables, log *slog.Logger) boundTables {
	out := make(boundTables, len(names))
	for _, s := range image.Tables {
		if !slices.Contains(names, s.Name) {
			continue
		}
		if held, ok := have[s.Name]; ok && s.Version > 0 && held.Number == s.Version {
			if sum := held.Sum(); bytes.Equal(sum[:], s.Sum) {
				out[s.Name] = held
				continue
			}
		}
		table, err := s.Table()
		if err != nil {
			// Lỗi của bản đã cất: nêu bảng và số bản, không nêu nội dung.
			log.Error("lookup table in the snapshot cannot be read", logging.KeyLookup, s.Name, logging.KeyVersion, s.Version,
				logging.KeyError, err)
			continue
		}
		out[s.Name] = lookup.Versioned{Table: table, Number: s.Version}
	}
	return out
}

// lookupTables trả hàm đọc các bảng tra mà một câu tìm hay một lần thử luật cần (search.Config.Tables), qua một
// lookup.Cache trên db: thân bảng chỉ tải lại khi nội dung đổi. Hàm trả về dùng được từ nhiều goroutine. Tên không có
// bảng thì vắng trong kết quả, và phép gắn câu nói đúng tên đó.
func lookupTables(db lookup.DB) (func(context.Context, []string) (query.Tables, error), error) {
	shipped, err := shippedLookups()
	if err != nil {
		return nil, err
	}
	cache := lookup.NewCache(lookup.NewStore(db, shipped))
	return func(ctx context.Context, names []string) (query.Tables, error) {
		got, err := cache.Load(ctx, names)
		if err != nil {
			return nil, err
		}
		return boundTables(got), nil
	}, nil
}

// lookupShapes trả hàm đọc tên và cột của mọi bảng tra, không tải dữ liệu, để jobs gắn thử các luật tức thời
// (detect.TableShapes). Bảng chưa có cột nào (chưa có bản và không đi kèm binary) thì vắng, như ở matcher.
func lookupShapes(db lookup.DB) (detect.TableShapes, error) {
	shipped, err := shippedLookups()
	if err != nil {
		return nil, err
	}
	store := lookup.NewStore(db, shipped)
	return func(ctx context.Context) (query.Tables, error) {
		infos, err := store.List(ctx)
		if err != nil {
			return nil, err
		}
		out := make(boundTables, len(infos))
		for _, i := range infos {
			if len(i.Columns) == 0 {
				continue
			}
			table, err := lookup.Empty(i.Name, i.Kind, i.Columns)
			if err != nil {
				return nil, err
			}
			out[i.Name] = lookup.Versioned{Table: table, Number: i.Version}
		}
		return out, nil
	}, nil
}
