package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/duongbui234/siem-go/content"
	usercontent "github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage"
)

// Tệp này ghép việc format-check (LLD 11e): monitor chỉ biết quyền chạy, nên kho đếm, bảng nguồn, parser, luật và trang
// được nối vào ở đây.

// formatCheck dựng việc báo nguồn đổi định dạng hay lệch giờ. db là pool siem_app của jobs, dùng cho cả trạng thái, bảng
// parser người dùng và bảng luật. Lỗi khi một trang đi kèm không đọc được, tức bản phát hành hỏng.
func formatCheck(db formatDB, events *storage.Events, sources *source.Store) (lease.Job, error) {
	pages, err := shippedPages()
	if err != nil {
		return lease.Job{}, err
	}
	return monitor.FormatJob(monitor.FormatConfig{
		DB: db, Now: events.Now, Count: formatCounts(events),
		Sources: formatSources(sources, db), Uses: formatUses(db, pages),
	}), nil
}

// shippedPages trả mọi trang đi kèm binary: dashboard và trang hồ sơ, cho câu báo "trang nào đang đọc trường này". Trang
// hồ sơ mang tiền tố "profiles/" để không lẫn với dashboard cùng id, và để người đọc câu báo biết tìm nó ở đâu. Lỗi khi
// một tệp không đọc được, tức bản phát hành hỏng.
func shippedPages() ([]dashboard.Page, error) {
	pages, err := dashboard.Load(content.Dashboards, "dashboards")
	if err != nil {
		return nil, err
	}
	profiles, err := dashboard.LoadProfiles(content.Profiles, "profiles")
	if err != nil {
		return nil, err
	}
	for _, p := range profiles {
		p.ID = "profiles/" + p.ID
		pages = append(pages, p)
	}
	return pages, nil
}

// formatDB là phần của pool mà việc format-check và những hàm nó được đưa cần.
type formatDB interface {
	lease.DB
	usercontent.ReadDB
	detect.DB
}

// formatCounts đổi số đếm của kho sang kiểu của monitor; hai gói không biết nhau.
func formatCounts(events *storage.Events) monitor.FormatCounter {
	return func(ctx context.Context, from, to time.Time, core []string, skew time.Duration) ([]monitor.FormatCount, error) {
		rows, err := events.FormatCounts(ctx, from, to, core, skew)
		if err != nil {
			return nil, err
		}
		out := make([]monitor.FormatCount, len(rows))
		for i, r := range rows {
			shapes := make([]monitor.KeyShape, len(r.Shapes))
			for j, s := range r.Shapes {
				shapes[j] = monitor.KeyShape(s)
			}
			out[i] = monitor.FormatCount{
				Source: r.Source, Events: r.Events, Unparsed: r.Unparsed, Expected: r.Expected,
				Classified: r.Classified, Skewed: r.Skewed, SkewMedian: r.SkewMedian, Core: r.Core, Shapes: shapes,
			}
		}
		return out, nil
	}
}

// parserShape là những gì format-check cần biết về một parser.
type parserShape struct {
	mark string
	core []string
}

// parserShapes trả dấu và trường cốt lõi của mọi parser theo tên: parser đi kèm, rồi parser người dùng đè lên bản cùng tên,
// đúng thứ tự normalizer dùng. Tệp người dùng không biên dịch được (parser-check báo riêng) thì không có trường cốt lõi.
func parserShapes(ctx context.Context, db usercontent.ReadDB) (map[string]parserShape, error) {
	out := map[string]parserShape{}
	for _, p := range normalize.Shipped() {
		out[p.Name] = parserShape{mark: p.Name + "@" + p.Version, core: p.Core}
	}
	files, _, err := usercontent.ReadFiles(ctx, db)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		core, err := normalize.CoreFields([]byte(f.Source))
		if err != nil {
			core = nil
		}
		// Băm nội dung chứ không lấy phiên bản khai trong tệp: người sửa parser có thể quên tăng nó.
		sum := sha256.Sum256([]byte(f.Source))
		out[f.Name] = parserShape{mark: f.Name + "@" + hex.EncodeToString(sum[:8]), core: core}
	}
	return out, nil
}

// formatSources trả các nguồn còn hoạt động, xếp theo tên, kèm parser của chúng. Nguồn smoke là sự kiện thử của chính
// siem-go nên không xét; nguồn đã thu hồi hết danh tính thì đã được cho nghỉ.
func formatSources(store *source.Store, db usercontent.ReadDB) func(context.Context) ([]monitor.FormatSource, error) {
	return func(ctx context.Context) ([]monitor.FormatSource, error) {
		declared, err := store.Sources(ctx)
		if err != nil {
			return nil, err
		}
		watched, err := store.Watched(ctx)
		if err != nil {
			return nil, err
		}
		active := map[string]bool{}
		for _, s := range watched {
			active[s.ID] = s.Active
		}
		shapes, err := parserShapes(ctx, db)
		if err != nil {
			return nil, fmt.Errorf("read parsers for the format check: %w", err)
		}
		var out []monitor.FormatSource
		for _, s := range declared {
			if s.ID == source.Smoke || !active[s.ID] {
				continue
			}
			shape, ok := shapes[s.Parser]
			if !ok {
				shape.mark = s.Parser + "@-"
			}
			out = append(out, monitor.FormatSource{ID: s.ID, Parser: s.Parser, Mark: shape.mark, Core: shape.core})
		}
		return out, nil
	}
}

// formatUses tìm luật đang chạy và trang đi kèm đang đọc một trong các trường, cho câu báo đổi định dạng. Luật đọc lại mỗi
// lần hỏi, vì người vận hành sửa được lúc đang chạy; trang đi cùng binary nên đọc một lần.
func formatUses(db detect.DB, pages []dashboard.Page) func(context.Context, []string) (monitor.FormatUses, error) {
	return func(ctx context.Context, fields []string) (monitor.FormatUses, error) {
		stored, err := detect.List(ctx, db)
		if err != nil {
			return monitor.FormatUses{}, err
		}
		var out monitor.FormatUses
		wanted := func(name string) bool { return slices.Contains(fields, name) }
		for _, s := range stored {
			if detect.Mode(s.Mode).Runs() && slices.ContainsFunc(s.Rule().ParserFields(), wanted) {
				out.Rules = append(out.Rules, s.ID)
			}
		}
		for _, p := range pages {
			if pageReads(p, wanted) {
				out.Pages = append(out.Pages, p.ID)
			}
		}
		return out, nil
	}
}

// pageReads báo trang p có ô hay biến đọc một trường thoả wanted. Ô được biên dịch với mọi biến để trống như lúc dashboard
// kiểm tệp; câu không biên dịch được thì trang đã không nạp được, nên bỏ qua ô đó.
func pageReads(p dashboard.Page, wanted func(string) bool) bool {
	vars := map[string]string{}
	for _, v := range p.Vars {
		if wanted(v.Field.String()) {
			return true
		}
		vars[v.Name] = ""
	}
	required := p.RequiredVars()
	return slices.ContainsFunc(p.Panels, func(panel dashboard.PanelSpec) bool {
		// Ô "seen" không có câu, nhưng lịch sử của nó gom từ các trường này: parser thôi đọc chúng thì ô trống dần.
		if panel.Seen != nil {
			return slices.ContainsFunc(panel.Seen.Kind.Fields(), func(f query.Field) bool { return wanted(f.String()) })
		}
		plan, err := query.CompileWith(panel.Query, vars, required...)
		return err == nil && (slices.ContainsFunc(plan.Reads(), wanted) || slices.ContainsFunc(plan.Grouped(), wanted))
	})
}
