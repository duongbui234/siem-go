package api

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/sigma"
)

// Kho luật đi kèm (LLD 13 mục 3.5, ADR-0058). Kho nằm trong binary, không trong bảng: siem.rules chỉ có luật ai đó đã
// chọn, từng cái một. Tệp này là phần của RuleDesk dùng chung cho REST (library.go) và trang /library của gói web: liệt
// kê, xem, thêm MỘT luật, cổng rời nháp của luật Sigma và dải báo "bản gốc đã đổi". Không có đường thêm nhiều luật.

// Library trả kho luật đi kèm. Dịch cả kho tốn cỡ một giây và vài chục MB cấp phát, nên người cung cấp chỉ dịch ở lần
// gọi đầu (sync.OnceValues). Dùng đồng thời được; kho trả về không đổi. Lỗi là binary hỏng và lặp lại ở mọi lần gọi.
type Library func() (*sigma.Catalog, error)

// SigmaPrefix đứng đầu mã của mọi luật dịch từ Sigma. Cổng rời nháp xét theo mã, không theo nội dung: nó chặn nhầm lẫn,
// không chặn người cố ý chép luật sang mã khác (ADR-0058). Xuất ra để gói app đếm được luật lấy từ kho cho trang việc
// cần làm.
const SigmaPrefix = "sigma-"

// DetailUnprovenSigma là câu từ chối của cổng rời nháp. Trang đổi nó sang tiếng Việt, nên là hằng có tên.
const DetailUnprovenSigma = "This rule comes from SigmaHQ and has not fired on any of their samples. Keep it a draft, add a " +
	"tests entry with a raw log line under match that the rule catches, save it, then change the mode."

// Trần một trang của GET /v1/library. defaultLibraryPage cũng là số dòng một trang web.
const (
	defaultLibraryPage = 50
	maxLibraryPage     = 200
)

// SigmaLibrary đưa vào kho luật đi kèm, để RuleDesk liệt kê, thêm luật từ đó và biết luật nào đã kêu trên mẫu thật.
// Không có nó thì không có trang kho, và luật Sigma chỉ rời nháp được bằng mẫu của người dùng.
func SigmaLibrary(library Library) RuleDeskOption {
	return func(d *RuleDesk) { d.library = library }
}

// LibraryFilter chọn luật của kho; trường rỗng là không lọc theo nó.
type LibraryFilter struct {
	LogSource string // đúng chữ của Entry.LogSource
	Technique string // mã ATT&CK; mã cha khớp cả kỹ thuật con
	Level     string // info, low, medium, high, critical
	Cursor    string // mã luật đứng cuối trang trước
	Limit     int    // 0 là mặc định; người gọi đã kiểm trần
}

// LibraryEntry là một luật của kho trong danh sách. Thêm trường JSON được, đổi hay bỏ thì sang /v2.
type LibraryEntry struct {
	RuleID    string   `json:"rule_id"`
	Name      string   `json:"name"`
	Severity  string   `json:"severity"`
	LogSource string   `json:"log_source"`
	Technique []string `json:"technique"`
	Author    string   `json:"author"`
	Reference string   `json:"reference"`
	License   string   `json:"license"`
	// Verified: đã kêu trên mẫu thật của SigmaHQ, nên rời nháp được mà không cần mẫu của người dùng.
	Verified bool `json:"verified"`
	// Unchecked: tên trường của luật không được máy kiểm; tên sai thì luật không bao giờ kêu.
	Unchecked bool `json:"unchecked_fields"`
	// Added: siem.rules đã có luật mang mã này. false cả khi không đọc được bảng luật.
	Added bool `json:"added"`
}

// LibraryPage là một trang của kho.
type LibraryPage struct {
	Release    string         `json:"release"`
	Total      int            `json:"total"` // số luật qua bộ lọc, mọi trang
	Rules      []LibraryEntry `json:"rules"`
	NextCursor string         `json:"next_cursor"` // rỗng ở trang cuối

	// LogSources là mọi loại log có trong kho, cho ô chọn của trang. Không vào JSON.
	LogSources []string `json:"-"`
}

// LibraryRule là một luật của kho cùng tệp siem-go sẽ được thêm.
type LibraryRule struct {
	LibraryEntry
	Source     string   `json:"source"`
	Notes      []string `json:"notes"` // chỗ luật dịch khớp khác bản gốc hay thiếu dữ liệu
	LicenseURL string   `json:"license_url"`
}

// UpstreamChange là câu truy vấn của một luật lúc được thêm và câu của cùng mã trong kho đang đi kèm, khi hai câu khác
// nhau. Bản của người dùng không bị đụng.
type UpstreamChange struct{ Added, Library string }

// catalog trả kho đã dịch, hay lỗi của RuleDesk khi không có kho (404) hoặc kho hỏng (503).
func (d *RuleDesk) catalog() (*sigma.Catalog, error) {
	if d.library == nil {
		return nil, refused(noLibraryRule())
	}
	c, err := d.library()
	if err != nil {
		return nil, refused(&apiError{
			status: http.StatusServiceUnavailable, kind: contract.ProblemUnavailable, title: "The rule library cannot be read",
			detail: "The library shipped with this build is broken; see the log of the api process", cause: err,
		})
	}
	return c, nil
}

// noLibraryRule là 404 của một mã không có trong kho.
func noLibraryRule() *apiError {
	return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such rule in the library"}
}

// added trả mã những luật đang có trong bảng. Đọc không được thì trả tập rỗng: kho nằm trong binary nên vẫn xem được khi
// PostgreSQL chết, chỉ mất dấu "đã thêm" (LLD 13 mục 6).
func (d *RuleDesk) added(ctx context.Context) map[string]bool {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	out := map[string]bool{}
	rules, err := d.rules.List(ctx)
	if err != nil {
		return out
	}
	for _, r := range rules {
		out[r.ID] = true
	}
	return out
}

// libraryEntry đổi một luật đã dịch thành dòng của danh sách.
func libraryEntry(c *sigma.Catalog, r sigma.Rule, added map[string]bool) LibraryEntry {
	return LibraryEntry{
		RuleID: r.ID, Name: r.Title, Severity: r.Level, LogSource: r.LogSource,
		// append vào slice rỗng: nil thành [] trong JSON.
		Technique: append([]string{}, r.Techniques...), Author: r.Author, Reference: r.Reference, License: c.Pin().License,
		Verified: c.Verified(r.ID), Unchecked: r.Passthrough, Added: added[r.ID],
	}
}

// matches báo luật r qua bộ lọc f.
func (f LibraryFilter) matches(r sigma.Rule) bool {
	if f.LogSource != "" && r.LogSource != f.LogSource || f.Level != "" && r.Level != f.Level {
		return false
	}
	return f.Technique == "" || slices.ContainsFunc(r.Techniques, func(t string) bool {
		return t == f.Technique || strings.HasPrefix(t, f.Technique+".")
	})
}

// LibraryList trả một trang các luật dịch được của kho, xếp theo tên rồi mã. Con trỏ lạ là 400.
func (d *RuleDesk) LibraryList(ctx context.Context, f LibraryFilter) (LibraryPage, error) {
	c, err := d.catalog()
	if err != nil {
		return LibraryPage{}, err
	}
	var all, found []sigma.Rule
	sources := map[string]bool{}
	for _, e := range c.Entries() {
		if e.Skip != nil {
			continue
		}
		all = append(all, e.Rule)
		sources[e.Rule.LogSource] = true
	}
	// Xếp cả kho chứ không chỉ phần đã lọc: con trỏ là một mã luật, nên nó phải tìm được cả khi bộ lọc vừa đổi.
	slices.SortFunc(all, func(a, b sigma.Rule) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)), cmp.Compare(a.ID, b.ID))
	})
	start := 0
	if f.Cursor != "" {
		i := slices.IndexFunc(all, func(r sigma.Rule) bool { return r.ID == f.Cursor })
		if i < 0 {
			return LibraryPage{}, refused(badParameter("Unknown cursor: start again from the first page"))
		}
		start = i + 1
	}
	page := LibraryPage{Release: c.Pin().Release, Rules: []LibraryEntry{}}
	for i, r := range all {
		if !f.matches(r) {
			continue
		}
		page.Total++
		if i >= start {
			found = append(found, r)
		}
	}
	limit := cmp.Or(f.Limit, defaultLibraryPage)
	if len(found) > limit {
		found, page.NextCursor = found[:limit], found[limit-1].ID
	}
	added := d.added(ctx)
	for _, r := range found {
		page.Rules = append(page.Rules, libraryEntry(c, r, added))
	}
	for name := range sources {
		page.LogSources = append(page.LogSources, name)
	}
	slices.Sort(page.LogSources)
	return page, nil
}

// LibraryGet trả luật id của kho cùng tệp siem-go của nó.
func (d *RuleDesk) LibraryGet(ctx context.Context, id string) (LibraryRule, error) {
	c, err := d.catalog()
	if err != nil {
		return LibraryRule{}, err
	}
	r, ok := c.Rule(id)
	if !ok {
		return LibraryRule{}, refused(noLibraryRule())
	}
	return LibraryRule{
		LibraryEntry: libraryEntry(c, r, d.added(ctx)), Source: string(r.YAML), Notes: append([]string{}, r.Notes...),
		LicenseURL: c.Pin().LicenseURL,
	}, nil
}

// LibraryAdd thêm luật id của kho vào siem.rules ở chế độ nháp, qua đúng đường tạo luật: cùng quyền, kiểm toán, trần số
// luật và lời từ chối (mã đã có, mã đã gỡ, đủ trần).
func (d *RuleDesk) LibraryAdd(ctx context.Context, by Caller, id string) (RuleChange, error) {
	c, err := d.catalog()
	if err != nil {
		return RuleChange{}, err
	}
	r, ok := c.Rule(id)
	if !ok {
		return RuleChange{}, refused(noLibraryRule())
	}
	return d.Create(ctx, by, r.YAML)
}

// unprovenSigma báo rule là luật Sigma chưa được rời nháp: mã không nằm trong danh sách đã kêu trên mẫu thật, và tệp
// không có mẫu "match" dạng dòng thô nào chạy đạt (ADR-0058). Không đọc được kho hay không có bộ chạy mẫu thì coi như
// chưa được: cổng đóng khi không biết.
func (d *RuleDesk) unprovenSigma(file string, rule detect.Rule) bool {
	if !strings.HasPrefix(rule.ID, SigmaPrefix) {
		return false
	}
	if d.library != nil {
		if c, err := d.library(); err == nil && c.Verified(rule.ID) {
			return false
		}
	}
	if rule.Broken != nil {
		return true
	}
	rule.File = file
	samples, err := detect.RunSamples(rule, d.samples)
	return err != nil || !slices.ContainsFunc(samples, func(s detect.Sample) bool { return s.Raw && s.Match && s.Err == nil })
}

// unproven là 409 của cổng rời nháp; title nói việc nào không làm được.
func unproven(title string) *apiError {
	return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: title, detail: DetailUnprovenSigma}
}

// upstreamChange so câu của phiên bản 1 của luật id với câu trong kho đang đi kèm; nil khi giống nhau, khi luật không lấy
// từ kho (bản 1 không trỏ về SigmaHQ), hay khi không đọc được. versions xếp mới nhất trước.
func (d *RuleDesk) upstreamChange(id string, versions []detect.Revision) *UpstreamChange {
	if d.library == nil || !strings.HasPrefix(id, SigmaPrefix) || len(versions) == 0 {
		return nil
	}
	c, err := d.library()
	if err != nil {
		return nil
	}
	now, ok := c.Rule(id)
	if !ok {
		return nil
	}
	first := versions[len(versions)-1]
	added := detect.Stored{ID: id, Version: first.Version, Source: first.Source}.Rule()
	if added.Broken != nil || !strings.HasPrefix(added.Reference, c.Pin().Repository+"/") || added.Query == now.Query {
		return nil
	}
	return &UpstreamChange{Added: added.Query, Library: now.Query}
}
