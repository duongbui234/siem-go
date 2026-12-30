package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	shipped "github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/gate"
)

// Kho parser của trang "Parser" (LLD 11 mục 3.11). api không import content hay normalize (F-01), nên phần đổi kiểu nằm ở
// đây. Mọi việc ghi gọi đúng content.ParserStore với sáu cổng và để lại đúng dòng kiểm toán của `siemctl parser` (T-13).

var _ api.ParserStore = parserAdmin{}

// parserAdmin cài api.ParserStore trên pool siem_api. Dùng đồng thời được.
type parserAdmin struct{ db *pgxpool.Pool }

// store trả content.ParserStore trên db. db là pool hay giao dịch kiểm toán đang mở.
func (a parserAdmin) store(db content.DB) *content.ParserStore {
	return content.NewParserStore(db, normalize.ParserNames(), gate.Check)
}

// Parsers cài api.ParserStore. Cổng được chạy lại ở mỗi lần xem, nên bảng nói đúng về bản siem-go đang chạy, không phải
// về ngày parser được thêm.
func (a parserAdmin) Parsers(ctx context.Context) ([]api.ParserInfo, error) {
	store := a.store(a.db)
	added, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []api.ParserInfo
	for _, p := range normalize.Shipped() {
		if slices.ContainsFunc(added, func(x content.Parser) bool { return x.Name == p.Name }) {
			continue // bản của người vận hành thay nó
		}
		src, samples := shippedFiles(p.Name)
		info := api.ParserInfo{Name: p.Name, Version: p.Version, Shipped: true}
		if len(src) > 0 { // parser header syslog viết bằng Go không có tệp
			info.Gates = gatesOf(gate.Run(ctx, src, samples, nil))
		}
		out = append(out, info)
	}
	for _, p := range added {
		detail, err := a.detail(ctx, store, p)
		if err != nil {
			return nil, err
		}
		out = append(out, detail.ParserInfo)
	}
	return out, nil
}

// Parser cài api.ParserStore: parser của người vận hành, hay tệp đi kèm để chép ra sửa.
func (a parserAdmin) Parser(ctx context.Context, name string) (api.ParserDetail, error) {
	store := a.store(a.db)
	added, err := store.List(ctx)
	if err != nil {
		return api.ParserDetail{}, err
	}
	if i := slices.IndexFunc(added, func(p content.Parser) bool { return p.Name == name }); i >= 0 {
		return a.detail(ctx, store, added[i])
	}
	for _, p := range normalize.Shipped() {
		if p.Name != name {
			continue
		}
		src, samples := shippedFiles(name)
		out := api.ParserDetail{Name: name, Version: p.Version, Shipped: true, Source: string(src), Samples: string(samples)}
		if len(src) > 0 {
			out.Gates = gatesOf(gate.Run(ctx, src, samples, nil))
		}
		return out, nil
	}
	return api.ParserDetail{}, api.ErrNoParser
}

// detail đọc tệp, mẫu đang chạy của một parser người dùng và chạy cổng trên chúng.
func (a parserAdmin) detail(ctx context.Context, store *content.ParserStore, p content.Parser) (api.ParserDetail, error) {
	src, err := store.Source(ctx, p.Name)
	if err != nil {
		return api.ParserDetail{}, err
	}
	samples, err := store.Samples(ctx, p.Name)
	if err != nil {
		return api.ParserDetail{}, err
	}
	return api.ParserDetail{
		Name: p.Name, Version: p.Version, Revision: p.Revision, UpdatedAt: p.UpdatedAt,
		Gates:  gatesOf(gate.Run(ctx, []byte(src), []byte(samples), nil)),
		Source: src, Samples: samples,
	}, nil
}

// Try cài api.ParserStore. Tệp không biên dịch được thì chỉ có cổng, trong đó cổng 1 nói dòng sai.
func (a parserAdmin) Try(ctx context.Context, src, samples []byte, location *time.Location, lines [][]byte) (api.ParserTrial, error) {
	report := gate.Run(ctx, src, samples, nil)
	out := api.ParserTrial{Name: report.Name, Version: report.Version, Gates: gatesOf(report)}
	if report.Name == "" || len(lines) == 0 {
		return out, nil
	}
	tried, err := normalize.Trial(ctx, src, location, time.Now(), lines)
	if err != nil {
		return api.ParserTrial{}, err
	}
	out.Lines = make([]api.TrialResult, 0, len(tried))
	for i, t := range tried {
		out.Lines = append(out.Lines, trialResults(string(lines[i]), t)...)
	}
	return out, nil
}

// trialResults đổi kết quả thử dòng line thành các mục của trang: một mục, hay một mục mỗi sự kiện khi dòng được tách,
// nhiều nhất api.MaxTrialParts mục.
func trialResults(line string, t normalize.TrialLine) []api.TrialResult {
	r := api.TrialResult{Line: line, Panicked: t.Panicked}
	switch t.Skipped {
	case normalize.SkipDropped:
		r.Skipped = api.TrialDropped
	case normalize.SkipSampled:
		r.Skipped = api.TrialSampled
	case normalize.SkipNone:
	}
	events := t.Events()
	if len(events) == 0 {
		return []api.TrialResult{r}
	}
	out := make([]api.TrialResult, 0, min(len(events), api.MaxTrialParts))
	for i, ev := range events[:cap(out)] {
		one := r
		if t.Children != nil {
			one.Part, one.Parts = i+1, len(events)
		}
		one.Event, one.Unmapped, one.ParseError = indented(ev.GetOcsfJson()), indented([]byte(ev.GetUnmappedJson())), ev.GetParseError()
		out = append(out, one)
	}
	return out
}

// Add cài api.ParserStore.
func (a parserAdmin) Add(ctx context.Context, by api.Caller, src, samples []byte) (api.ParserInfo, error) {
	return a.write(ctx, by, api.ActionParserAdd, "", src, samples)
}

// Update cài api.ParserStore.
func (a parserAdmin) Update(ctx context.Context, by api.Caller, name string, src, samples []byte) (api.ParserInfo, error) {
	return a.write(ctx, by, api.ActionParserUpdate, name, src, samples)
}

// write thêm hay sửa một parser cùng dòng kiểm toán trong một giao dịch. want khác rỗng là id tệp phải khai. Kiểm toán ghi
// băm của tệp và mẫu như siemctl, để đối được tệp đang chạy với tệp đã duyệt (T-13). Lưu lại đúng nội dung đang chạy thì
// không đổi gì và không thêm dòng.
func (a parserAdmin) write(ctx context.Context, by api.Caller, action, want string, src, samples []byte) (api.ParserInfo, error) {
	name, _, err := normalize.CheckParser(src)
	if err != nil {
		return api.ParserInfo{}, &api.ParserError{Msg: err.Error()}
	}
	if want != "" && name != want {
		return api.ParserInfo{}, &api.ParserError{Msg: "the file declares id " + name + ", not " + want + "; add it as a new parser instead"}
	}
	var saved content.Parser
	unchanged := false
	sum, samplesSum := sha256.Sum256(src), sha256.Sum256(samples)
	err = audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		e := audit.Entry{Actor: by.Actor, Action: action, Object: name, Result: audit.OK, ClientIP: by.ClientIP, RequestID: by.RequestID}
		var err error
		if action == api.ActionParserAdd {
			saved, err = a.store(tx).Add(ctx, src, samples)
		} else {
			saved, err = a.store(tx).Update(ctx, src, samples)
		}
		if errors.Is(err, content.ErrUnchanged) {
			unchanged = true
			return e, audit.ErrNoChange
		}
		e.Detail = map[string]any{
			"version": saved.Version, "revision": saved.Revision,
			"sha256": hex.EncodeToString(sum[:]), "samples_sha256": hex.EncodeToString(samplesSum[:]),
		}
		return e, err
	})
	switch {
	case unchanged:
		return api.ParserInfo{}, &api.ParserError{Msg: content.ErrUnchanged.Error(), Conflict: true}
	case errors.Is(err, content.ErrInvalid):
		return api.ParserInfo{}, &api.ParserError{Msg: err.Error()}
	case errors.Is(err, content.ErrShipped), errors.Is(err, content.ErrExists), errors.Is(err, content.ErrTooMany):
		return api.ParserInfo{}, &api.ParserError{Msg: err.Error(), Conflict: true}
	case errors.Is(err, content.ErrUnknown):
		return api.ParserInfo{}, api.ErrNoParser
	case err != nil:
		return api.ParserInfo{}, err
	}
	return api.ParserInfo{Name: saved.Name, Version: saved.Version, Revision: saved.Revision, UpdatedAt: saved.UpdatedAt}, nil
}

// shippedFiles trả tệp và mẫu của parser đi kèm name, nil khi parser đó viết bằng Go.
func shippedFiles(name string) (src, samples []byte) {
	src, _ = shipped.Parsers.ReadFile("parsers/" + name + ".yaml")
	samples, _ = shipped.Parsers.ReadFile("parsers/samples/" + name + ".ndjson")
	return src, samples
}

// gatesOf đổi báo cáo của sáu cổng sang kiểu của api.
func gatesOf(r gate.Report) []api.ParserGate {
	out := make([]api.ParserGate, len(r.Results))
	for i, g := range r.Results {
		out[i] = api.ParserGate{Number: g.Number, Title: g.Title, Problems: g.Problems, More: g.Dropped(), Note: g.Note}
	}
	return out
}

// indented trả JSON thụt lề để đọc, rỗng khi không có gì. JSON hỏng thì trả nguyên chữ: trang vẫn phải cho xem thứ đã ra.
func indented(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return string(raw)
	}
	return out.String()
}
