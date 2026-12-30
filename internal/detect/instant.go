package detect

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này tính luật khớp từng sự kiện (LLD 09 mục 3.3): câu chỉ có bộ lọc, mỗi sự kiện khớp là một tín hiệu, còn cảnh
// báo gộp theo (luật, thực thể, cửa sổ) rồi theo thời gian nguội. Cửa sổ nằm sát nhau.

// matched tính luật r trên từng cửa sổ starts, xếp tăng dần: thêm vào res.Matches một tín hiệu chờ ghi cho mỗi sự kiện
// và vào res.Firings một lần khớp cho mỗi thực thể của mỗi cửa sổ, cả hai dưới trần một lần chạy. Cửa sổ quá trần số
// dòng kho được đọc thì phần cũ nhất của nó thành khoảng hở too_many_events, và việc canh coi luật là không phủ hết.
func (w windowEvaluator) matched(ctx context.Context, r Rule, starts []time.Time, res *Result) error {
	want := slices.Clone(r.entity)
	for _, e := range r.except {
		want = append(want, e.filter.Columns()...)
	}
	cut := newTrimmed()
	for _, start := range starts {
		over, firings, matches, err := w.window(ctx, r, start, want)
		limit, limited := errors.AsType[*query.LimitError](err)
		if err != nil && (!limited || limit.Limit != query.LimitRows) {
			return fmt.Errorf("match events of window %s: %w", start.Format(time.RFC3339), err)
		}
		if over.rows || limited {
			res.Gaps = append(res.Gaps, Gap{RuleID: r.ID, Kind: gapEventWindow, Reason: reasonTooManyEvents, From: start, To: start.Add(r.Window)})
			res.Limited = true
		}
		if over.entities {
			cut.full[start] = true
		}
		if over.matches {
			cut.windows[start] = true
		}
		// Cắt sau từng cửa sổ, nên bộ nhớ giữ không quá trần cộng một cửa sổ.
		res.Firings = append(res.Firings, firings...)
		if len(res.Firings) > maxAlertsPerRun {
			slices.SortFunc(res.Firings, newestFirst)
			var dropped []alert.Firing
			res.Firings, dropped = keep(res.Firings, maxAlertsPerRun, func(f alert.Firing) [32]byte { return ids.EntityHash(f.Entity) })
			for _, f := range dropped {
				cut.drop(ids.EntityHash(f.Entity), f.WindowStart)
			}
		}
		res.Matches = append(res.Matches, matches...)
		if len(res.Matches) > maxAlertsPerRun {
			slices.SortFunc(res.Matches, newestMatch)
			var dropped []Signal
			res.Matches, dropped = keep(res.Matches, maxAlertsPerRun, func(s Signal) [32]byte { return ids.EntityHash(s.Entity) })
			for _, s := range dropped {
				cut.drop(ids.EntityHash(s.Entity), s.WindowStart)
			}
		}
	}
	cut.record(r, res)
	return nil
}

// overflow là những trần mà một cửa sổ đã chạm.
type overflow struct {
	rows     bool // kho còn dòng sau trần số dòng được đọc
	entities bool // hơn maxAlertsPerRun thực thể: số dư không có cảnh báo lẫn tín hiệu
	matches  bool // có sự kiện khớp không thành tín hiệu chờ ghi
}

// window đọc các sự kiện khớp của một cửa sổ, mới nhất trước, và gom chúng. Kho đưa mới trước, nên giữ theo đúng thứ tự
// gặp đã là giữ theo ưu tiên: bộ nhớ không quá hai lần trần dù cửa sổ có triệu sự kiện. Cảnh báo đếm mọi sự kiện của
// thực thể, kể cả sự kiện bị ngoại lệ chặn (đếm lại khi gộp cũng vậy); chỉ khi mọi sự kiện đều bị chặn thì lần khớp mới
// bị chặn.
func (w windowEvaluator) window(ctx context.Context, r Rule, start time.Time, want []query.Field) (over overflow, firings []alert.Firing, matches []Signal, err error) {
	end := start.Add(r.Window)
	index := map[[32]byte]int{} // hash thực thể → chỗ trong firings
	var sources []map[string]bool
	extra := 0 // số tín hiệu không phải cái đầu của thực thể nó
	over.rows, err = query.Matches(ctx, w.events, r.Plan, query.TimeRange{From: start, To: end}, readable(r, w.sources),
		want, query.DefaultLimits().ScanRows, func(row *query.Row) {
			entity, empty := eventEntity(r.entity, row)
			hash := ids.EntityHash(entity)
			source, at := row.Values[query.FieldSourceID], row.Time
			blocked := r.blockedBy(row, entity)
			i, known := index[hash]
			if !known {
				if len(firings) == maxAlertsPerRun {
					over.entities = true
					return
				}
				i, index[hash] = len(firings), len(firings)
				firings = append(firings, alert.Firing{
					RuleID: r.ID, RuleVersion: r.Version, RuleName: r.Name, Severity: r.Severity, RuleQuery: r.Query,
					RuleAuthor: r.Author, RuleReference: r.Reference,
					Entity: entity, Cooldown: r.Cooldown, WindowStart: start, WindowEnd: end, LastEventTime: at, Exception: blocked,
				})
				sources = append(sources, map[string]bool{})
			}
			firings[i].EventCount++
			firings[i].FirstEventTime = at
			sources[i][source] = true
			if blocked == uuid.Nil {
				firings[i].Exception = uuid.Nil
			}
			switch {
			case !known:
			case extra < maxAlertsPerRun:
				extra++
			default:
				over.matches = true
				return
			}
			m := Signal{
				RuleID: r.ID, RuleVersion: r.Version, RuleName: r.Name, Severity: r.Severity, Entity: entity,
				WindowStart: start, WindowEnd: end, At: at, Count: 1, Origin: []string{source}, Exception: blocked,
				EmptyEntity: empty,
			}
			// Kho viết event_id đúng 32 ký tự hex.
			if _, err := hex.Decode(m.Event[:], []byte(row.Values[query.FieldEventID])); err == nil {
				matches = append(matches, m)
			}
		})
	for i := range firings {
		for source := range sources[i] {
			firings[i].SourceIDs = append(firings[i].SourceIDs, source)
		}
		slices.Sort(firings[i].SourceIDs)
	}
	return over, firings, matches, err
}

// EntityFields trả bản sao các trường làm thực thể của luật khớp từng sự kiện, cho matcher áp trần tín hiệu theo thực
// thể. Luật có stats trả rỗng.
func (r Rule) EntityFields() []query.Field { return slices.Clone(r.entity) }

// eventEntity trả thực thể của một sự kiện theo các trường fields. Mọi giá trị đều rỗng thì thực thể là chính event_id:
// mười máy cùng thiếu một trường không phải một thực thể, không được dồn vào một cảnh báo (ADR-0036 mục 2). empty nói
// đúng chuyện đó đã xảy ra, vì nhìn thực thể trả về thì không phân biệt được với luật lấy event_id làm thực thể.
func eventEntity(fields []query.Field, row *query.Row) (entity []ids.EntityField, empty bool) {
	out := make([]ids.EntityField, len(fields))
	empty = true
	for i, f := range fields {
		out[i] = ids.EntityField{Name: f.String(), Value: row.Values[f]}
		empty = empty && row.Values[f] == ""
	}
	if empty {
		return []ids.EntityField{{Name: query.FieldEventID.String(), Value: row.Values[query.FieldEventID]}}, true
	}
	return out, false
}

// blockedBy trả ngoại lệ đầu tiên của luật chặn sự kiện row, có thực thể là entity; uuid.Nil khi không cái nào. Ngoại lệ
// của riêng luật xét trên mọi trường của sự kiện. Ngoại lệ cho mọi luật chỉ xét trên entity, như ở luật có stats: trường
// nó nhắc mà thực thể không có thì nó không chặn (LLD 09 mục 3.5). Xét trên cả sự kiện thì một ngoại lệ viết để quét một
// luật lặng lẽ làm câm mọi luật khớp từng sự kiện có cùng trường.
func (r Rule) blockedBy(row *query.Row, entity []ids.EntityField) uuid.UUID {
	column := columns("", entity, 0)
	for _, e := range r.except {
		if e.anyRule && e.filter.Match(column) || !e.anyRule && e.filter.MatchEvent(&row.Values) {
			return e.id
		}
	}
	return uuid.Nil
}

// recountMatched là Recount của luật khớp từng sự kiện: đếm sự kiện khớp bộ lọc của từng thực thể trên từng quãng, cùng
// đường đọc và cùng cách gom thực thể với lần tính cửa sổ (INV-11). Quãng quá trần số dòng để nil.
func (w windowEvaluator) recountMatched(ctx context.Context, r Rule, spans []alert.Span) ([]*alert.Recount, error) {
	out := make([]*alert.Recount, len(spans))
	for i, s := range spans {
		wanted := ids.EntityHash(s.Entity)
		seen := map[string]bool{}
		var events int64
		cut, err := query.Matches(ctx, w.events, r.Plan, query.TimeRange{From: s.From, To: s.To}, countedSources(r, s.Only), r.entity,
			query.DefaultLimits().ScanRows, func(row *query.Row) {
				if entity, _ := eventEntity(r.entity, row); ids.EntityHash(entity) != wanted {
					return
				}
				events++
				seen[row.Values[query.FieldSourceID]] = true
			})
		limit, limited := errors.AsType[*query.LimitError](err)
		switch {
		case limited && limit.Limit == query.LimitRows, err == nil && cut:
			continue
		case err != nil:
			return nil, fmt.Errorf("count events of merged alerts: %w", err)
		case events == 0:
			continue
		}
		c := &alert.Recount{AlertID: s.AlertID, Events: events, Closed: s.Only != nil}
		for source := range seen {
			c.Sources = append(c.Sources, source)
		}
		slices.Sort(c.Sources)
		out[i] = c
	}
	return out, nil
}
