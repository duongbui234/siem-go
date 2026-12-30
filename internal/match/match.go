// Package match là target matcher (LLD 12, ADR-0022): đọc events.norm, thử mỗi sự kiện qua các luật tức thời đang
// bật, ghi tín hiệu vào topic alert, chờ Kafka xác nhận rồi mới commit. jobs đọc topic đó và mở cảnh báo.
//
// Gói không biết PostgreSQL hay ClickHouse: app đưa vào tập luật đã biên dịch (Rules) và phép giải bản ghi (Decode).
// Phép khớp chạy bằng đúng bộ tính của package query trên đúng dạng chữ mà kho đưa lên (EventRow), nên "khớp lúc
// tới" và "tìm lại trong kho" không lệch được (INV-08).
package match

import (
	"slices"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/query"
)

// Rule là một luật tức thời đã biên dịch, phần matcher cần để khớp. Tên, mức độ, thực thể, khoảng gộp và chế độ là
// việc của jobs, đọc từ bảng luật theo đúng phiên bản ghi trong tín hiệu.
type Rule struct {
	// ID và Version đi vào tín hiệu và vào khoá của nó.
	ID      string
	Version uint32
	// Plan là câu đã biên dịch; phải là PerRow (chỉ bộ lọc, where, eval, lookup), và đã Bind khi nó tra bảng.
	Plan *query.Plan
	// Audit: câu gọi tên nguồn audit (source_id=audit). Chỉ luật như vậy mới được thấy bản sao nhật ký kiểm toán,
	// cùng quy tắc với luật theo lịch.
	Audit bool
	// Entity là các trường thực thể của luật. Chỉ trần tín hiệu dùng, để nhận ra thực thể mới; thực thể của cảnh báo do
	// jobs tính lại.
	Entity []query.Field
	// Copy là các bảng danh sách tải mà Plan đọc: dòng sự kiện đã khớp ở chúng đi theo tín hiệu, vì bảng đổi mỗi ngày
	// (ADR-0056). Rỗng với luật không đọc bảng nào như vậy.
	Copy []FeedTable

	copyNames []string // tên các bảng của Copy, dựng một lần cho Plan.Hits

	index int // chỗ của luật trong Set, để bộ ngắt tra trạng thái không qua map
	// lookups là bản của các bảng tra mà Plan đã gắn, ở dạng đi vào tín hiệu. NewSet dựng một lần; mọi tín hiệu của luật
	// dùng chung, không ai sửa.
	lookups []*alertv1.LookupUse
}

// FeedTable là một bảng mà dòng đã khớp của nó đi theo tín hiệu, cùng tên hai cột cần chép. Gói này không biết danh
// sách tải là gì: app nói bảng nào và cột nào.
type FeedTable struct {
	Name    string
	Sources string // cột tên các danh sách
	Added   string // cột ngày khoá vào bảng
}

// Set là tập luật matcher khớp trong một lô, xếp sẵn theo lớp OCSF để một sự kiện không phải thử luật của lớp
// khác. Không đổi sau khi dựng, nên đổi tập là dựng Set mới và thay ở ranh giới lô.
type Set struct {
	byClass  map[uint32][]*Rule // luật có điều kiện class_uid ở tầng ngoài cùng
	anyClass []*Rule            // luật không giới hạn lớp: thử trên mọi sự kiện
	rules    []*Rule            // mọi luật, theo Rule.index
}

// NewSet xếp rules vào Set. Set giữ bản sao của từng Rule, nên người gọi sửa slice của mình sau đó không ảnh
// hưởng. Luật mà hai điều kiện lớp trái nhau không nằm ở đâu cả: không sự kiện nào khớp được nó.
func NewSet(rules []Rule) *Set {
	s := &Set{byClass: map[uint32][]*Rule{}, rules: make([]*Rule, 0, len(rules))}
	for _, r := range rules {
		rule := &r
		rule.index, rule.lookups, rule.copyNames = len(s.rules), nil, nil
		for _, f := range rule.Copy {
			rule.copyNames = append(rule.copyNames, f.Name)
		}
		for _, u := range rule.Plan.TableUses() {
			rule.lookups = append(rule.lookups, &alertv1.LookupUse{Table: u.Table, Version: uint64(u.Version)}) //nolint:gosec // G115: số bản không âm
		}
		s.rules = append(s.rules, rule)
		classes, limited := rule.Plan.Classes()
		if !limited {
			s.anyClass = append(s.anyClass, rule)
			continue
		}
		// "class_uid IN (1,1)" không được làm luật bị thử hai lần trên một sự kiện.
		slices.Sort(classes)
		for _, c := range slices.Compact(classes) {
			s.byClass[c] = append(s.byClass[c], rule)
		}
	}
	return s
}

// Len trả số luật của tập.
func (s *Set) Len() int { return len(s.rules) }

// Match thêm vào out các luật khớp sự kiện row thuộc lớp class rồi trả slice mới, để người gọi dùng lại bộ nhớ
// giữa các sự kiện. row phải dựng bằng EventRow; Match chỉ ghi đè các cột động của nó.
//
// Nguồn findings không luật nào đọc: đó là tín hiệu mà jobs ghi ngược vào events.norm, khớp lại chúng là vòng lặp
// không có đáy. Nguồn audit chỉ luật gọi tên nó mới đọc. Dùng được từ nhiều goroutine, mỗi goroutine một row. Không ngắt
// luật hỏng: đó là việc của Service.
func (s *Set) Match(class uint32, row *query.Row, out []*Rule) []*Rule {
	return s.match(class, row, out, matchPlan)
}

// match là Match với phép thử eval cho từng luật, để Service chen bộ ngắt vào.
func (s *Set) match(class uint32, row *query.Row, out []*Rule, eval EvaluateFunc) []*Rule {
	source := row.Values[query.FieldSourceID]
	if source == query.FindingsSource {
		return out
	}
	audit := source == query.AuditSource
	for _, rules := range [2][]*Rule{s.byClass[class], s.anyClass} {
		for _, r := range rules {
			if (!audit || r.Audit) && eval(r, row) {
				out = append(out, r)
			}
		}
	}
	return out
}
