// Package match là target matcher (LLD 12, ADR-0022): đọc events.norm, thử mỗi sự kiện qua các luật tức thời đang
// bật, ghi tín hiệu vào topic alert, chờ Kafka xác nhận rồi mới commit. jobs đọc topic đó và mở cảnh báo.
//
// Gói không biết PostgreSQL hay ClickHouse: app đưa vào tập luật đã biên dịch (Rules) và phép giải bản ghi (Decode).
// Phép khớp chạy bằng đúng bộ tính của package query trên đúng dạng chữ mà kho đưa lên (EventRow), nên "khớp lúc
// tới" và "tìm lại trong kho" không lệch được (INV-08).
package match

import (
	"slices"

	"github.com/duongbui234/siem-go/internal/query"
)

// Rule là một luật tức thời đã biên dịch, phần matcher cần để khớp. Tên, mức độ, thực thể, khoảng gộp và chế độ là
// việc của jobs, đọc từ bảng luật theo đúng phiên bản ghi trong tín hiệu.
type Rule struct {
	// ID và Version đi vào tín hiệu và vào khoá của nó.
	ID      string
	Version uint32
	// Plan là câu đã biên dịch; phải là PerRow (chỉ bộ lọc, where, eval).
	Plan *query.Plan
	// Audit: câu gọi tên nguồn audit (source_id=audit). Chỉ luật như vậy mới được thấy bản sao nhật ký kiểm toán,
	// cùng quy tắc với luật theo lịch.
	Audit bool
}

// Set là tập luật matcher khớp trong một lô, xếp sẵn theo lớp OCSF để một sự kiện không phải thử luật của lớp
// khác. Không đổi sau khi dựng, nên đổi tập là dựng Set mới và thay ở ranh giới lô.
type Set struct {
	byClass  map[uint32][]*Rule // luật có điều kiện class_uid ở tầng ngoài cùng
	anyClass []*Rule            // luật không giới hạn lớp: thử trên mọi sự kiện
	n        int
}

// NewSet xếp rules vào Set. Set giữ bản sao của từng Rule, nên người gọi sửa slice của mình sau đó không ảnh
// hưởng. Luật mà hai điều kiện lớp trái nhau không nằm ở đâu cả: không sự kiện nào khớp được nó.
func NewSet(rules []Rule) *Set {
	s := &Set{byClass: map[uint32][]*Rule{}, n: len(rules)}
	for _, r := range rules {
		rule := &r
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
func (s *Set) Len() int { return s.n }

// Match thêm vào out các luật khớp sự kiện row thuộc lớp class rồi trả slice mới, để người gọi dùng lại bộ nhớ
// giữa các sự kiện. row phải dựng bằng EventRow; Match chỉ ghi đè các cột động của nó.
//
// Nguồn findings không luật nào đọc: đó là tín hiệu mà jobs ghi ngược vào events.norm, khớp lại chúng là vòng lặp
// không có đáy. Nguồn audit chỉ luật gọi tên nó mới đọc. Dùng được từ nhiều goroutine, mỗi goroutine một row.
func (s *Set) Match(class uint32, row *query.Row, out []*Rule) []*Rule {
	source := row.Values[query.FieldSourceID]
	if source == query.FindingsSource {
		return out
	}
	audit := source == query.AuditSource
	for _, rules := range [2][]*Rule{s.byClass[class], s.anyClass} {
		for _, r := range rules {
			if (!audit || r.Audit) && r.Plan.MatchRow(row) {
				out = append(out, r)
			}
		}
	}
	return out
}
