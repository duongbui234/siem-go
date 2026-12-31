package query

import (
	"slices"
	"strings"
)

// Sources là tập nguồn mà một lần chạy được đọc. Nó đi riêng, không trộn vào câu của người dùng, nên không cách viết
// câu nào nới được nó: kho nhận nó thành điều kiện trên source_id, và Run lọc lại đúng như vậy. So từng byte, không
// gập hoa thường như phép "=" của câu.
//
// Giá trị zero KHÔNG đọc được gì: chỗ nào quên đặt thì thiếu dữ liệu, không lộ dữ liệu. Muốn mọi nguồn thì phải gọi
// AllSources, chỗ tìm ra được bằng một lần grep. Không đổi sau khi tạo, dùng chung giữa nhiều goroutine được.
type Sources struct {
	all    bool
	only   []string // chỉ dùng khi !all
	except []string // nguồn bị loại khỏi "mọi nguồn"; với tập theo tên chỉ Without ghi vào, để nhớ đã bỏ tín hiệu
	// counting: only là phạm vi ĐẾM của hệ thống, không phải giới hạn quyền (xem CountingSources).
	counting bool
}

// AllSources là mọi nguồn, kể cả nguồn tạo sau này, trừ các nguồn except.
func AllSources(except ...string) Sources { return Sources{all: true, except: slices.Clone(except)} }

// OnlySources là đúng các nguồn ids. ids rỗng hay nil thì không nguồn nào.
func OnlySources(ids []string) Sources { return Sources{only: slices.Clone(ids)} }

// CountingSources là đúng các nguồn ids, do chính siem-go đếm: phạm vi đếm, không phải giới hạn quyền. Khác OnlySources ở
// một điểm: câu đọc first_seen_* chạy được với nó. Đếm lại cảnh báo đã đóng cần điều đó, vì luật chạy bằng quyền mọi nguồn
// và chỉ việc ĐẾM bị thu về các nguồn của cảnh báo; câu trả lời của first_seen vẫn tính trên mọi nguồn như lần đầu. Không
// dùng cho câu của người: quyền của người đến từ AllSources hay OnlySources.
func CountingSources(ids []string) Sources { return Sources{only: slices.Clone(ids), counting: true} }

// Without trả tập s bớt đi các nguồn ids, cho người đọc phải bỏ thêm nguồn trên phạm vi đã có. Bớt FindingsSource là
// không đọc tín hiệu nào, kể cả tín hiệu làm từ nguồn còn trong tập: luật đếm sự kiện, không đếm lần khớp. Không đổi s.
func (s Sources) Without(ids ...string) Sources {
	out := Sources{all: s.all, except: append(slices.Clone(s.except), ids...), counting: s.counting}
	if !s.all {
		out.only = slices.DeleteFunc(slices.Clone(s.only), func(id string) bool { return slices.Contains(ids, id) })
	}
	return out
}

// SkipsFindings cho biết tập không đọc tín hiệu nào cả. Kho phải theo nó, vì với tập theo tên thì tín hiệu được xét theo
// nguồn gốc chứ không theo tên "findings" trong danh sách.
func (s Sources) SkipsFindings() bool { return slices.Contains(s.except, FindingsSource) }

// FindingsSource là nguồn của tín hiệu mà luật sinh ra (ADR-0036 mục 5). Tên này bị giữ chỗ: không nguồn log nào
// đăng ký được nó. Nó đứng ở đây vì mọi chỗ phải đối xử riêng với tín hiệu (quyền xem, đếm nhanh, bộ lọc của luật)
// đều đã dùng query.
const FindingsSource = "findings"

// AuditSource là nguồn của bản sao nhật ký kiểm toán trong kho sự kiện (LLD 10 mục 3.13). Người đọc nó cần audit.read, và
// luật hay câu do máy viết chỉ đọc nó khi nêu đích danh. Cùng giá trị với contract.AuditSource: chép lại vì query không
// import gói nào của repo (INV-08); TestScope_AuditSourceMatchesQuery giữ cho hai bên khớp.
const AuditSource = "audit"

// Allows cho biết sự kiện của nguồn id, làm nên từ các nguồn origin, có được đọc không. origin chỉ dùng cho tín hiệu.
//
// Tín hiệu kể lại chuyện của những nguồn đã làm nên nó, nên ngoài việc không bị loại đích danh, người bị giới hạn phải
// được đọc MỌI nguồn gốc (ca nano số 16); ghi "findings" vào danh sách quyền không mở được gì. Tín hiệu không ghi nguồn
// gốc thì chỉ người không bị giới hạn gì xem được: đóng khi nghi ngờ.
func (s Sources) Allows(id string, origin []string) bool {
	if id != FindingsSource {
		return s.reads(id)
	}
	switch {
	case s.SkipsFindings():
		return false
	case s.all && len(s.except) == 0:
		return true
	}
	return len(origin) > 0 && !slices.ContainsFunc(origin, func(o string) bool { return !s.reads(o) })
}

// reads cho biết tên nguồn id có nằm trong tập không, chưa xét gì tới nguồn gốc của tín hiệu.
func (s Sources) reads(id string) bool {
	if s.all {
		return !slices.Contains(s.except, id)
	}
	return slices.Contains(s.only, id)
}

// CoversEverySource báo tập đọc được mọi nguồn log: không giới hạn theo tên, và nếu có loại thì chỉ loại dữ liệu của
// chính siem-go (findings, audit). Bảng first_seen gom đúng từ tập đó, nên chỉ người đọc được cả tập mới được hỏi nó. Tập
// của CountingSources cũng được: bên chạy có quyền mọi nguồn, chỉ đang đếm một phần.
func (s Sources) CoversEverySource() bool {
	return s.counting ||
		s.all && !slices.ContainsFunc(s.except, func(id string) bool { return id != FindingsSource && id != AuditSource })
}

// Restricted cho biết tập có chừa lại nguồn nào không. Kho dùng nó để quyết có cần đọc nguồn gốc của tín hiệu.
func (s Sources) Restricted() bool { return !s.all || len(s.except) > 0 }

// Only trả danh sách nguồn được đọc khi tập bị giới hạn theo tên; ok = false khi tập là "mọi nguồn" (xem Except).
// Danh sách không bao giờ nil, để vào SQL thành mảng rỗng chứ không thành NULL.
func (s Sources) Only() (ids []string, ok bool) {
	if s.all {
		return nil, false
	}
	return append([]string{}, s.only...), true
}

// Except trả các nguồn bị loại khỏi "mọi nguồn"; rỗng khi không loại nguồn nào. Chỉ có nghĩa khi Only trả ok = false.
func (s Sources) Except() []string { return slices.Clone(s.except) }

// Key là dấu của tập nguồn: hai tập đọc được đúng những thứ như nhau thì cùng dấu, khác một nguồn thì khác dấu. Dùng
// làm một phần khoá khi nhiều người dùng chung kết quả (dashboard, LLD 11b mục 2.6), nên nó dựng từ đúng những trường
// mà Allows đọc.
func (s Sources) Key() string {
	sorted := func(ids []string) string {
		c := slices.Clone(ids)
		slices.Sort(c)
		var b strings.Builder
		for _, id := range slices.Compact(c) {
			// Ghi cả độ dài: không tên nguồn nào ghép ra được dấu của hai tên khác.
			writeQuoted(&b, id)
		}
		return b.String()
	}
	if s.all {
		return "all-except:" + sorted(s.except)
	}
	return "only:" + sorted(s.only) + "except:" + sorted(s.except)
}
