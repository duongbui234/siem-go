package query

import "slices"

// Sources là tập nguồn mà một lần chạy được đọc. Nó đi riêng, không trộn vào câu của người dùng, nên không cách viết
// câu nào nới được nó: kho nhận nó thành điều kiện trên source_id, và Run lọc lại đúng như vậy. So từng byte, không
// gập hoa thường như phép "=" của câu.
//
// Giá trị zero KHÔNG đọc được gì: chỗ nào quên đặt thì thiếu dữ liệu, không lộ dữ liệu. Muốn mọi nguồn thì phải gọi
// AllSources, chỗ tìm ra được bằng một lần grep. Không đổi sau khi tạo, dùng chung giữa nhiều goroutine được.
type Sources struct {
	all    bool
	only   []string // chỉ dùng khi !all
	except []string // chỉ dùng khi all
}

// AllSources là mọi nguồn, kể cả nguồn tạo sau này, trừ các nguồn except.
func AllSources(except ...string) Sources { return Sources{all: true, except: slices.Clone(except)} }

// OnlySources là đúng các nguồn ids. ids rỗng hay nil thì không nguồn nào.
func OnlySources(ids []string) Sources { return Sources{only: slices.Clone(ids)} }

// FindingsSource là nguồn của tín hiệu mà luật sinh ra (ADR-0036 mục 5). Tên này bị giữ chỗ: không nguồn log nào
// đăng ký được nó. Nó đứng ở đây vì mọi chỗ phải đối xử riêng với tín hiệu (quyền xem, đếm nhanh, bộ lọc của luật)
// đều đã dùng query.
const FindingsSource = "findings"

// Allows cho biết sự kiện của nguồn id, làm nên từ các nguồn origin, có được đọc không. origin chỉ dùng cho tín hiệu.
//
// Tín hiệu kể lại chuyện của những nguồn đã làm nên nó, nên ngoài việc không bị loại đích danh, người bị giới hạn phải
// được đọc MỌI nguồn gốc (ca nano số 16); ghi "findings" vào danh sách quyền không mở được gì. Tín hiệu không ghi nguồn
// gốc thì chỉ người không bị giới hạn gì xem được: đóng khi nghi ngờ.
func (s Sources) Allows(id string, origin []string) bool {
	if id != FindingsSource {
		return s.reads(id)
	}
	if s.all {
		if len(s.except) == 0 {
			return true
		}
		if !s.reads(id) {
			return false
		}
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

// Except trả các nguồn bị loại khỏi "mọi nguồn"; rỗng khi không loại nguồn nào hay khi tập giới hạn theo tên.
func (s Sources) Except() []string { return slices.Clone(s.except) }
