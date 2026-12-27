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

// Allows cho biết sự kiện của nguồn id có được đọc không.
func (s Sources) Allows(id string) bool {
	if s.all {
		return !slices.Contains(s.except, id)
	}
	return slices.Contains(s.only, id)
}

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
