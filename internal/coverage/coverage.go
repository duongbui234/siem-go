// Package coverage trả lời "kỹ thuật ATT&CK nào đang được canh thật" (ADR-0032, ADR-0059, LLD 13 mục 3.6): một kỹ thuật
// chỉ được tô khi có luật đang chạy mang nó và các trường luật đó cần đã thật sự tới trong 24 giờ.
//
// Gói có ba phần. Việc nền field-seen (job.go, store.go) ghi lại trường nào đã tới. Bảng kỹ thuật (attack.go) đọc từ
// tệp đi kèm. Phép tính (compute.go) là hàm thuần: luật, nhóm sự kiện đã thấy và bảng kỹ thuật vào, lưới ra. Gói không
// biết ClickHouse, luật lưu ở đâu hay ai đang xem: người gọi đưa vào và lọc quyền.
package coverage

import "time"

// Group là một nhóm sự kiện đã thấy: cùng nguồn, parser, lớp OCSF và kênh Windows, cùng những trường chúng mang. Việc
// field-seen nhận nó từ kho cho một quãng vừa vào kho; trang độ phủ nhận nó từ PostgreSQL cho 24 giờ gần nhất.
type Group struct {
	SourceID string
	Parser   string
	Class    uint32
	Channel  string    // unmapped.Channel; "" khi sự kiện không có khoá đó
	Fields   []string  // tên như câu truy vấn gõ: "user.name", "unmapped.EventID"
	LastSeen time.Time // giờ vào kho mới nhất
}
