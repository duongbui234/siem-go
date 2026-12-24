package query

import "testing"

// BenchmarkMatch đo phép lọc lại một dòng, việc Go làm tới một triệu lần cho một câu không đẩy hết
// được xuống kho. Câu có đủ loại phép so: số, địa chỉ, chữ gập hoa thường, so thứ tự, NOT, OR.
func BenchmarkMatch(b *testing.B) {
	p, err := Compile(`class_uid=3002 status_id=2 OR status_id=1 NOT user.name=Admin src_endpoint.ip=45.9.1.2 src_endpoint.port>1024`)
	if err != nil {
		b.Fatal(err)
	}
	var r Row
	r.Values[FieldClassUID] = "3002"
	r.Values[FieldStatusID] = "1"
	r.Values[FieldUserName] = "root"
	r.Values[FieldSrcIP] = "45.9.1.2"
	r.Values[FieldSrcPort] = "51234"
	b.ReportAllocs()
	for b.Loop() {
		if !match(p.Filter, &r) {
			b.Fatal("dòng phải khớp")
		}
	}
}
