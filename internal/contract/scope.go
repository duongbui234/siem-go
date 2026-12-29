package contract

import "slices"

// AuditSource là mã nguồn của bản sao nhật ký kiểm toán trong kho sự kiện (LLD 10 mục 3.13). Tên này bị giữ chỗ: không
// nguồn log nào đăng ký được nó. Chỉ người có quyền audit.read thấy nguồn này và những gì làm nên từ nó.
const AuditSource = "audit"

// Scope là tập nguồn log mà một người, hay một token, được xem (LLD 07 mục 3.3). Mọi câu đọc và đổi dữ liệu theo
// nguồn nhận nó làm tham số bắt buộc.
//
// Giá trị zero KHÔNG thấy gì: chỗ nào quên điền thì thiếu dữ liệu, không lộ dữ liệu. Hai trường là riêng, nên gói
// khác không dựng được một Scope "mọi nguồn" bằng cách gõ tay struct, mà phải gọi AllSources, chỗ tìm ra được
// bằng một lần grep. Không đổi sau khi tạo, dùng chung giữa nhiều goroutine được.
type Scope struct {
	all     bool
	noAudit bool // chỉ có nghĩa khi all: mọi nguồn trừ AuditSource
	sources []string
}

// AllSources trả Scope thấy mọi nguồn, kể cả nguồn tạo sau này.
func AllSources() Scope { return Scope{all: true} }

// OnlySources trả Scope chỉ thấy các nguồn có tên trong ids. ids rỗng hay nil thì không thấy gì, không phải thấy
// tất cả. Danh sách được sao chép, nên người gọi sửa slice của mình sau đó không nới được quyền.
func OnlySources(ids []string) Scope { return Scope{sources: slices.Clone(ids)} }

// WithoutAudit trả Scope này bớt đi nguồn nhật ký kiểm toán, cho người không có audit.read (LLD 10 mục 3.13). Người xem
// mọi nguồn vẫn là "mọi nguồn" với All: nhật ký kiểm toán không phải log của ai, nên thiếu nó không lấy đi quyền đổi luật
// hay ngoại lệ. Không đổi s.
func (s Scope) WithoutAudit() Scope {
	return Scope{
		all: s.all, noAudit: s.all,
		sources: slices.DeleteFunc(slices.Clone(s.sources), func(id string) bool { return id == AuditSource }),
	}
}

// All cho biết Scope có thấy mọi nguồn log không, kể cả nguồn tạo sau này. Đúng cả khi Except không rỗng.
func (s Scope) All() bool { return s.all }

// Except trả các nguồn bị loại khỏi "mọi nguồn"; rỗng khi không loại gì, và không bao giờ nil, cùng lý do với Sources.
// Chỉ có nghĩa khi All.
func (s Scope) Except() []string {
	if s.noAudit {
		return []string{AuditSource}
	}
	return []string{}
}

// Sources trả bản sao danh sách nguồn được xem; rỗng khi All (lúc đó đừng nhìn nó) và khi không thấy gì. Không
// bao giờ trả nil: nil vào SQL thành NULL, mà so với NULL thì ra NULL chứ không ra sai.
func (s Scope) Sources() []string {
	return append([]string{}, s.sources...)
}

// Covers cho biết người mang Scope này có được xem một đối tượng góp từ các nguồn ids không: phải được xem TẤT CẢ
// (ca nano số 16), vì một cảnh báo từ hai nguồn mang dữ liệu của cả hai. Đối tượng không ghi nguồn nào thì chỉ
// Scope "mọi nguồn" xem được: tập rỗng nằm trong mọi tập, để nó lọt là lộ cho người không được gì.
//
// "Mọi nguồn" trừ nhật ký kiểm toán thì không xem được đối tượng nào có góp từ nhật ký kiểm toán.
//
// Câu SQL lọc cảnh báo phải nói đúng điều này; hàm này là bản đối chiếu bằng Go của nó.
func (s Scope) Covers(ids []string) bool {
	if s.all {
		return !s.noAudit || !slices.Contains(ids, AuditSource)
	}
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if !slices.Contains(s.sources, id) {
			return false
		}
	}
	return true
}
