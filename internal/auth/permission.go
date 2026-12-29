// Package auth quản người dùng và vai trò của siem-go (LLD 07 mục 3.3, 3.5): ai được làm gì, được xem nguồn nào,
// mật khẩu và phiên đăng nhập của họ. Đây là gói duy nhất viết SQL lên siem.users, siem.roles và siem.sessions. Nó
// không đọc yêu cầu HTTP: cookie và trang là việc của gói web.
package auth

import (
	"slices"

	"github.com/duongbui234/siem-go/internal/contract"
)

// Permission là một việc mà vai trò có thể được làm. Chuỗi của nó nằm trong cột permissions của vai trò tự tạo, nên
// đổi tên một quyền là làm vai trò cũ mất quyền đó.
type Permission string

// Các quyền của bản này. Thêm quyền thì thêm vào đây, vào permissions và vào vai trò dựng sẵn nào cần nó.
const (
	AlertsRead   Permission = "alerts.read"   // xem cảnh báo trong phạm vi nguồn của mình
	AlertsTriage Permission = "alerts.triage" // nhận và đóng cảnh báo
	EventsSearch Permission = "events.search" // tìm sự kiện trong phạm vi nguồn của mình
	AuditRead    Permission = "audit.read"    // đọc nhật ký kiểm toán, gồm nguồn "audit" trong kho sự kiện
	// SearchesCancelAny cho huỷ câu tìm của người khác, khi một câu đang làm nghẽn máy. Không cho đọc kết quả của nó.
	SearchesCancelAny Permission = "searches.cancel_any"
	RulesRead         Permission = "rules.read"  // xem luật, mọi phiên bản và sức khoẻ của chúng
	RulesDraft        Permission = "rules.draft" // viết nháp và thử trên dữ liệu cũ
	// RulesPublish bật, tạm dừng và sửa luật đang canh. Chỉ có tác dụng khi vai trò xem được mọi nguồn (xem newRole).
	RulesPublish Permission = "rules.publish"
	// ExceptionsWrite tạo và tắt ngoại lệ. Như RulesPublish, chỉ có tác dụng khi vai trò xem được mọi nguồn.
	ExceptionsWrite Permission = "exceptions.write"
	SourcesRead     Permission = "sources.read" // xem nguồn trong phạm vi của mình và tình trạng gửi của chúng
	// SourcesWrite tạo, sửa nguồn, cấp và thu hồi token. Chỉ có tác dụng khi vai trò xem được mọi nguồn: token của một
	// nguồn là quyền viết log dưới tên nguồn đó.
	SourcesWrite Permission = "sources.write"
	HealthRead   Permission = "health.read" // xem siem-go đang hỏng hay mù chỗ nào; số theo nguồn vẫn theo phạm vi
	// APIKeysOwn tạo và thu hồi khoá API của chính mình, chỉ bằng phiên trình duyệt: khoá không tạo được khoá.
	APIKeysOwn Permission = "apikeys.own"
	// UsersWrite quản người, vai trò và khoá của người khác. Người có nó vẫn chỉ cho được thứ mình đang có (T-51).
	UsersWrite Permission = "users.write"
	// NotifyWrite khai kênh thông báo, gửi thử và xem tin đã gửi. Kênh nhận cảnh báo của MỌI nguồn, nên quyền này chỉ
	// có tác dụng khi vai trò xem được mọi nguồn (xem newRole).
	NotifyWrite Permission = "notify.write"
)

// Ba vai trò dựng sẵn. Dòng của chúng trong siem.roles để permissions rỗng: quyền lấy từ builtinPermissions.
const (
	RoleAdmin   = "admin"
	RoleAnalyst = "analyst"
	RoleViewer  = "viewer"
)

// permissions là mọi quyền bản này hiểu, theo thứ tự in ra. Quyền lạ đọc từ bảng (do bản mới hơn ghi, hay ai đó sửa
// tay) bị bỏ qua.
var permissions = []Permission{
	AlertsRead, AlertsTriage, EventsSearch, AuditRead, SearchesCancelAny, RulesRead, RulesDraft, RulesPublish, ExceptionsWrite,
	SourcesRead, SourcesWrite, HealthRead, APIKeysOwn, UsersWrite, NotifyWrite,
}

// needAllSources là quyền đổi thứ tác động lên mọi nguồn: người chỉ xem vài nguồn mà có chúng thì tắt được việc phát
// hiện trên nguồn họ không được thấy (T-56).
var needAllSources = []Permission{RulesPublish, ExceptionsWrite, SourcesWrite, NotifyWrite}

// builtinPermissions trả quyền của vai trò dựng sẵn id, và false khi bản này không có vai trò dựng sẵn tên đó. Quyền
// nằm trong mã chứ không trong bảng để bản sau thêm quyền thì admin có ngay, không cần migration.
func builtinPermissions(id string) ([]Permission, bool) {
	switch id {
	case RoleAdmin:
		return permissions, true
	case RoleAnalyst:
		return []Permission{AlertsRead, AlertsTriage, EventsSearch, RulesRead, RulesDraft, ExceptionsWrite, SourcesRead, HealthRead, APIKeysOwn}, true
	case RoleViewer:
		return []Permission{AlertsRead, EventsSearch, HealthRead}, true
	}
	return nil, false
}

// Role là một vai trò đọc từ bảng: tập quyền cộng tập nguồn được xem. Giá trị zero không có quyền nào và không thấy
// nguồn nào. Không đổi sau khi đọc, dùng chung giữa nhiều goroutine được.
type Role struct {
	ID      string
	Builtin bool           // dựng sẵn: không sửa được
	Scope   contract.Scope // nguồn được xem
	perms   []Permission   // riêng: chỉ gói này điền được, nên không ai tự cho mình quyền bằng cách dựng struct
}

// newRole dựng Role từ một dòng của siem.roles. stored là cột permissions, sources là cột source_ids (nil là mọi
// nguồn, như NULL trong bảng). Vai trò dựng sẵn lấy quyền từ mã và bỏ qua stored; dòng ghi builtin mà bản này không
// biết tên thì không có quyền nào, tức hỏng theo hướng từ chối.
//
// audit.read và nguồn nhật ký kiểm toán đi cùng nhau, theo cả hai chiều. Vai trò không xem được nguồn đó thì không có
// audit.read: trang kiểm toán hiện mọi dòng, nên mở nó là đưa họ tên mọi nguồn, câu tìm của người khác và điều kiện
// ngoại lệ (T-56). Vai trò không có audit.read thì nguồn đó biến khỏi Scope, nên cảnh báo làm từ nó cũng khuất.
func newRole(id string, stored, sources []string, builtin bool) Role {
	r := Role{ID: id, Builtin: builtin, Scope: contract.OnlySources(sources)}
	if sources == nil {
		r.Scope = contract.AllSources()
	}
	granted, _ := builtinPermissions(id)
	if !builtin {
		granted = nil
		for _, p := range permissions {
			if slices.Contains(stored, string(p)) {
				granted = append(granted, p)
			}
		}
	}
	for _, p := range granted {
		switch {
		case !r.Scope.All() && slices.Contains(needAllSources, p):
		case p == AuditRead && !r.Scope.Covers([]string{contract.AuditSource}):
		default:
			r.perms = append(r.perms, p)
		}
	}
	if !r.Allows(AuditRead) {
		r.Scope = r.Scope.WithoutAudit()
	}
	return r
}

// Allows cho biết vai trò có quyền p không.
func (r Role) Allows(p Permission) bool { return slices.Contains(r.perms, p) }

// Permissions trả bản sao danh sách quyền, theo thứ tự cố định.
func (r Role) Permissions() []Permission { return slices.Clone(r.perms) }
