package auth

import (
	"slices"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/contract"
)

// Hai giá trị chỉ dùng trong bảng đường: chúng không phải quyền của vai trò nào.
const (
	SignedIn Permission = "signed-in" // chỉ cần biết là ai, không cần quyền nào
	Public   Permission = "public"    // ai cũng gọi được, kể cả chưa đăng nhập
)

// ValidPermission cho biết p có ghi được vào một đường không: một quyền bản này hiểu, SignedIn hay Public. Đường
// ghi giá trị lạ thì không ai vào được mà không ai biết vì sao, nên tiến trình từ chối khởi động.
func ValidPermission(p Permission) bool {
	return p == SignedIn || p == Public || slices.Contains(permissions, p)
}

// NewRole dựng Role từ đúng các cột của siem.roles: stored là permissions, sources là source_ids (nil là mọi nguồn),
// builtin là vai trò dựng sẵn (khi đó quyền lấy từ mã và stored bị bỏ qua). Store dùng nó khi đọc bảng; bài thử của
// gói khác dùng nó để dựng một vai trò bị giới hạn.
func NewRole(id string, stored, sources []string, builtin bool) Role {
	return newRole(id, stored, sources, builtin)
}

// Principal là người đứng sau một yêu cầu (LLD 07 mục 3.2). Giá trị zero là "chưa biết là ai": không có quyền nào và
// không thấy nguồn nào. Không đổi sau khi tạo.
type Principal struct {
	Actor  string         // "truc-1", "token:static"; đi vào cột actor của kiểm toán
	UserID uuid.UUID      // zero với token tĩnh
	Role   string         // tên vai trò, để trang web hiện; rỗng với token tĩnh. Kiểm quyền thì dùng Allows
	Scope  contract.Scope // nguồn được xem
	// TimeZone là múi giờ của bản cài để in giờ cho người này (ADR-0048); rỗng là chưa khai, tức UTC. Nó đi cùng câu
	// tra phiên nên đổi là trang kế đã đúng. Token tĩnh để rỗng: nó chỉ đi REST, nơi giờ luôn là UTC.
	TimeZone string
	perms    []Permission // riêng: chỉ gói này điền được
}

// UserPrincipal là người u đang giữ vai trò r. Người gọi đã kiểm rằng u được vào (phiên còn hạn, chưa bị khoá).
func UserPrincipal(u User, r Role) Principal {
	return Principal{Actor: u.Login, UserID: u.ID, Role: r.ID, Scope: r.Scope, perms: r.Permissions()}
}

// StaticTokenPrincipal là danh tính của token tĩnh api.token: đúng những gì token đó làm được trước khi có người
// dùng, tức xem, nhận và đóng cảnh báo của mọi nguồn. Kiểm toán ghi "token:static": biết là đóng bằng token, không
// biết ai cầm nó. Bỏ ở ticket thay nó bằng khoá API.
func StaticTokenPrincipal() Principal {
	return Principal{Actor: "token:static", Scope: contract.AllSources(), perms: []Permission{AlertsRead, AlertsTriage}}
}

// Known cho biết đã biết là ai chưa.
func (p Principal) Known() bool { return p.Actor != "" }

// Allows cho biết người này được vào một đường đòi perm không. Người chưa biết là ai chỉ vào được đường Public.
func (p Principal) Allows(perm Permission) bool {
	switch {
	case perm == Public:
		return true
	case !p.Known():
		return false
	case perm == SignedIn:
		return true
	}
	return slices.Contains(p.perms, perm)
}
