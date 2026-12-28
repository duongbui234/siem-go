package auth

import (
	"slices"
	"time"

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
	Actor  string         // "truc-1", "key:truc-1/script-1"; đi vào cột actor của kiểm toán
	UserID uuid.UUID      // người; với khoá API là chủ của khoá
	KeyID  uuid.UUID      // khoá API đang dùng; zero khi là phiên đăng nhập
	Role   string         // tên vai trò, để trang web hiện. Kiểm quyền thì dùng Allows
	Scope  contract.Scope // nguồn được xem
	// TimeZone là múi giờ của bản cài (ADR-0048); rỗng là chưa khai, tức UTC. Nó đi cùng câu tra phiên nên đổi là trang
	// kế đã đúng. Khoá API lúc vào REST để rỗng, vì REST luôn viết giờ UTC; Current điền cả cho khoá, vì câu tìm chạy
	// nền tính hour(), weekday() theo múi giờ này.
	TimeZone string
	// MustChangePassword là người còn giữ mật khẩu đầu tiên do người khác đặt (LLD 09 mục 3.10). Họ không có quyền nào,
	// và bảng đường chỉ cho mở trang đổi mật khẩu và đăng xuất.
	MustChangePassword bool
	// MustEnroll là người mà vai trò đòi mã hai lớp (có users.write) mà chưa có (LLD 10 mục 3.1). Như
	// MustChangePassword: không quyền nào, và bảng đường chỉ cho mở các đường khai Setup.
	MustEnroll bool
	// HasTOTP là người đã đăng ký mã hai lớp, để trang "của tôi" hiện nút gỡ thay vì nút đăng ký.
	HasTOTP bool
	// NoPassword là người không dùng mật khẩu được nữa vì bản cài đăng nhập qua nhà cung cấp và họ không phải tài khoản
	// khẩn cấp (LLD 10 mục 3.6). Trang "của tôi" ẩn form đổi mật khẩu; đăng ký và gỡ mã hai lớp không hỏi mật khẩu.
	// Chỉ phiên đăng nhập mang nó.
	NoPassword bool

	mfaAt time.Time // lúc phiên này qua lớp hai; zero là chưa. Đổi mật khẩu giữ nó cho phiên mới
	// fresh và expires là của phiên: vừa đăng nhập trong freshFor, và hạn của phiên. Đăng ký mã không mật khẩu đòi
	// phiên còn mới và không cho phiên mới sống lâu hơn phiên đang dùng.
	fresh   bool
	expires time.Time
	perms   []Permission // riêng: chỉ gói này điền được
}

// UserPrincipal là người u đang giữ vai trò r. Người gọi đã kiểm rằng u được vào (phiên còn hạn, chưa bị khoá). Người
// còn phải đổi mật khẩu đầu tiên, hay vai trò đòi mã hai lớp mà u.NoSecondFactor, thì không mang quyền nào: quên chặn
// ở đâu đó thì chỗ đó vẫn từ chối.
func UserPrincipal(u User, r Role) Principal {
	p := Principal{
		Actor: u.Login, UserID: u.ID, Role: r.ID, Scope: r.Scope, MustChangePassword: u.MustChangePassword,
		HasTOTP: u.HasTOTP, MustEnroll: u.NoSecondFactor && requiresSecondFactor(r),
	}
	if !p.MustChangePassword && !p.MustEnroll {
		p.perms = r.Permissions()
	}
	return p
}

// requiresSecondFactor cho biết vai trò r có bắt buộc mã hai lớp không: mọi vai trò quản được người khác.
func requiresSecondFactor(r Role) bool { return r.Allows(UsersWrite) }

// CanGrant cho biết p có được đặt ai vào, hay lấy ai ra khỏi, vai trò r không (T-51): mọi quyền và mọi nguồn của r
// phải là thứ p đang có, và vai trò admin chỉ admin đụng được. Kiểm theo thứ sắp cho đi, không chỉ theo quyền của
// đường đã vào: đường đòi users.write, mà users.write không nói gì về việc cho được gì.
func (p Principal) CanGrant(r Role) bool {
	if r.ID == RoleAdmin && p.Role != RoleAdmin {
		return false
	}
	for _, perm := range r.perms {
		if !p.Allows(perm) {
			return false
		}
	}
	if p.Scope.All() {
		return true
	}
	// Vai trò không thấy nguồn nào thì ai cũng cho được; Covers coi tập rỗng là "không xem được" nên hỏi riêng.
	sources := r.Scope.Sources()
	return !r.Scope.All() && (len(sources) == 0 || p.Scope.Covers(sources))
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
