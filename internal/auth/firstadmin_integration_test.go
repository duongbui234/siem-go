//go:build integration

package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// TestFirstAdmin: quản trị đầu tiên phải đổi mật khẩu trong 72 giờ; đã có quản trị thì không đổi gì; reissue chỉ cấp
// lại cho người chưa đổi. Các bước chạy nối nhau trên một database, vì mỗi bước là "lần cài chạy lại".
func TestFirstAdmin(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w := newWorld(t) // có sẵn truc-1 là analyst, không có quản trị nào
	store := w.store
	// run sinh một mật khẩu mới rồi gọi FirstAdmin, như siemctl làm, và trả kết quả cùng mật khẩu đã đưa vào.
	run := func(login string, reissue bool) (auth.FirstAdminResult, logging.Secret, error) {
		t.Helper()
		password, hash, err := auth.NewFirstPassword(login)
		if err != nil {
			t.Fatal(err)
		}
		result, err := store.FirstAdmin(ctx, login, hash, reissue)
		return result, password, err
	}
	// signIn thử đăng nhập bằng password.
	signIn := func(ctx context.Context, login string, password logging.Secret) error {
		_, err := w.authn.Login(ctx, login, password, "", origin())
		return err
	}

	result, first, err := run("admin", true) // lần cài đầu cũng đặt reissue: chưa có ai thì vẫn là tạo
	if err != nil || result != auth.FirstAdminCreated {
		t.Fatalf("lần đầu = %v, %v; muốn tạo", result, err)
	}
	user, err := store.User(ctx, "admin")
	if err != nil || user.Role != auth.RoleAdmin || !user.MustChangePassword {
		t.Fatalf("user = %+v, %v; muốn quản trị phải đổi mật khẩu", user, err)
	}
	if left := time.Until(user.PasswordExpiresAt); left > auth.FirstPasswordLifetime || left < auth.FirstPasswordLifetime-time.Hour {
		t.Errorf("mật khẩu đầu còn hạn %s, muốn khoảng %s", left, auth.FirstPasswordLifetime)
	}
	if err := signIn(ctx, "admin", first); err != nil {
		t.Fatalf("đăng nhập bằng mật khẩu đầu: %v", err)
	}

	if result, second, err := run("admin", false); err != nil || result != auth.FirstAdminKept {
		t.Errorf("đã có quản trị = %v, %v; muốn giữ nguyên", result, err)
	} else if signIn(ctx, "admin", second) == nil {
		t.Error("giữ nguyên mà mật khẩu mới lại đăng nhập được")
	}
	// Bản cài chưa xong: lần trước có thể bị giết trước khi in, nên cấp lại và đóng phiên cũ.
	result, third, err := run("admin", true)
	if err != nil || result != auth.FirstAdminReissued {
		t.Fatalf("reissue = %v, %v; muốn cấp lại", result, err)
	}
	if signIn(ctx, "admin", first) == nil {
		t.Error("mật khẩu cũ vẫn dùng được sau khi cấp lại")
	}
	if err := signIn(ctx, "admin", third); err != nil {
		t.Errorf("mật khẩu cấp lại: %v", err)
	}
	var sessions int
	if err := w.admin.QueryRow(ctx, "SELECT count(*) FROM siem.sessions").Scan(&sessions); err != nil || sessions != 1 {
		t.Errorf("còn %d phiên, %v; muốn chỉ phiên của lần đăng nhập sau khi cấp lại", sessions, err)
	}
	// Người ta đã tự đặt mật khẩu: không bao giờ ghi đè.
	mine, hash, err := auth.NewFirstPassword("admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPassword(ctx, "admin", hash); err != nil {
		t.Fatal(err)
	}
	if result, _, err := run("admin", true); err != nil || result != auth.FirstAdminKept {
		t.Errorf("reissue sau khi đã đổi = %v, %v; muốn giữ nguyên", result, err)
	}
	if err := signIn(ctx, "admin", mine); err != nil {
		t.Errorf("mật khẩu tự đặt: %v", err)
	}

	// Tên đã thuộc về một người không phải quản trị, và không còn quản trị nào: báo lỗi, không nâng quyền người đó.
	if _, err := w.admin.Exec(ctx, "UPDATE siem.users SET role_id = $1 WHERE login = 'admin'", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if result, _, err := run("admin", true); !errors.Is(err, auth.ErrExists) || result != auth.FirstAdminKept {
		t.Errorf("tên đã bị người xem dùng = %v, %v; muốn ErrExists", result, err)
	}
}
