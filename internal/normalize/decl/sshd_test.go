package decl_test

import "testing"

// TestSshd_SpacedUser_T67: tên đăng nhập có dấu cách, hay chép cả một đoạn " from <địa chỉ>", vẫn ra đúng một lần đăng
// nhập hỏng mang địa chỉ thật. Sai ở đây là dò mật khẩu thoát luật, hay đổ tội cho địa chỉ khác.
func TestSshd_SpacedUser_T67(t *testing.T) {
	p := compile(t, shippedSource(t, "sshd"))
	for _, tt := range []struct{ msg, user string }{
		{"Failed password for invalid user a b from 45.9.1.2 port 51234 ssh2", "a b"},
		{"Failed password for x from 10.0.0.1 port 22 ssh2 from 45.9.1.2 port 51234 ssh2", "x from 10.0.0.1 port 22 ssh2"},
		{"Invalid user y from 10.0.0.1 port 22 from 45.9.1.2 port 51234", "y from 10.0.0.1 port 22"},
	} {
		ev, err := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[1]: "+tt.msg))
		if err != nil || ev.StatusID != 2 || ev.User == nil || ev.User.Name != tt.user ||
			ev.SrcEndpoint == nil || ev.SrcEndpoint.IP != "45.9.1.2" || ev.SrcEndpoint.Port != 51234 {
			t.Errorf("%q: %+v user %+v src %+v, %v", tt.msg, ev, ev.User, ev.SrcEndpoint, err)
		}
	}
	// ID của chứng chỉ do người gửi đặt và đứng sau địa chỉ thật: không dòng publickey nào được đọc địa chỉ từ đó, kể cả
	// khi tên có dấu cách. Không đọc được thì dòng vào kho nguyên văn.
	for _, user := range []string{"root", "a b"} {
		ev, err := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[1]: Failed publickey for "+user+
			" from 45.9.1.2 port 51234 ssh2: ED25519-CERT SHA256:x ID y from 10.0.0.1 port 22 ssh2"))
		if err == nil && ev.SrcEndpoint != nil && ev.SrcEndpoint.IP != "45.9.1.2" {
			t.Errorf("publickey của %q: lấy địa chỉ giả %q", user, ev.SrcEndpoint.IP)
		}
	}
}
