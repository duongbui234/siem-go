package auth

import "testing"

// TestMFATrusted: chỉ tin amr khi nó nói rõ đã dùng hai thứ: "mfa", hay mật khẩu cùng một thứ cầm trong tay hoặc trên
// người. Một lớp đơn lẻ, kể cả lớp mạnh, không đủ: nó chỉ nói "đã qua cái này", không nói còn gì nữa.
func TestMFATrusted(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		amr  []string
		want bool
	}{
		"thiếu amr":                  {nil, false},
		"rỗng":                       {[]string{}, false},
		"mfa":                        {[]string{"mfa"}, true},
		"mfa cùng cách khác":         {[]string{"pwd", "mfa"}, true},
		"chỉ mật khẩu":               {[]string{"pwd"}, false},
		"chỉ mã":                     {[]string{"otp"}, false},
		"chỉ khoá cứng":              {[]string{"hwk"}, false},
		"mật khẩu và mã":             {[]string{"pwd", "otp"}, true},
		"mật khẩu và khoá mềm":       {[]string{"swk", "pwd"}, true},
		"mật khẩu và vân tay":        {[]string{"pwd", "fpt"}, true},
		"mật khẩu và câu hỏi bí mật": {[]string{"pwd", "kba"}, false},
		"hai thứ không có mật khẩu":  {[]string{"otp", "sms"}, false},
		"viết hoa":                   {[]string{"MFA"}, false},
	} {
		if got := mfaTrusted(tt.amr); got != tt.want {
			t.Errorf("%s: mfaTrusted(%q) = %v, muốn %v", name, tt.amr, got, tt.want)
		}
	}
}
