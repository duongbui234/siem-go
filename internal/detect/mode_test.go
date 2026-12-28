package detect_test

import (
	"testing"

	"github.com/duongbui234/siem-go/internal/detect"
)

// TestRuleMode_Transitions: cả mười sáu cặp chế độ, đúng bảng ở LLD 09 mục 3.2. Bảng viết lại ở đây bằng tay, để sửa mã mà
// quên đọc lại bảng thì bài đỏ.
func TestRuleMode_Transitions(t *testing.T) {
	t.Parallel()
	modes := []detect.Mode{detect.ModeDraft, detect.ModeRecord, detect.ModeAlert, detect.ModePaused}
	// Hàng là chế độ đang có, cột theo thứ tự của modes; "x" là đổi được.
	allowed := map[detect.Mode]string{
		detect.ModeDraft:  ".x..",
		detect.ModeRecord: "x.xx",
		detect.ModeAlert:  ".x.x",
		detect.ModePaused: ".xx.",
	}
	for _, from := range modes {
		for i, to := range modes {
			t.Run(string(from)+" sang "+string(to), func(t *testing.T) {
				t.Parallel()
				if got, want := from.CanBecome(to), allowed[from][i] == 'x'; got != want {
					t.Errorf("CanBecome = %v, muốn %v", got, want)
				}
			})
		}
	}
}

// TestRuleMode_Parse: bốn chữ được nhận, chữ khác thì không; chỉ record và alert chạy.
func TestRuleMode_Parse(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		text string
		ok   bool
		runs bool
	}{
		{"draft", true, false},
		{"record", true, true},
		{"alert", true, true},
		{"paused", true, false},
		{"", false, false},
		{"Alert", false, false},
		{"enabled", false, false},
	} {
		t.Run(tt.text, func(t *testing.T) {
			t.Parallel()
			mode, ok := detect.ParseMode(tt.text)
			if ok != tt.ok || mode.Runs() != tt.runs {
				t.Errorf("ParseMode(%q) = %q, %v; Runs %v", tt.text, mode, ok, mode.Runs())
			}
		})
	}
}
