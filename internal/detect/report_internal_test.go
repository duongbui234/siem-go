package detect

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// TestMergeTruncated: trong một lô, các bản tin "bị cắt" của cùng một khoảng hở (luật, lý do, mốc đầu) thành một, lấy
// mốc cuối, số đã bỏ lớn nhất và quãng giờ sự kiện rộng nhất, tức đúng điều mà ghi lần lượt từng bản cho ra. Bản tin
// khác khoá hay khác loại giữ nguyên, đúng thứ tự: thứ tự của "ngắt" và "bật lại" đổi trạng thái luật.
func TestMergeTruncated(t *testing.T) {
	t.Parallel()
	at := func(s int) time.Time { return time.Date(2026, 12, 30, 7, 0, s, 0, time.UTC) }
	cut := func(rule string, from, to int, dropped uint64, eventFrom, eventTo time.Time) Report {
		return Report{
			RuleID: rule, Version: 1, State: RuleTruncated, Reason: "rate_limit", From: at(from), To: at(to),
			Dropped: dropped, EventFrom: eventFrom, EventTo: eventTo,
		}
	}
	disabled := Report{RuleID: "a", Version: 1, State: RuleDisabled, Reason: "cpu", From: at(0), To: at(1)}
	resumed := Report{RuleID: "a", Version: 1, State: RuleResumed, Reason: "cpu", From: at(0), To: at(1)}

	got := mergeTruncated([]Report{
		cut("a", 0, 10, 5, time.Time{}, time.Time{}), // matcher bản cũ
		disabled,
		cut("a", 0, 20, 9, at(3), at(4)),
		cut("b", 0, 10, 1, at(1), at(1)),
		resumed,
		cut("a", 0, 15, 7, at(2), at(3)), // cũ hơn: không thu hẹp gì
		cut("a", 30, 40, 2, at(5), at(5)),
	})

	want := []mergedReport{
		{cut("a", 0, 20, 9, at(2), at(4)), 3},
		{disabled, 1},
		{cut("b", 0, 10, 1, at(1), at(1)), 1},
		{resumed, 1},
		{cut("a", 30, 40, 2, at(5), at(5)), 1},
	}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(mergedReport{})); diff != "" {
		t.Errorf("sau khi gộp (-muốn +nhận):\n%s", diff)
	}
}
