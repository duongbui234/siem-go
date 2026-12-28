package notify

// Những gì siemctl và trang quản trị phải làm giống nhau khi đụng tới kênh: tên việc và chi tiết trong kiểm toán, và
// lựa chọn mặc định của kênh mới. Gói này không ghi kiểm toán; bên gọi ghi, trong cùng giao dịch với thay đổi.

// Tên trong kiểm toán của các việc trên kênh và hộp thư.
const (
	ActionAdd     = "notify.add"
	ActionUpdate  = "notify.update"
	ActionTest    = "notify.test"
	ActionRetry   = "notify.retry"
	ActionDrop    = "notify.drop"
	ActionCleanup = "notify.cleanup"
)

// Defaults trả mức cảnh báo thấp nhất và "chỉ việc gấp" của một kênh mới loại kind, khi người khai không chọn. Telegram
// kêu trên điện thoại lúc ba giờ sáng thì phải đáng, nên chỉ nhận cảnh báo từ mức cao và sự cố gấp (G2-18).
func Defaults(kind Kind) (minSeverity int, urgentOnly bool) {
	if kind == Telegram {
		return 4, true
	}
	return 1, false
}

// AddDetail là chi tiết kiểm toán của một kênh mới. Không mang đích: địa chỉ của webhook và Slack là bí mật, và kiểm
// toán không ai xoá được.
func AddDetail(c Channel) map[string]any {
	return map[string]any{"kind": c.Kind, "min_severity": c.MinSeverity, "urgent_only": c.UrgentOnly, "enabled": c.Enabled}
}

// ChangeDetail là chi tiết kiểm toán của một lần sửa kênh old theo c, với số tin đã giao đi debt. Đích và bí mật chỉ
// ghi là "changed".
func ChangeDetail(old Channel, c Change, debt Debt) map[string]any {
	detail := map[string]any{}
	if c.Target != nil && *c.Target != old.Target {
		detail["target"] = "changed"
	}
	if c.Secret != nil {
		detail["secret"] = "changed"
	}
	if c.MinSeverity != nil {
		detail["min_severity"] = *c.MinSeverity
	}
	if c.UrgentOnly != nil {
		detail["urgent_only"] = *c.UrgentOnly
	}
	if c.Enabled != nil {
		detail["enabled"] = *c.Enabled
	}
	if debt.Moved != 0 || debt.Kept != 0 {
		detail["messages_moved"], detail["messages_kept"] = debt.Moved, debt.Kept
	}
	return detail
}
