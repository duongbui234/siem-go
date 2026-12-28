package detect

// Bốn chế độ của một luật (ADR-0034, LLD 09 mục 3.2). Mọi quyết định theo chế độ nằm trong tệp này, mỗi cái là một
// switch liệt kê đủ bốn giá trị: linter exhaustive làm đỏ bản dựng khi thêm chế độ mà quên một chỗ.

// Mode là chế độ của một luật, đúng chữ trong tệp luật và cột siem.rules.mode. Giá trị zero không phải chế độ nào, nên
// luật không được đặt chế độ thì không chạy.
type Mode string

// Bốn chế độ.
const (
	ModeDraft  Mode = "draft"  // đang viết: không chạy
	ModeRecord Mode = "record" // chỉ ghi nhận: chạy, ghi tín hiệu, không cảnh báo
	ModeAlert  Mode = "alert"  // chạy, ghi tín hiệu và cảnh báo
	ModePaused Mode = "paused" // tạm dừng: không chạy, giữ cấu hình
)

// ParseMode đọc chữ s thành chế độ; false khi s không phải một trong bốn.
func ParseMode(s string) (Mode, bool) {
	switch m := Mode(s); m {
	case ModeDraft, ModeRecord, ModeAlert, ModePaused:
		return m, true
	default:
		return "", false
	}
}

// Runs báo jobs có tính luật ở chế độ này không.
func (m Mode) Runs() bool {
	switch m {
	case ModeRecord, ModeAlert:
		return true
	case ModeDraft, ModePaused:
		return false
	}
	return false
}

// CanBecome báo được đổi từ m sang to không (bảng ở LLD 09 mục 3.2). Đổi sang chính chế độ đang có không phải một lần
// chuyển, người gọi xử riêng.
//
// Không có đường thẳng từ nháp sang cảnh báo: luật phải qua "chỉ ghi nhận" để người bật thấy nó kêu bao nhiêu. Luật đã
// chạy thì không về nháp được, vì nháp cho người chỉ có rules.draft sửa nó.
func (m Mode) CanBecome(to Mode) bool {
	switch m {
	case ModeDraft:
		return to == ModeRecord
	case ModeRecord:
		return to == ModeDraft || to == ModeAlert || to == ModePaused
	case ModeAlert:
		return to == ModeRecord || to == ModePaused
	case ModePaused:
		return to == ModeRecord || to == ModeAlert
	}
	return false
}
