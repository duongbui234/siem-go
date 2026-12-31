package install

// Nơi chép ra ngoài máy của một bản cài. Đứng ở gói danh tính bản cài vì ba chỗ phải nói cùng một câu: siemctl doctor,
// trang sức khoẻ và trang việc cần làm (LLD 13 mục 3.9, 3.10).

// BackupPlaces nói hai thứ nào của bản cài đã có chỗ ở ngoài máy.
type BackupPlaces struct {
	Database bool // PostgreSQL đẩy WAL và bản đầy đủ: archive_mode bật, tức pgbackrest.conf đã khai
	Events   bool // sự kiện được xuất ra kho đối tượng: archive.endpoint đã khai
}

// Warning trả câu nhắc khi còn thiếu nơi chép ra ngoài máy, rỗng khi đủ cả hai.
func (p BackupPlaces) Warning() string {
	switch {
	case !p.Database && !p.Events:
		return "chưa khai nơi chép ra ngoài máy: mất máy là mất hết"
	case !p.Database:
		return "PostgreSQL chưa được sao lưu ra ngoài máy (chỉ sự kiện được xuất)"
	case !p.Events:
		return "sự kiện chưa được xuất ra ngoài máy (chỉ PostgreSQL được sao lưu)"
	}
	return ""
}
