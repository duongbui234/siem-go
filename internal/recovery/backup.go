package recovery

import (
	"context"
	"fmt"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
)

// BackupJobName là dòng của việc sao lưu trong siem.job_state. Việc này không do jobs chạy mà do systemd gọi siemctl, vì nó
// phải vào container PostgreSQL.
const BackupJobName = "backup"

const (
	backupEvery = 24 * time.Hour
	// backupLate là tuổi mà bản gần nhất bị coi là cũ: lỡ một ngày là máy tắt, lỡ hai ngày là có gì đó hỏng.
	backupLate = 49 * time.Hour
)

// RecordBackup ghi kết quả một lần sao lưu; runErr khác nil là lần đó hỏng, và bản tốt gần nhất vẫn được giữ trong bảng.
func RecordBackup(ctx context.Context, db lease.DB, b Backup, runErr error) error {
	return lease.Record(ctx, db, BackupJobName, backupEvery, lease.Outcome{Report: b}, runErr)
}

// ReadBackup lấy bản tốt gần nhất ra khỏi trạng thái việc; ok = false khi chưa có bản nào.
func ReadBackup(s lease.Status) (b Backup, ok bool) {
	return lease.ReportOf[Backup](s)
}

// BackupProblems báo khi bản gần nhất quá cũ, hay khi việc sao lưu đã chạy mà ngần ấy lâu chưa ra bản nào: Age tính từ lần đạt gần nhất,
// chưa có thì từ lần chạy đầu tiên. Chưa chạy lần nào thì không có dòng trạng thái, và người gọi không hỏi tới hàm này: có thể người vận
// hành chưa bật.
func BackupProblems(s lease.Status) []lease.Problem {
	if s.Age < backupLate {
		return nil
	}
	text := "bản sao lưu PostgreSQL gần nhất đã %s tuổi; mỗi ngày phải có một bản"
	if s.LastOK.IsZero() {
		text = "sao lưu PostgreSQL đã chạy %s mà chưa ra bản nào; xem journalctl -u siem-go-backup"
	}
	return []lease.Problem{{Key: "backup-late", Urgent: true, Text: fmt.Sprintf(text, s.Age.Truncate(time.Hour))}}
}
