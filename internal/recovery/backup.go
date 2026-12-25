package recovery

import (
	"context"
	"encoding/json"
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
	if s.LastOK.IsZero() || len(s.Report) == 0 || json.Unmarshal(s.Report, &b) != nil {
		return Backup{}, false
	}
	return b, true
}

// BackupProblems báo khi đã từng sao lưu mà bản gần nhất quá cũ. Chưa từng thì không phải việc của hàm này: có thể người
// vận hành chưa bật, và `backup status` nói riêng điều đó.
func BackupProblems(s lease.Status) []lease.Problem {
	if s.LastOK.IsZero() || s.Age < backupLate {
		return nil
	}
	return []lease.Problem{{
		Key: "backup-late", Urgent: true,
		Text: fmt.Sprintf("bản sao lưu PostgreSQL gần nhất đã %s tuổi; mỗi ngày phải có một bản", s.Age.Truncate(time.Hour)),
	}}
}
