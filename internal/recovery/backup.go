package recovery

import (
	"context"
	"fmt"
	"iter"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// BackupJobName là dòng của việc sao lưu trong siem.job_state. Việc này không do jobs chạy mà do systemd gọi siemctl, vì nó
// phải vào container PostgreSQL.
const BackupJobName = "backup"

const (
	backupEvery = 24 * time.Hour
	// backupLate là tuổi mà bản gần nhất bị coi là cũ: lỡ một ngày là máy tắt, lỡ hai ngày là có gì đó hỏng.
	backupLate = 49 * time.Hour
	// repoWarnPercent là phần của chỗ dành cho pgBackRest mà từ đó phải báo.
	repoWarnPercent = 80
)

// RecordBackup ghi kết quả một lần sao lưu; runErr khác nil là lần đó hỏng, và bản tốt gần nhất vẫn được giữ trong bảng.
func RecordBackup(ctx context.Context, db lease.DB, b Backup, runErr error) error {
	return lease.Record(ctx, db, BackupJobName, backupEvery, lease.Outcome{Report: b}, runErr)
}

// ReadBackup lấy bản tốt gần nhất ra khỏi trạng thái việc; ok = false khi chưa có bản nào.
func ReadBackup(s lease.Status) (b Backup, ok bool) {
	return lease.ReportOf[Backup](s)
}

// Lister là phần của s3x.Client mà RepoBytes dùng.
type Lister interface {
	Versions(ctx context.Context, prefix string) iter.Seq2[s3x.Version, error]
}

// RepoBytes cộng cỡ mọi phiên bản trong bucket của pgBackRest. `pgbackrest info` không nói được số này: nó không biết bản đã bỏ mà bucket còn giữ
// 30 ngày, trong khi nhà cho thuê tính cả chúng. ctx phải có hạn.
func RepoBytes(ctx context.Context, bucket Lister) (int64, error) {
	n := int64(0)
	for v, err := range bucket.Versions(ctx, "") {
		if err != nil {
			return 0, fmt.Errorf("measure the postgres backup bucket: %w", err)
		}
		n += v.Size
	}
	return n, nil
}

// BackupProblems báo khi kho của pgBackRest gần hết chỗ dành cho nó, khi bản gần nhất quá cũ, hay khi việc sao lưu đã chạy mà ngần ấy lâu chưa ra bản nào: Age tính từ lần đạt gần nhất,
// chưa có thì từ lần chạy đầu tiên. Chưa chạy lần nào thì không có dòng trạng thái, và người gọi không hỏi tới hàm này: có thể người vận
// hành chưa bật.
func BackupProblems(s lease.Status) []lease.Problem {
	var out []lease.Problem
	if b, ok := ReadBackup(s); ok && b.MaxStored > 0 && b.Stored >= b.MaxStored/100*repoWarnPercent {
		out = append(out, lease.Problem{Key: "backup-nearly-full", Text: fmt.Sprintf(
			"kho sao lưu PostgreSQL đã dùng %d trên %d MB dành cho nó (recovery.max_bytes); siem-go không tự chặn phần này, vì ngừng gửi thì WAL đầy ổ đĩa",
			b.Stored/1e6, b.MaxStored/1e6)})
	}
	if s.Age < backupLate {
		return out
	}
	text := "bản sao lưu PostgreSQL gần nhất đã %s tuổi; mỗi ngày phải có một bản"
	if s.LastOK.IsZero() {
		text = "sao lưu PostgreSQL đã chạy %s mà chưa ra bản nào; xem journalctl -u siem-go-backup"
	}
	return append(out, lease.Problem{Key: "backup-late", Urgent: true, Text: fmt.Sprintf(text, s.Age.Truncate(time.Hour))})
}
