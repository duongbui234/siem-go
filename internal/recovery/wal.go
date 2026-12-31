package recovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// WALJobName là tên việc canh WAL trong siem.job_state.
const WALJobName = "wal-check"

const (
	walEvery = time.Minute
	// WAL chưa ra khỏi máy lâu hơn ngần này thì là sự cố. PostgreSQL giữ lại và thử mãi, nên trễ chưa phải là mất; mất máy
	// lúc đang trễ mới là mất.
	walLate   = 10 * time.Minute
	walUrgent = time.Hour
)

// walState hỏi PostgreSQL về việc đẩy WAL. Mọi cột đọc được bằng siem_app.
//
// "Còn gì chưa đẩy" xét bằng số thứ tự của đoạn WAL, không bằng tuổi của lần đẩy cuối: database không ai ghi thì không có
// đoạn mới, và lần đẩy cuối già đi mãi mà không có gì sai. Đoạn đang ghi dở đứng ngay sau đoạn đã đẩy thì chưa có gì phải
// đẩy, vì archive_timeout đóng nó trong vòng 60 giây sau khi có thứ mới. Tên của lần đẩy cuối có khi là tệp .backup hay
// .history: 24 ký tự đầu của tệp trước vẫn là tên đoạn, tệp sau thì không có đoạn nào.
const walState = `SELECT current_setting('archive_mode') <> 'off',
    now() - coalesce(last_archived_time, stats_reset, now()),
    last_archived_time,
    coalesce(last_failed_time > coalesce(last_archived_time, '-infinity'), false)
        OR coalesce((pg_split_walfile_name(pg_walfile_name(pg_current_wal_lsn()))).segment_number
            > (pg_split_walfile_name(substring(last_archived_wal FROM '^[0-9A-F]{24}'))).segment_number + 1, false)
FROM pg_stat_archiver`

// WAL là tình trạng đẩy WAL ra khỏi máy lúc vừa hỏi.
type WAL struct {
	On      bool          // archive_mode; tắt nghĩa là chưa bật sao lưu
	Last    time.Time     // lần đẩy xong gần nhất; zero là chưa lần nào từ khi số đếm được đặt lại
	Age     time.Duration // từ lần đó tới giờ, theo đồng hồ của PostgreSQL
	Awake   time.Duration // siem-go đã chạy bao lâu trong quãng Age đó
	Pending bool          // có đoạn đã đầy mà chưa ra được
}

// Archiving cho biết PostgreSQL có đang đẩy WAL ra ngoài máy không (archive_mode), tức sao lưu đã khai. Role nào cũng
// hỏi được.
func Archiving(ctx context.Context, db lease.DB) (bool, error) {
	var on bool
	if err := db.QueryRow(ctx, "SELECT current_setting('archive_mode') <> 'off'").Scan(&on); err != nil {
		return false, fmt.Errorf("read the archive mode: %w", err)
	}
	return on, nil
}

// ReadWAL hỏi PostgreSQL.
func ReadWAL(ctx context.Context, db lease.DB) (WAL, error) {
	var (
		w    WAL
		last *time.Time
	)
	if err := db.QueryRow(ctx, walState).Scan(&w.On, &w.Age, &last, &w.Pending); err != nil {
		return WAL{}, fmt.Errorf("read wal archiving state: %w", err)
	}
	if last != nil {
		w.Last = *last
	}
	var err error
	w.Awake, err = lease.Uptime(ctx, db, w.Age)
	return w, err
}

// Problems đổi tình trạng thành sự cố: có đoạn chưa ra được quá 10 phút là nhẹ, quá 1 giờ là gấp. Chưa bật sao lưu, hay
// không có gì mới để đẩy, thì không có gì để báo. Xét bằng thời gian siem-go chạy: vừa bật máy buổi sáng thì đoạn cuối của tối qua đang trên đường ra, chưa phải là kẹt tám giờ.
func (w WAL) Problems() []lease.Problem {
	if !w.On || !w.Pending || w.Awake < walLate {
		return nil
	}
	return []lease.Problem{{
		Key: "wal-late", Urgent: w.Awake >= walUrgent,
		Text: fmt.Sprintf("WAL của PostgreSQL chưa ra khỏi máy từ %s; mất máy lúc này là mất ngần ấy cảnh báo và cấu hình, và WAL dồn lại đang ăn đĩa",
			w.Age.Truncate(time.Minute)),
	}}
}

// WALJob là việc nền canh WAL có ra khỏi máy đều không, mỗi phút một lần. Nó chỉ hỏi PostgreSQL, nên chạy trong jobs được.
func WALJob(db lease.DB, log *slog.Logger) lease.Job {
	return lease.Job{
		Name: WALJobName, Period: walEvery, Retry: walEvery,
		Run: func(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
			w, err := ReadWAL(ctx, db)
			if err != nil {
				return lease.Outcome{}, err
			}
			problems := w.Problems()
			for range problems {
				log.WarnContext(ctx, "postgres wal is not leaving this machine", logging.KeyDuration, w.Age)
			}
			// Hai việc này do systemd gọi. Chúng thôi chạy thì không ai nói gì, nên việc canh WAL nhìn hộ. Chưa chạy lần nào thì có
			// thể người vận hành chưa bật.
			settled, err := Settled(ctx, db)
			if err != nil {
				return lease.Outcome{}, err
			}
			for job, check := range map[string]func(lease.Status, bool) []lease.Problem{BackupJobName: BackupProblems, VerifyJobName: VerifyProblems} {
				s, err := lease.ReadStatus(ctx, db, job)
				if errors.Is(err, lease.ErrUnknownJob) {
					continue
				}
				if err != nil {
					return lease.Outcome{}, err
				}
				problems = append(problems, check(s, settled)...)
			}
			if w.On {
				kit, err := lease.ReadStatus(ctx, db, KitJobName)
				if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
					return lease.Outcome{}, err
				}
				problems = append(problems, KitProblems(kit)...)
			}
			return lease.Outcome{Problems: problems}, nil
		},
	}
}
