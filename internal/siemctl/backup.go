package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/recovery"
)

// `siemctl backup ...`: sao lưu PostgreSQL ra ngoài máy (LLD 05 mục 3.14).

// backupTimeout là hạn của một bản sao lưu đầy đủ. Bản thật mất vài giây; hạn này để một kho đối tượng im lặng không giữ
// lệnh của systemd tới lượt ngày mai.
const backupTimeout = 2 * time.Hour

// runBackup chạy `siemctl backup run|status|kit|keygen`; args là phần đứng sau "backup".
func runBackup(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "run":
			return runBackupRun(ctx, args[1:], env, out, errOut)
		case "status":
			if len(args) > 1 {
				return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", args[1], usage)}
			}
			return runBackupStatus(ctx, env, out, errOut)
		case "kit":
			return runBackupKit(ctx, args[1:], env, in, out, errOut)
		case "keygen":
			return runBackupKeygen(args[1:], out)
		}
	}
	return &UsageError{Err: errors.New(usage)}
}

// runBackupRun làm một bản sao lưu đầy đủ rồi ghi kết quả vào PostgreSQL. Chạy trên máy chủ, không trong container của
// siemctl: nó gọi pgBackRest qua `docker exec`. systemd gọi nó mỗi ngày (siem-go-backup.timer).
//
// Sao lưu hỏng thì cũng ghi lại là hỏng. Ghi không được thì vẫn là lỗi dù bản sao lưu tốt: `backup status` sẽ nói một điều
// không đúng.
func runBackupRun(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl backup run")
	path := flags.String("config", "", "path to the YAML config file")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	cfg, err := config.Load(env, *path)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	if cfg.Recovery.PostgresContainer == "" {
		return &UsageError{Err: errors.New("recovery.postgres_container (SIEM_RECOVERY_POSTGRES_CONTAINER) is not set: which container runs PostgreSQL?")}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	w, err := recovery.ReadWAL(ctx, conn)
	if err != nil {
		return err
	}
	if !w.On {
		return errors.New("postgres does not archive its wal (archive_mode is off), so a backup could not be restored to a point in time: configure the backup repository first")
	}

	_, _ = fmt.Fprintln(errOut, "Đang sao lưu…")
	bctx, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()
	pg := recovery.PgBackRest{Container: cfg.Recovery.PostgresContainer, Run: recovery.Exec}
	b, runErr := pg.Backup(bctx)
	if runErr == nil {
		b.MaxStored = cfg.Recovery.MaxBytes
		if b.Stored, err = measureRepo(ctx, *path, env); err != nil {
			_, _ = fmt.Fprintf(errOut, "Bản sao lưu tốt, nhưng chưa đo được dung lượng của kho: %v\n", err)
		}
	}
	// WithoutCancel: Ctrl-C hay hết hạn thì "lượt này hỏng" vẫn phải được ghi lại.
	rctx, done := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer done()
	if err := errors.Join(runErr, recordBackup(rctx, conn, env, b, runErr)); err != nil {
		return err
	}
	p := &printer{w: out}
	p.printf("Đã sao lưu: %s, %.1f MB trên kho, mất %s. Đang giữ %d bản.\n", b.Label, float64(b.Bytes)/1e6, b.Stop.Sub(b.Start), b.Count)
	printRepo(p, b)
	return p.err
}

// recordBackup ghi kết quả một lượt sao lưu, tốt hay hỏng, cùng dòng kiểm toán "backup.run".
func recordBackup(ctx context.Context, db pgdb.Beginner, env []string, b recovery.Backup, runErr error) error {
	return audited(ctx, db, env, "backup.run", "", func(tx pgx.Tx, e *audit.Entry) error {
		e.Detail = map[string]any{"ok": runErr == nil, "label": b.Label}
		return recovery.RecordBackup(ctx, tx, b, runErr)
	})
}

// measureRepo cộng dung lượng thật của bucket pgBackRest bằng khoá chỉ đọc của phiếu khôi phục. Chưa khai khoá đó thì là lỗi: người gọi in ra chứ không coi
// là sao lưu hỏng, vì bản sao lưu vẫn tốt.
func measureRepo(ctx context.Context, path string, env []string) (int64, error) {
	kit, err := readKit(path, env)
	if err != nil {
		return 0, err
	}
	where := kit.Store()
	where.Bucket = kit.PostgresBucket
	bucket, err := s3x.New(where)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, bucketTimeout)
	defer cancel()
	return recovery.RepoBytes(ctx, bucket)
}

// printRepo in dung lượng cả kho của pgBackRest; chưa đo được thì không in gì.
func printRepo(p *printer, b recovery.Backup) {
	switch {
	case b.Stored == 0:
	case b.MaxStored == 0:
		p.printf("Dung lượng cả kho: %.1f MB, tính cả WAL và bản cũ bucket còn giữ\n", float64(b.Stored)/1e6)
	default:
		p.printf("Dung lượng cả kho: %.1f trên %.0f MB, tính cả WAL và bản cũ bucket còn giữ\n", float64(b.Stored)/1e6, float64(b.MaxStored)/1e6)
	}
}

// runBackupStatus in bản sao lưu gần nhất và tình trạng đẩy WAL. Chỉ hỏi PostgreSQL, không hỏi kho đối tượng, nên chạy được từ
// container của siemctl. Mã thoát 0 kể cả khi có sự cố: lệnh này để đọc.
func runBackupStatus(ctx context.Context, env []string, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	kit, err := lease.ReadStatus(ctx, conn, recovery.KitJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	s, err := lease.ReadStatus(ctx, conn, recovery.BackupJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	w, err := recovery.ReadWAL(ctx, conn)
	if err != nil {
		return err
	}
	settled, err := recovery.Settled(ctx, conn)
	if err != nil {
		return err
	}
	return printBackup(out, kit, s, w, settled)
}

// printBackup in kết quả của `siemctl backup status`. Phiếu chưa kiểm thì câu đó đứng đầu: bản sao lưu nào cũng vô dụng khi tờ giấy
// để mở nó bị chép sai. Chưa bật sao lưu thì chưa có gì để kiểm, nên không nhắc. settled là kết quả của recovery.Settled.
func printBackup(out io.Writer, kit, s lease.Status, w recovery.WAL, settled bool) error {
	p := &printer{w: out}
	switch notice := recovery.KitNotice(kit); {
	case !w.On:
	case notice != "":
		p.printf("%s\n\n", notice)
	default:
		p.printf("Phiếu khôi phục: kiểm đạt lần cuối %s\n", kit.LastOK.UTC().Format(time.RFC3339))
	}
	if b, ok := recovery.ReadBackup(s); ok {
		p.printf("Sao lưu đầy đủ: %s, xong lúc %s, %s trước, %.1f MB trên kho; đang giữ %d bản\n",
			b.Label, b.Stop.Format(time.RFC3339), s.Age.Truncate(time.Second), float64(b.Bytes)/1e6, b.Count)
		printRepo(p, b)
	} else {
		p.printf("Sao lưu đầy đủ: chưa có bản nào\n")
	}
	if s.LastError != "" {
		p.printf("  lần chạy sau đó hỏng: %s; xem journalctl -u siem-go-backup\n", s.LastError)
	}
	switch {
	case !w.On:
		p.printf("WAL: PostgreSQL chưa bật sao lưu (archive_mode tắt); mất máy là mất cảnh báo, nguồn và trạng thái\n")
	case w.Last.IsZero():
		p.printf("WAL: chưa đoạn nào ra khỏi máy\n")
	case w.Pending:
		p.printf("WAL: đoạn cuối ra khỏi máy lúc %s, %s trước; CÒN ĐOẠN CHƯA RA ĐƯỢC\n", w.Last.UTC().Format(time.RFC3339), w.Age.Truncate(time.Second))
	default:
		p.printf("WAL: đoạn cuối ra khỏi máy lúc %s, %s trước; không còn đoạn nào chờ\n", w.Last.UTC().Format(time.RFC3339), w.Age.Truncate(time.Second))
	}
	for _, problem := range append(recovery.BackupProblems(s, settled), w.Problems()...) {
		p.printf("  SỰ CỐ: %s\n", problem.Text)
	}
	return p.err
}
