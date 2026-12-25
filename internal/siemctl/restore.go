package siemctl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chmigrate"
	"github.com/duongbui234/siem-go/migrations"
)

// `siemctl restore verify`: khôi phục thử hằng tuần (LLD 05 mục 3.16). Chạy trên máy chủ, do siem-go-restore-verify.timer gọi.

const (
	// verifyTimeout là hạn của cả lượt.
	verifyTimeout = 2 * time.Hour
	// verifyMaxBytes là tổng cỡ tệp tải về trong một lượt.
	verifyMaxBytes = 3_000_000_000
	// verifyMinFree là chỗ trống phải có: hai kho tạm nằm cạnh bản đang chạy, và Kafka của nó ngừng nhận khi đĩa còn 5 GB.
	verifyMinFree = 8_000_000_000
	// verifyLock là khoá advisory mà một lượt giữ trên PostgreSQL của bản cài. Lượt sau dọn chỗ tạm trước khi bắt đầu, nên không có khoá
	// thì hai lượt cùng lúc xoá kho của nhau. PostgreSQL nhả khoá khi kết nối đứt, tức cả khi tiến trình bị giết.
	verifyLock = 0x7369656d_76657266 // "siem" "verf"
	// notRunCode là mã thoát của "không chạy": khác 0 để không ai đọc thành đạt, khác 1 để không ai đọc thành bản sao lưu hỏng.
	notRunCode = 3
)

// runRestore chạy `siemctl restore verify`; args là phần đứng sau "restore".
//
// Kết quả được ghi vào PostgreSQL của bản đang chạy, kể cả khi không đạt: hỏng mà chỉ in ra màn hình của systemd thì không ai thấy.
func runRestore(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] != "verify" {
		return &UsageError{Err: errors.New(usage)}
	}
	flags := flag.NewFlagSet("siemctl restore verify", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // lỗi cờ đi ra qua UsageError, như mọi lỗi dùng sai khác
	path := flags.String("config", "", "path to the YAML config file")
	last := flags.Bool("last", false, "only print the result of the last run")
	if err := flags.Parse(args[1:]); err != nil {
		return &UsageError{Err: fmt.Errorf("%w; %s", err, usage)}
	}
	if flags.NArg() > 0 {
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", flags.Arg(0), usage)}
	}
	var cfg recovery.VerifyConfig
	if !*last {
		var err error
		if cfg, err = verifyConfig(*path, env, errOut); err != nil {
			return err
		}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	if *last {
		return printLastVerify(ctx, conn, out)
	}

	var locked bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", int64(verifyLock)).Scan(&locked); err != nil {
		return fmt.Errorf("lock restore verify: %w", err)
	}
	if !locked {
		return fmt.Errorf("%w: một lượt khác đang chạy", recovery.ErrNotRun) // không ghi gì: lượt kia sẽ ghi
	}
	vctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	v, runErr := recovery.Verify(vctx, cfg)
	rctx, done := context.WithTimeout(context.WithoutCancel(ctx), archiveTimeout)
	defer done()
	if err := errors.Join(runErr, recovery.RecordVerify(rctx, conn, v, runErr)); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, v)
	return err
}

// verifyConfig ghép cấu hình của một lượt từ thư mục cài. Kho đối tượng và pgBackRest đều vào bằng khoá chỉ đọc: chỗ tạm không ghi được gì
// lên đó, dù cấu hình của nó có sai.
func verifyConfig(path string, env []string, errOut io.Writer) (recovery.VerifyConfig, error) {
	var none recovery.VerifyConfig
	kit, err := readKit(path, env)
	if err != nil {
		return none, err
	}
	// Thiếu mục nào của phiếu thì cũng không khôi phục thử được: hai việc cần đúng những thứ như nhau.
	if missing := kit.Missing(); len(missing) > 0 {
		return none, &UsageError{Err: fmt.Errorf("cannot restore anything, missing: %s", strings.Join(missing, ", "))}
	}
	file := envVars(env)[envVerifyFile]
	if file == "" {
		return none, &UsageError{Err: fmt.Errorf("%s is not set: run this through the siemctl of the install directory", envVerifyFile)}
	}
	key, err := archive.ParseIdentity(kit.Identity.Reveal())
	if err != nil {
		return none, &UsageError{Err: fmt.Errorf("SIEM_RECOVERY_IDENTITY: %w", err)}
	}
	store, err := s3x.New(s3x.Config{
		Endpoint: kit.Endpoint, Region: kit.Region, Bucket: kit.EventsBucket, AccessKey: kit.AccessKey, SecretKey: kit.SecretKey, CAFile: kit.CAFile,
	})
	if err != nil {
		return none, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	password := recovery.NewPassword()
	box := sandboxFor(file, "siem-go-verify-"+kit.Install.String()[:8], recovery.PgConf{
		Endpoint: kit.Endpoint, Region: kit.Region, Bucket: kit.PostgresBucket, CAFile: kit.CAFile,
		AccessKey: kit.AccessKey, SecretKey: kit.SecretKey, CipherPass: kit.CipherPass,
	}, "VERIFY_CLICKHOUSE_PASSWORD="+password.Reveal())
	box.Password = password
	return recovery.VerifyConfig{
		Install: kit.Install, Key: key, Store: store, Sandbox: box, OpenEvents: RebuildEvents, MinFree: verifyMinFree, MaxBytes: verifyMaxBytes,
		Say: func(format string, args ...any) { _, _ = fmt.Fprintf(errOut, format+"\n", args...) },
	}, nil
}

// printLastVerify in lần đạt gần nhất. Lỗi khi lượt cuối không đạt, dù trước đó đã từng đạt, và khi chưa chạy lần nào.
func printLastVerify(ctx context.Context, conn *pgx.Conn, out io.Writer) error {
	s, err := lease.ReadStatus(ctx, conn, recovery.VerifyJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	v, ok := recovery.ReadVerify(s)
	if ok {
		if _, err := fmt.Fprintln(out, v); err != nil {
			return err
		}
	}
	switch {
	case s.LastError != "":
		return fmt.Errorf("the last restore verify run did not pass (%s); see journalctl -u siem-go-restore-verify", s.LastError)
	case !ok:
		return errors.New("restore verify has never run on this installation")
	default:
		return nil
	}
}

// RebuildEvents áp lược đồ thật của sản phẩm lên ClickHouse trống ở addr và url rồi mở nó để nạp và đếm. Dùng đúng migration mà bản cài
// dùng, không chép DDL: tệp cũ có nạp được vào lược đồ mới không cũng là thứ cần thử.
func RebuildEvents(ctx context.Context, addr, url string, password logging.Secret) (recovery.EventStore, error) {
	const user, db = "siem_admin", "siem"
	cfg := chquery.Config{Addr: []string{addr}, Database: db, Username: user, Password: password}
	// Hai tài khoản dịch vụ được tạo cùng lược đồ. Không ai dùng chúng ở đây, nên mỗi cái một mật khẩu vứt đi.
	accounts := map[string]logging.Secret{"siem_writer": recovery.NewPassword(), "siem_reader": recovery.NewPassword()}
	m, err := chmigrate.New(ctx, cfg, migrations.ClickHouse(), accounts, slog.New(slog.DiscardHandler))
	if err != nil {
		return nil, err
	}
	_, upErr := m.Up(ctx)
	if err := errors.Join(upErr, m.Close()); err != nil {
		return nil, err
	}
	client, err := chquery.Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	http, err := chquery.NewExporter(chquery.ExportConfig{URL: url, Database: db, Username: user, Password: password})
	if err != nil {
		return nil, errors.Join(err, client.Close())
	}
	// Bản lưu giữ một năm, kho chỉ giữ tới expires_at. Không tắt việc này thì ClickHouse xoá những dòng cũ ngay sau khi nạp, và phép đếm
	// báo một tệp lành là thiếu.
	if err := http.Exec(ctx, "SYSTEM STOP TTL MERGES "+db+".events"); err != nil {
		return nil, errors.Join(err, client.Close())
	}
	return &rebuilt{client: client, events: storage.NewEvents(client), http: http}, nil
}

// rebuilt là recovery.EventStore trên một ClickHouse tạm.
type rebuilt struct {
	client *chquery.Client
	events *storage.Events
	http   *chquery.Exporter
}

// Load nạp một tệp Parquet vào bảng events.
func (r *rebuilt) Load(ctx context.Context, parquet io.Reader) error {
	return r.http.Load(ctx, "events", parquet)
}

// Count đếm một dải.
func (r *rebuilt) Count(ctx context.Context, topicID [16]byte, partition int32, rng offsets.Range) (rows, eventIDs int64, err error) {
	s, err := r.events.Summarize(ctx, topicID, partition, rng)
	return s.Offsets, s.EventIDs, err
}

// Close đóng cả hai kết nối.
func (r *rebuilt) Close() error {
	r.http.Close()
	return r.client.Close()
}
