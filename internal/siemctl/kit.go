package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/buildinfo"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/recovery"
)

// `siemctl backup kit`, `kit check` và `keygen`: phiếu khôi phục (LLD 05 mục 3.15). Cả ba chạy trên máy chủ.

// Biến mà deploy/single/siemctl.sh đặt cho các lệnh chạy trên máy chủ.
const (
	envPgConf     = "SINGLE_PGBACKREST_CONF" // nội dung pgbackrest.conf của thư mục cài
	envVerifyFile = "SINGLE_VERIFY_FILE"     // đường dẫn verify.compose.yaml
)

// kitCheckTimeout là hạn của cả lần kiểm phiếu: tải một tệp khoảng 50 MB và chạy pgBackRest một lần.
const kitCheckTimeout = 15 * time.Minute

// runBackupKit chạy `siemctl backup kit` và `siemctl backup kit check`.
func runBackupKit(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	flags := newFlags("siemctl backup kit")
	path := flags.String("config", "", "path to the YAML config file")
	force := flags.Bool("force", false, "print the kit even when the output is not a terminal")
	if err := parseFlags(flags, args, 1); err != nil {
		return err
	}
	check := flags.Arg(0) == "check"
	if flags.NArg() > 0 && !check {
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", flags.Arg(0), usage)}
	}
	kit, err := readKit(*path, env)
	if err != nil {
		return err
	}
	if check {
		return checkKit(ctx, env, kit.Places, in, out, errOut)
	}
	if missing := kit.Missing(); len(missing) > 0 {
		return &UsageError{Err: fmt.Errorf("the recovery kit would be incomplete, missing: %s", strings.Join(missing, ", "))}
	}
	// Đẩy vào tệp hay ống dẫn là đặt mọi khoá vào một chỗ không ai nhớ, trên đúng cái máy mà phiếu phải sống lâu hơn.
	if !isTerminal(out) && !*force {
		return &UsageError{Err: errors.New("the recovery kit holds every key, so it is only printed to a terminal; use -force if the output really is safe")}
	}
	return kit.Print(out, time.Now())
}

// readKit gom từ thư mục cài mọi thứ cần để khôi phục: cấu hình ở path, các khoá trong env. Thứ chưa khai thì để trống; hỏi Missing.
func readKit(path string, env []string) (recovery.Kit, error) {
	cfg, err := config.Load(env, path)
	if err != nil {
		return recovery.Kit{}, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	bucket, cipher := recovery.ReadPgConf(envVars(env)[envPgConf])
	return recovery.Kit{
		Install: cfg.Install.UUID(), Endpoint: cfg.Archive.Endpoint, Region: cfg.Archive.Region,
		EventsBucket: cfg.Archive.Bucket, PostgresBucket: bucket, CAFile: cfg.Archive.CAFile,
		AccessKey: cfg.Recovery.AccessKey, SecretKey: cfg.Recovery.SecretKey, Identity: cfg.Recovery.Identity, CipherPass: cipher, InstallKey: cfg.Install.Key,
		Version: buildinfo.Version(),
	}, nil
}

// checkKit hỏi bốn mục bí mật của phiếu, không hiện chữ gõ, rồi chứng minh chúng dùng được. Không dùng khoá nào của máy này. Kết quả
// được ghi lại, kể cả khi không đạt; `backup status` nhắc tới khi có một lần đạt.
func checkKit(ctx context.Context, env []string, where recovery.Places, in Stdin, out, errOut io.Writer) error {
	if where.Endpoint == "" || where.EventsBucket == "" || where.PostgresBucket == "" {
		return &UsageError{Err: errors.New("the archive (archive.*) or the backup repository (pgbackrest.conf) is not configured, so there is nothing to check a kit against")}
	}
	if in.Secret == nil {
		return &UsageError{Err: errors.New("the keys must be typed from the kit at a terminal")}
	}
	file := envVars(env)[envVerifyFile]
	if file == "" {
		return &UsageError{Err: fmt.Errorf("%s is not set: run this through the siemctl of the install directory", envVerifyFile)}
	}
	var typed recovery.Keys
	_, _ = fmt.Fprintln(errOut, "Gõ từ phiếu, đừng chép từ máy này. Chữ gõ không hiện ra.")
	for _, q := range []struct {
		ask  string
		into *logging.Secret
	}{
		{"3  khoá tải về, mã: ", &typed.AccessKey},
		{"3  khoá tải về, bí mật: ", &typed.SecretKey},
		{"4  khoá đọc sự kiện: ", &typed.Identity},
		{"5  khoá đọc PostgreSQL: ", &typed.CipherPass},
		{"6  khoá bản cài: ", &typed.InstallKey},
	} {
		_, _ = fmt.Fprint(errOut, q.ask)
		answer, err := in.Secret(ctx)
		_, _ = fmt.Fprintln(errOut) // phím Enter cũng không hiện, nên con trỏ còn ở dòng cũ
		if err != nil {
			return fmt.Errorf("the kit was not checked: %w", err)
		}
		if answer == "" {
			return errors.New("the kit was not checked: an answer was empty")
		}
		*q.into = answer
	}

	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	keyCheck, err := install.KeyCheck(ctx, conn)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(errOut, "Đang tải tệp mới nhất về giải mã, rồi đọc bản sao lưu PostgreSQL…")
	cctx, cancel := context.WithTimeout(ctx, kitCheckTimeout)
	defer cancel()
	checkErr := recovery.CheckKit(cctx, where, typed, keyCheck, func(c recovery.PgConf) recovery.Sandbox {
		return sandboxFor(file, "siem-go-kit-check", c)
	})
	rctx, done := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer done()
	record := audited(rctx, conn, env, "backup.kit_check", "", func(tx pgx.Tx, e *audit.Entry) error {
		e.Detail = map[string]any{"ok": checkErr == nil}
		return recovery.RecordKit(rctx, tx, checkErr)
	})
	if err := errors.Join(checkErr, record); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Phiếu đúng: khoá bản cài khớp, đã giải mã được tệp sự kiện mới nhất và đọc được bản sao lưu PostgreSQL. Lần kiểm kế: trong 90 ngày.")
	return err
}

// sandboxFor dựng chỗ khôi phục thử tên project, pgBackRest trong đó chạy với cấu hình c. Khoá, và các biến env thêm vào, đi qua môi
// trường của lệnh docker compose, không qua dòng lệnh. CA của kho đối tượng, chỉ lab và bài thử có, được gắn vào chỗ mà cấu hình trỏ tới.
func sandboxFor(file, project string, c recovery.PgConf, env ...string) recovery.Sandbox {
	if c.CAFile != "" {
		env = append(env, "VERIFY_CA_FILE="+c.CAFile)
		c.CAFile = recovery.SandboxCA
	}
	return recovery.Sandbox{File: file, Project: project, Run: recovery.ExecEnv(append(env, envPgConf+"="+c.Text())...)}
}

// runBackupKeygen chạy `siemctl backup keygen`: sinh cặp khoá của bản lưu cho một bản cài mới và in ra hai dòng TÊN=giá trị. Chỉ
// deploy/single/storage.sh gọi nó, và ghi thẳng vào tệp 0600.
func runBackupKeygen(args []string, out io.Writer) error {
	flags := newFlags("siemctl backup keygen")
	classic := flags.Bool("classic", false, "make an X25519 key instead of a post-quantum one")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	identity, recipient, err := archive.NewKey(*classic)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "SIEM_RECOVERY_IDENTITY=%s\nSIEM_ARCHIVE_RECIPIENT=%s\n", identity, recipient)
	return err
}
