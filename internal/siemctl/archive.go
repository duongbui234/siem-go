package siemctl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// `siemctl archive ...`: bản lưu sự kiện ngoài máy (LLD 05 mục 3.10).

// archiveTimeout là hạn của lần hỏi bucket. Client tự thử lại vài giây khi kho không trả lời; quá hạn này thì
// người đang ngồi chờ cần một câu trả lời hơn là thêm một lần thử.
const archiveTimeout = 30 * time.Second

// runArchive chạy `siemctl archive status`; args là phần đứng sau "archive". Kết luận ra out bằng một dòng, lý
// do từ chối là lỗi trả về, để script chỉ cần nhìn mã thoát: 0 khi dùng được hay chưa bật, 1 khi bucket không
// dùng được hoặc không hỏi được nó, 2 khi khai dở mục archive.*.
//
// Lệnh hỏi thẳng kho bằng đúng khoá mà jobs sẽ dùng: dùng khoá khác thì câu "dùng được" không nói gì về jobs. Nó chỉ
// đọc cấu hình bucket, không thử ghi: tệp thử sẽ bị khoá đủ 12 tháng.
func runArchive(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] != "status" {
		return &UsageError{Err: errors.New(usage)}
	}
	flags := flag.NewFlagSet("siemctl archive status", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // lỗi cờ đi ra qua UsageError, như mọi lỗi dùng sai khác
	path := flags.String("config", "", "path to the YAML config file")
	if err := flags.Parse(args[1:]); err != nil {
		return &UsageError{Err: fmt.Errorf("%w; %s", err, usage)}
	}
	if flags.NArg() > 0 {
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", flags.Arg(0), usage)}
	}
	shared, err := config.Load(env, *path)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	a := shared.Archive
	on, err := a.Enabled()
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	warnUnknownEnv(ctx, slog.New(slog.NewTextHandler(errOut, nil)), env)
	if !on {
		_, err := fmt.Fprintln(out, "Bản lưu: chưa bật. Khai mục archive.* trong cấu hình để bật.")
		return err
	}
	store, err := s3x.New(s3x.Config{
		Endpoint: a.Endpoint, Region: a.Region, Bucket: a.Bucket,
		AccessKey: a.AccessKey, SecretKey: a.SecretKey, CAFile: a.CAFile,
	})
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	ctx, cancel := context.WithTimeout(ctx, archiveTimeout)
	defer cancel()
	checkErr := store.Check(ctx)
	switch {
	case checkErr == nil:
		_, err = fmt.Fprintf(out, "Bản lưu: bucket %s ở %s dùng được: giữ mọi phiên bản, khoá chống xoá ít nhất %d ngày.\n",
			a.Bucket, a.Endpoint, s3x.MinLockDays)
	case errors.Is(checkErr, s3x.ErrUnprotected):
		_, err = fmt.Fprintf(out, "Bản lưu: bucket %s ở %s KHÔNG dùng được.\n", a.Bucket, a.Endpoint)
	default:
		_, err = fmt.Fprintf(out, "Bản lưu: chưa kiểm được bucket %s ở %s.\n", a.Bucket, a.Endpoint)
	}
	return errors.Join(checkErr, err)
}
