package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Bước sao lưu chung của nâng cấp và tiếp quản (LLD 13 mục 3.8): một bản dump PostgreSQL đọc lại được, và bản chép của
// những tệp sắp bị đổi. Bản dump dành cho người khôi phục bằng tay; siemctl không bao giờ tự nạp lại nó.

// Hai tệp mà mỗi lần nâng cấp hay tiếp quản để lại trong thư mục của nó.
const (
	dumpFile = "postgres.dump"
	logFile  = "upgrade.log"
)

// bestEffort ghi cố gắng hết sức. Nó bọc bản ghi của keepLog: đĩa đầy làm hỏng bản ghi thì không được làm hỏng theo
// lệnh Compose đang in ra đó, nhất là lệnh của lúc quay lui.
type bestEffort struct{ w io.Writer }

// Write ghi p rồi luôn báo đã ghi đủ, bỏ lỗi của writer bên dưới.
func (b bestEffort) Write(p []byte) (int, error) {
	_, _ = b.w.Write(p)
	return len(p), nil
}

// keepLog chép mọi thứ in ra màn hình từ đây, kể cả lời của Docker Compose, vào <work>/upgrade.log (LLD 13 mục 7): phiên
// SSH mất giữa chừng thì vẫn đọc được lần đó hỏng ở đâu. Bí mật tới container qua môi trường và tệp nên không đi qua đầu
// ra. Gọi restore để đóng tệp và trả đầu ra cũ. Không mở được tệp thì chỉ báo một dòng: thiếu bản ghi không phải lý do
// để không nâng cấp. Đổi in.out, nên chỉ goroutine đang chạy lệnh được gọi.
func (in *Installer) keepLog(work string) (restore func()) {
	path := filepath.Join(in.dir, work, logFile)
	err := os.MkdirAll(filepath.Dir(path), 0o700)
	var f *os.File
	if err == nil {
		f, err = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // G304: tên cố định
	}
	if err != nil {
		in.say("  chú ý  không ghi được bản ghi " + path + ": " + err.Error())
		return func() {}
	}
	screen := in.out
	in.out = io.MultiWriter(screen, bestEffort{f})
	return func() {
		in.out = screen
		_ = f.Close()
	}
}

// backup dump PostgreSQL của bản đang chạy (stack running) và chép các tệp files (tính từ thư mục cài) vào work. Tệp
// không có thì bỏ qua: bản cài script không nhất thiết có đủ. Chặn tới khi xong hay quá dumpTimeout.
func (in *Installer) backup(ctx context.Context, running composeStack, work string, files []string) error {
	for _, dir := range []string{upgradesDir, work} {
		if err := in.makeDir(dir, 0o700); err != nil {
			return err
		}
	}
	for _, rel := range files {
		path := filepath.Join(in.dir, rel)
		data, err := os.ReadFile(path) //nolint:gosec // G304: tệp của chính bản cài, tên do mã này đặt
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return in.sudoHint(err)
		}
		// Bản chép mang bí mật (secrets.env) thì không được rộng quyền hơn thư mục 0700 đang giữ nó; 0600 cho mọi tệp.
		if err := in.write(work+"/"+filepath.Base(rel), data, 0o600); err != nil {
			return err
		}
	}
	return in.dump(ctx, running, work)
}

// dump chạy pg_dump trong container postgres qua `compose exec`, rồi đọc lại mục lục bằng pg_restore --list: một tệp
// cụt hay hỏng bị phát hiện trước khi đổi bất cứ thứ gì. Ghi vào tệp tạm rồi đổi tên, nên tên postgres.dump chỉ có
// khi bản dump trọn vẹn.
func (in *Installer) dump(ctx context.Context, running composeStack, work string) (err error) {
	ctx, cancel := context.WithTimeout(ctx, dumpTimeout)
	defer cancel()
	path := filepath.Join(in.dir, work, dumpFile)
	partial := path + ".part"
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // G304: tên cố định
	if err != nil {
		return in.sudoHint(err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(partial)
		}
	}()
	var stderr bytes.Buffer
	err = in.runCompose(ctx, running, stackCall{stdout: f, stderr: &stderr},
		"exec", "-T", servicePostgres, "pg_dump", "-Fc", "-U", "siem_admin", "-d", "siem")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		_, _ = io.Copy(in.out, &stderr)
		return fmt.Errorf("dump PostgreSQL (is the disk of %s full?): %w", in.dir, err)
	}
	r, err := os.Open(partial) //nolint:gosec // G304: tệp vừa ghi
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	stderr.Reset()
	if err = in.runCompose(ctx, running, stackCall{stdin: r, stdout: io.Discard, stderr: &stderr},
		"exec", "-T", servicePostgres, "pg_restore", "--list"); err != nil {
		_, _ = io.Copy(in.out, &stderr)
		return fmt.Errorf("the PostgreSQL dump cannot be read back: %w", err)
	}
	return os.Rename(partial, path)
}
