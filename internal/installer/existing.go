package installer

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Bước 2: nhìn xem máy đã có gì trước khi sinh bất cứ thứ gì. Sinh mật khẩu mới cho một kho cũ là tự khoá mình ở
// ngoài, và khoá bản cài mới thì mọi bí mật trong PostgreSQL thành rác (ca nano 21).

// composeEnvMark là dòng đầu của compose.env do siemctl ghi, để phân biệt với compose.env của deploy/single/setup.sh.
const composeEnvMark = "# Do siemctl install sinh"

// keptFiles là những tệp, tính từ thư mục cài, phải còn khi volume dữ liệu đã có: cấu hình mang mã bản cài, mọi bí
// mật, và chứng chỉ CA mà các nguồn log đã tin.
func keptFiles() []string {
	files := []string{"siem.yaml", "certs/public/ca.crt"}
	for _, spec := range secretSpecs {
		files = append(files, "secrets/"+spec.name)
	}
	return files
}

// checkExisting từ chối đi tiếp khi volume dữ liệu còn mà thư mục cài mất khoá. Không ghi gì, và không bao giờ xoá
// volume.
func (in *Installer) checkExisting(ctx context.Context) error {
	all, err := in.docker.Volumes(ctx)
	if err != nil {
		return err
	}
	var volumes []string
	for _, service := range []string{serviceKafka, serviceClickHouse, servicePostgres} {
		if name := in.set.project + "_" + service; slices.Contains(all, name) {
			volumes = append(volumes, name)
		}
	}
	if len(volumes) == 0 {
		return nil
	}
	missing, err := missingFiles(in.dir, keptFiles())
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		in.say("Dữ liệu cũ: có volume " + strings.Join(volumes, ", ") + " và đủ khoá của chúng; dùng lại.")
		return nil
	}
	in.say("DỪNG: Docker còn volume dữ liệu (" + strings.Join(volumes, ", ") + ") mà " + in.dir + " thiếu:")
	for _, f := range missing {
		in.say("  " + filepath.Join(in.dir, f))
	}
	in.say("Mật khẩu và khoá mới không mở được dữ liệu cũ, nên lệnh này không sinh gì cả. Hai đường:")
	in.say("  1. Chép các tệp trên từ bản sao của bạn về đúng chỗ (tệp trong secrets/ để quyền 0600), rồi chạy lại lệnh này.")
	in.say("     Phiếu khôi phục (siemctl backup kit) chỉ giữ SIEM_INSTALL_KEY, không giữ mật khẩu các kho.")
	in.say("  2. Chắc chắn không cần dữ liệu cũ thì tự xoá volume: docker volume rm " + strings.Join(volumes, " "))
	return fmt.Errorf("data volumes exist but %s lacks %d of their files, nothing was changed", in.dir, len(missing))
}

// missingFiles trả những tệp trong files (đường dẫn tính từ dir) không có hay rỗng. Lỗi khi không nhìn được, ví dụ
// secrets/ là của tài khoản khác: đoán "thiếu" lúc đó sẽ bảo người ta xoá dữ liệu còn mở được.
func missingFiles(dir string, files []string) ([]string, error) {
	var missing []string
	for _, f := range files {
		info, err := os.Stat(filepath.Join(dir, f))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			missing = append(missing, f)
		case err != nil:
			return nil, fmt.Errorf("check %s: %w (run as the user who installed)", filepath.Join(dir, f), err)
		case info.Size() == 0:
			missing = append(missing, f)
		}
	}
	return missing, nil
}

// scriptInstall báo dir là thư mục do deploy/single/setup.sh sinh: có secrets.env, hay có compose.env không mang dấu
// của siemctl. Thư mục chưa có hay trống thì không phải.
func scriptInstall(dir string) (bool, error) {
	_, err := os.Stat(filepath.Join(dir, "secrets.env"))
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("check %s: %w", dir, err)
	}
	f, err := os.Open(filepath.Join(dir, "compose.env")) //nolint:gosec // G304: tệp trong thư mục cài người chạy chỉ ra
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("check %s: %w", dir, err)
	}
	defer func() { _ = f.Close() }()
	first := bufio.NewScanner(f)
	if first.Scan() && strings.HasPrefix(first.Text(), composeEnvMark) {
		return false, nil
	}
	return true, first.Err()
}
