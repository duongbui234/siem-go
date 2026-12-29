// Package atomicfile ghi một tệp theo cách không bao giờ để lại tệp dở. Dùng cho tệp mà tiến trình
// khác hay lần khởi động sau phải đọc được nguyên vẹn: bản chụp nguồn, tệp chặn khẩn, tệp GeoIP tải về.
package atomicfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Write đặt data vào path với quyền perm: viết vào tệp tạm cùng thư mục, fsync, đổi tên đè lên path,
// rồi fsync thư mục để việc đổi tên cũng bền. Người đọc thấy tệp cũ nguyên vẹn hoặc tệp mới nguyên
// vẹn, kể cả khi máy sập giữa chừng. Thư mục phải có sẵn.
//
// Lỗi thì tệp tạm được xoá và path giữ nguyên, trừ lỗi của fsync thư mục: khi đó path đã mang nội dung
// mới nhưng chưa chắc còn sau khi mất điện.
func Write(path string, data []byte, perm fs.FileMode) error {
	return WriteFrom(path, perm, func(tmp *os.File) error {
		_, err := tmp.Write(data)
		return err
	})
}

// WriteFrom làm như Write, nhưng nội dung do fill ghi vào tệp tạm: dùng khi nội dung lớn, không nên giữ
// trong RAM, hay phải kiểm trước khi đổi tên. fill đọc lại được tệp tạm qua tmp.Name() và không đóng tmp.
// fill trả lỗi thì tệp tạm bị xoá, path giữ nguyên và lỗi đó được trả về.
func WriteFrom(path string, perm fs.FileMode, fill func(tmp *os.File) error) (err error) {
	dir := filepath.Dir(path)
	// Tên riêng cho mỗi lần ghi, để hai tiến trình ghi cùng lúc không viết vào tệp của nhau.
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close() // có thể đã đóng rồi
			_ = os.Remove(tmp.Name())
		}
	}()
	// CreateTemp tạo tệp 0600; Chmod đặt đúng quyền đã đòi mà không qua umask.
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := fill(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	renamed = true
	d, err := os.Open(dir) //nolint:gosec // G304: thư mục chứa chính tệp vừa ghi
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
