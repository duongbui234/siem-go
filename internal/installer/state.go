package installer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/duongbui234/siem-go/internal/platform/atomicfile"
)

// Trạng thái của một lần nâng cấp hay tiếp quản (LLD 13 mục 3.8). Nó được ghi TRƯỚC mỗi bước, bằng tệp tạm, fsync và
// đổi tên, nên mất điện lúc nào thì lần chạy sau cũng biết mình đã đi tới đâu: chưa đổi gì thì làm lại, đã đổi
// container thì quay lui trước.

const (
	// stateFile giữ trạng thái của lần nâng cấp hay tiếp quản gần nhất.
	stateFile = "upgrade.json"
	// lockFile là khoá của thư mục cài: hai lệnh cùng đổi một bản cài là hỏng.
	lockFile = ".lock"
)

// step là bước đang chạy của một lần nâng cấp hay tiếp quản. Bước "kiểm" không ghi vì nó không đổi gì.
type step string

// Các bước, theo thứ tự chạy, rồi ba kết cục.
const (
	stepBackup  step = "backup"  // dump PostgreSQL và chép tệp cũ
	stepPrepare step = "prepare" // viết tệp của bản mới cạnh bản đang chạy
	stepMigrate step = "migrate" // tạo bảng bằng image mới, bản cũ vẫn chạy
	stepSwap    step = "swap"    // đổi container: từ đây hỏng là phải quay lui
	stepVerify  step = "verify"  // /readyz, đúng bản, sự kiện thử
	stepFinish  step = "finish"  // bản mới đã đạt: ghi nốt tệp
	stepDone    step = "done"
	// stepRolledBack và stepRollbackFailed là kết cục khi bước đổi hay bước thử hỏng.
	stepRolledBack     step = "rolled-back"
	stepRollbackFailed step = "rollback-failed"
)

// changed báo bước này đã (hoặc có thể đã) đổi container đang chạy, nên chạy lại phải quay lui trước.
func (s step) changed() bool { return s == stepSwap || s == stepVerify || s == stepRollbackFailed }

// pending báo một lần chạy trước còn dở dang: chưa tới kết cục nào.
func (s step) pending() bool { return s != "" && s != stepDone && s != stepRolledBack }

// operation là loại việc đang dở.
type operation string

// Hai việc đi qua máy trạng thái này.
const (
	opUpgrade operation = "upgrade"
	opAdopt   operation = "adopt"
)

// progress là nội dung của upgrade.json. Chỉ giữ thứ cần để quay lui hay làm nốt, không có bí mật.
type progress struct {
	Operation operation `json:"operation"`
	Step      step      `json:"step"`
	// Work là thư mục chứa bản dump và tệp cũ, tính từ thư mục cài, ví dụ upgrades/20261230T101500Z.
	Work string `json:"work"`
	// From và To là phiên bản trước và sau.
	From string `json:"from"`
	To   string `json:"to"`
	// Stores là lần này được phép đổi image của ba kho (cờ -stores): quay lui không trả image của chúng về, mà giữ
	// StoreImages (kafka, clickhouse) và PostgresImage của bản mới.
	Stores        bool              `json:"stores"`
	StoreImages   map[string]string `json:"store_images,omitempty"`
	PostgresImage string            `json:"postgres_image,omitempty"`
	// OldImage là mã image của container siem-go trước khi đổi, để kiểm rằng quay lui ra đúng nó.
	OldImage string `json:"old_image"`
	// OldFiles là các tệp Compose mà bản script đang chạy dùng, đọc từ nhãn của container trước khi đổi.
	OldFiles []string `json:"old_files,omitempty"`
	// MadeSecrets, MadeStack: tiếp quản đã tạo secrets/, stack/ nên quay lui được xoá chúng.
	MadeSecrets bool `json:"made_secrets,omitempty"`
	MadeStack   bool `json:"made_stack,omitempty"`
}

// readProgress đọc upgrade.json; chưa có tệp thì trả progress rỗng.
func readProgress(dir string) (progress, error) {
	var p progress
	data, err := os.ReadFile(filepath.Join(dir, stateFile)) //nolint:gosec // G304: tệp trong thư mục cài người chạy chỉ ra
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return p, nil
	case err != nil:
		return p, fmt.Errorf("read the upgrade state: %w (run as the user who installed)", err)
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return p, fmt.Errorf("%s is damaged: %w; look in %s/upgrades for the copies of the last run", filepath.Join(dir, stateFile), err, dir)
	}
	return p, nil
}

// saveProgress ghi upgrade.json bền trên đĩa trước khi bước p.Step chạy.
func (in *Installer) saveProgress(p progress) error {
	if err := in.at("state " + string(p.Step)); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(in.dir, stateFile), append(data, '\n'), 0o600)
}

// lockDir giữ khoá độc quyền của thư mục cài tới khi release được gọi, hay tiến trình thoát. Không chờ: lệnh thứ hai
// bị từ chối ngay, thay vì treo rồi đổi bản cài ngay sau lệnh đầu. Thư mục phải có sẵn.
func lockDir(dir string) (release func(), err error) {
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: tên cố định
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w (run as the user who installed)", dir, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // G115: fd nhỏ
		_ = f.Close()
		return nil, fmt.Errorf("another siemctl command is changing %s; wait for it to finish (%w)", dir, err)
	}
	// Nhả bằng LOCK_UN chứ không chỉ đóng tệp: tiến trình con đang được sinh (lệnh docker ở goroutine khác) giữ một bản
	// của fd cho tới khi exec, nên chỉ đóng thì khoá còn thêm một lúc và lần giữ kế tiếp bị từ chối oan.
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:gosec // G115: fd nhỏ
		_ = f.Close()
	}, nil
}
