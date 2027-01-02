package live

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/atomicfile"
)

const (
	fileName    = "live.json"
	fileVersion = 1
	// maxCount là số bản lớn nhất tin được khi đọc từ tệp. Không bản cài nào gần tới; lớn hơn là tệp hỏng, và tin nó thì
	// mỗi nguồn chỉ còn được một phần nghìn hạn mức.
	maxCount = 1000
)

// saved là nội dung tệp state_dir/live.json: các số của lần chạy trước, để bật lại khi PostgreSQL đang chết mà không phải
// đoán mình là bản duy nhất. saved_at chỉ cho người đọc: số cũ bao nhiêu cũng gần sự thật hơn số 1, và 15 giây đọc được
// PostgreSQL là sửa xong.
type saved struct {
	Version int            `json:"version"`
	Install uuid.UUID      `json:"install"`
	Counts  map[string]int `json:"counts"`
	SavedAt time.Time      `json:"saved_at"`
}

// alone là các số khi không biết gì: mỗi target một bản.
func alone() [targets]int {
	var n [targets]int
	for i := range n {
		n[i] = 1
	}
	return n
}

// loadCounts đọc tệp trong dir; dir rỗng hay tệp chưa có thì trả alone, không lỗi. Tệp hỏng, của bản cài khác hay chứa số vô
// lý thì cũng trả alone, kèm lý do để log: một số sai thì các số kia cũng không đáng tin, nên bỏ cả tệp. Gọi một lần, lúc tạo
// Counter.
func loadCounts(dir string, install uuid.UUID) ([targets]int, error) {
	if dir == "" {
		return alone(), nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, fileName)) //nolint:gosec // G304: state_dir do người vận hành đặt
	if errors.Is(err, fs.ErrNotExist) {
		return alone(), nil
	}
	if err != nil {
		return alone(), err
	}
	var s saved
	if err := json.Unmarshal(raw, &s); err != nil {
		return alone(), fmt.Errorf("decode %s: %w", fileName, err)
	}
	if s.Version != fileVersion {
		return alone(), fmt.Errorf("%s has version %d, want %d", fileName, s.Version, fileVersion)
	}
	if s.Install != install {
		return alone(), fmt.Errorf("%s belongs to install %s", fileName, s.Install)
	}
	var n [targets]int
	for i, t := range order {
		c := s.Counts[string(t)] // vắng thì là 0, rơi vào nhánh dưới
		if c < 1 || c > maxCount {
			return alone(), fmt.Errorf("%s says %d running %s instances", fileName, c, t)
		}
		n[i] = c
	}
	return n, nil
}

// saveCounts ghi các số xuống tệp trong dir, nguyên vẹn hoặc không đổi gì (atomicfile). dir rỗng thì không làm gì. Vài tiến
// trình chung một state_dir ghi đè nhau cũng vô hại: chúng đếm cùng một bảng.
func saveCounts(dir string, install uuid.UUID, n [targets]int) error {
	if dir == "" {
		return nil
	}
	s := saved{Version: fileVersion, Install: install, Counts: make(map[string]int, targets), SavedAt: time.Now().UTC().Truncate(time.Second)}
	for i, t := range order {
		s.Counts[string(t)] = n[i]
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, fileName), raw, 0o600)
}
