package loggen

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Ledger là sổ của bài cắt điện (LLD 05 mục 3.9): mỗi lô đã nhận 200 là một dòng, và dòng đó nằm chắc trên
// đĩa trước khi lô kế của cùng goroutine đi. *os.File thoả giao diện này; test thay bằng một bản ghi lại
// thứ tự gọi.
type Ledger interface {
	io.Writer
	// Sync chỉ trả về khi mọi thứ đã Write nằm trên đĩa.
	Sync() error
}

// LedgerEntry là một dòng của sổ. Đủ để người khác tính lại từng event_id mà không hỏi siem-go: mã lô, và
// đúng những byte đã gửi.
type LedgerEntry struct {
	// Batch là Idempotency-Key của lô.
	Batch string `json:"batch"`
	// Lines là số dòng log mà siem-go đã nhận.
	Lines int `json:"lines"`
	// Body là nguyên thân đã gửi, mỗi dòng log kết thúc bằng '\n'. Kiểu []byte nên JSON ghi nó bằng base64:
	// chuỗi JSON thì byte không phải UTF-8 bị thay, và event_id tính lại sẽ khác.
	Body []byte `json:"body"`
}

// CreateLedger mở một sổ mới tại path. Tệp đã có là lỗi: ghi đè sổ của lượt trước là mất bằng chứng của lượt
// đó. Thư mục cũng được Sync, vì tên tệp nằm trong thư mục chứ không trong tệp.
func CreateLedger(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: người chạy công cụ chọn tệp
	if err != nil {
		return nil, fmt.Errorf("create ledger: %w", err)
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return nil, errors.Join(fmt.Errorf("create ledger: %w", err), f.Close())
	}
	return f, nil
}

// syncDir đẩy danh sách tên của thư mục dir xuống đĩa.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: thư mục của tệp người chạy đã chọn
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// ReadLedger đọc sổ. Dòng cuối không có '\n' là dòng đang ghi dở lúc loggen bị giết: Sync của nó chưa xong
// nên nó chưa phải lời hứa nào, và bị bỏ. Hỏng ở chỗ khác là lỗi.
func ReadLedger(r io.Reader) ([]LedgerEntry, error) {
	var entries []LedgerEntry
	in := bufio.NewReader(r)
	for {
		line, err := in.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return entries, nil // line, nếu có, là dòng dở
		}
		if err != nil {
			return nil, fmt.Errorf("read ledger: %w", err)
		}
		var e LedgerEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("read ledger: entry %d: %w", len(entries)+1, err)
		}
		entries = append(entries, e)
	}
}

// appendEntry ghi một lô vào sổ rồi Sync. Cả dòng đi trong một lần Write, nên bị giết giữa chừng thì chỉ
// dòng cuối bị dở.
func appendEntry(l Ledger, b *httpBatch) error {
	line, err := json.Marshal(LedgerEntry{Batch: b.id, Lines: len(b.records), Body: b.body})
	if err != nil {
		return fmt.Errorf("write ledger: %w", err)
	}
	if _, err := l.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write ledger: %w", err)
	}
	if err := l.Sync(); err != nil {
		return fmt.Errorf("sync ledger: %w", err)
	}
	return nil
}
