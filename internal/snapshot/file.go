package snapshot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Tệp bản chụp trên đĩa (LLD 03 mục 3.3): dòng đầu là "siem-snapshot 1 <sha256 của phần sau>", phần
// sau là JSON. Mã băm bắt tệp ghi dở hay hỏng đĩa; nó không chống người sửa được tệp, vì người đó cũng
// tính lại được mã. Quyền 0600 và thư mục 0700 là phần chống người khác trên máy.

// fileMagic mở đầu dòng đầu; số sau nó là phiên bản của dạng tệp.
const fileMagic = "siem-snapshot 1 "

// fileBody là phần JSON của tệp.
type fileBody[T any] struct {
	Install   uuid.UUID `json:"install"`
	Version   int64     `json:"version"`
	CheckedAt time.Time `json:"checked_at"`
	Table     T         `json:"table"`
}

// filePath trả đường dẫn tệp bản chụp của bảng name trong dir.
func filePath(dir, name string) string { return filepath.Join(dir, name+".snapshot") }

// decodeFile kiểm dòng đầu và mã băm rồi giải mã phần thân. Lỗi nghĩa là tệp không dùng được.
func decodeFile[T any](data []byte) (fileBody[T], error) {
	var out fileBody[T]
	head, body, _ := bytes.Cut(data, []byte("\n"))
	want, ok := bytes.CutPrefix(head, []byte(fileMagic))
	sum := sha256.Sum256(body)
	if !ok || string(want) != hex.EncodeToString(sum[:]) {
		return out, errors.New("bad header or checksum")
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return out, fmt.Errorf("decode: %w", err)
	}
	if out.Install == uuid.Nil {
		return out, errors.New("no install id")
	}
	return out, nil
}

// restore đọc tệp lúc khởi động. Chỉ New gọi, trước khi Holder được dùng. Lỗi duy nhất trả về là tệp
// của bản cài khác; mọi chỗ hỏng khác chỉ báo động rồi chờ nơi bền.
func (h *Holder[T]) restore() error {
	ctx := context.Background() // chưa có ctx của vòng chạy; chỉ dùng để ghi log
	data, err := os.ReadFile(h.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		h.diskErrors.Inc()
		h.log.ErrorContext(ctx, "cannot read snapshot file", logging.KeyError, err)
		return nil
	}
	body, err := decodeFile[T](data)
	if err != nil {
		h.diskErrors.Inc()
		h.log.ErrorContext(ctx, "ignoring damaged snapshot file", logging.KeyError, err)
		return nil
	}
	if body.Install != h.cfg.Install {
		return fmt.Errorf("%s holds a snapshot of install %s, this process is install %s: "+
			"each install needs its own state_dir", h.path, body.Install, h.cfg.Install)
	}
	sizes := h.cfg.Sizes(body.Table)
	if err := checkLimits(sizes); err != nil {
		h.log.ErrorContext(ctx, "ignoring unusable snapshot file", logging.KeyError, err)
		return nil
	}
	confirmed := body.CheckedAt
	if confirmed.After(time.Now()) {
		// Đồng hồ bị chỉnh lùi: không biết bản này cũ bao nhiêu, nên coi là rất cũ.
		confirmed = time.Time{}
	}
	h.cur.Store(&state[T]{value: &body.Table, sizes: sizes, version: body.Version, confirmed: confirmed})
	return nil
}

// persist ghi bản vừa nhận xuống đĩa và ghi nhớ kết quả cho Ready. Lỗi đĩa không làm lượt đọc hỏng:
// bản trong bộ nhớ vẫn dùng được.
func (h *Holder[T]) persist(ctx context.Context, value T, version int64) {
	err := h.save(value, version)
	h.diskFailed.Store(err != nil)
	if err != nil {
		h.diskErrors.Inc()
		if h.due("disk") {
			h.log.ErrorContext(ctx, "cannot write snapshot file; a restart would have no snapshot", logging.KeyError, err)
		}
	}
}

// save ghi tệp bản chụp theo cách không bao giờ để lại tệp dở: viết vào tệp tạm, fsync, đổi tên đè lên
// tệp cũ, rồi fsync thư mục để việc đổi tên cũng bền. Người đọc thấy tệp cũ nguyên vẹn hoặc tệp mới
// nguyên vẹn.
func (h *Holder[T]) save(value T, version int64) (err error) {
	body, err := json.Marshal(fileBody[T]{Install: h.cfg.Install, Version: version, CheckedAt: time.Now().UTC(), Table: value})
	if err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	sum := sha256.Sum256(body)
	data := append([]byte(fileMagic+hex.EncodeToString(sum[:])+"\n"), body...)

	if err := os.MkdirAll(h.cfg.Dir, 0o700); err != nil {
		return err
	}
	// CreateTemp tạo tệp với quyền 0600.
	tmp, err := os.CreateTemp(h.cfg.Dir, h.cfg.Name+".snapshot.*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close() // có thể đã đóng rồi
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), h.path); err != nil {
		return err
	}
	dir, err := os.Open(h.cfg.Dir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
