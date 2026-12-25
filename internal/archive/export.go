package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// tempPattern là tên của tệp tạm; dấu * là phần ngẫu nhiên. sweep dọn theo đúng mẫu này, nên không đụng tệp khác.
const tempPattern = "export-*.parquet.age"

// shortError là một dải mà kho thiếu sự kiện không rõ lý do.
type shortError struct {
	r       offsets.Range
	missing int64
}

// Error nói dải nào thiếu bao nhiêu.
func (e *shortError) Error() string {
	return fmt.Sprintf("the store lacks %d events of %s with no recorded reason", e.missing, e.r)
}

// export xuất dải r của một partition thành một tệp và ghi nhận nó, theo chín bước của LLD 05 mục 3.11. Dải thật có thể
// ngắn hơn r khi có quá nhiều phần thiếu có lý do; xem To của kết quả. Kho thiếu mà không rõ lý do thì trả *shortError và
// chưa ghi gì ra ngoài.
//
// Thứ tự là phần quan trọng nhất: tệp, tải về băm lại, bản kê, rồi mới tới PostgreSQL. Chết ở đâu thì thứ đứng sau cũng
// chưa có, nên không bao giờ có một bản kê trỏ vào tệp dở.
//
// Tệp này sẽ làm bucket quá trần thì trả *fullError, cũng chưa ghi gì ra ngoài. Chỉ biết cỡ thật sau khi đã nén và mã hoá, nên phải làm xong
// tệp tạm rồi mới hỏi được.
//
// s khác nil thì trước hết tìm trên kho đối tượng xem dải này đã được xuất chưa; thấy thì chỉ ghi nhận nó.
func (a *Archiver) export(ctx context.Context, h *lease.Held, s *shelf, topicID uuid.UUID, partition int32, r offsets.Range) (File, error) {
	excused, r, err := reconcile.ReadExcused(ctx, a.cfg.DB, topicID, partition, r, maxExcused)
	if err != nil {
		return File{}, err
	}
	sum, err := a.cfg.Replica.Summarize(ctx, topicID, partition, r)
	if err != nil {
		return File{}, fmt.Errorf("archive partition %d %s: %w", partition, r, err)
	}
	day := sum.MinReceived
	if sum.Offsets == 0 {
		day = time.Now() // cả dải là phần có lý do: không có giờ nhận nào để theo
	}
	if s != nil {
		// Trước khi xét đủ hay chưa: tệp có sẵn đã được xét lúc nó được xuất, và dải của nó có thể dài hơn phần PostgreSQL
		// còn nhớ là đã đối soát.
		if f, ok, err := a.adopt(ctx, h, s, topicID, partition, r.From, day); err != nil || ok {
			return f, err
		}
	}
	if err := a.complete(ctx, topicID, partition, r, excused); err != nil {
		return File{}, err
	}

	m := Manifest{
		Version: manifestVersion, Install: a.cfg.Install, TopicID: topicID, Partition: partition, Range: r,
		Rows: sum.Offsets, EventIDs: sum.EventIDs, Excused: excuses(excused), Schema: Schema,
		MinTime: sum.MinTime, MaxTime: sum.MaxTime, MaxIngestTime: sum.MaxIngest,
	}
	key := fileKey(day, topicID, partition, r)

	tmp, err := os.CreateTemp(a.dir, tempPattern) // 0600
	if err != nil {
		return File{}, fmt.Errorf("archive temporary file: %w", err)
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name()) // còn sót thì sweep của lượt sau dọn
	}()
	if err := a.seal(ctx, tmp, &m); err != nil {
		return File{}, fmt.Errorf("archive partition %d %s: %w", partition, r, err)
	}
	manifest, err := encodeManifest(&m)
	if err != nil {
		return File{}, err
	}
	if err := a.budget.take(m.Bytes + int64(len(manifest)) + versionRoom); err != nil {
		return File{}, err
	}
	if err := a.upload(ctx, key, tmp, &m); err != nil {
		return File{}, err
	}
	f := File{Key: key, Manifest: m, fresh: true}
	if err := h.Tx(ctx, func(tx pgx.Tx) error { return insertFile(ctx, tx, f) }); err != nil {
		return File{}, err
	}
	a.cfg.Log.InfoContext(ctx, "archived a range", logging.KeyFile, key, logging.KeyPartition, partition,
		logging.KeyFirstOffset, r.From, logging.KeyLastOffset, r.To-1, logging.KeyCount, m.Rows)
	return f, nil
}

// complete đòi mọi offset của r, trừ phần có lý do, đều có trong kho. Trừ tập hợp chứ không trừ số: một dòng có lý do mà
// lại có trong kho sẽ che đúng một dòng thiếu thật.
func (a *Archiver) complete(ctx context.Context, topicID uuid.UUID, partition int32, r offsets.Range, excused map[reconcile.Reason]offsets.Set) error {
	need := offsets.NewSet(r)
	for _, set := range excused {
		need = need.Minus(set)
	}
	if need.Len() == 0 {
		return nil
	}
	have, err := a.cfg.Replica.CountOffsets(ctx, topicID, map[int32]offsets.Set{partition: need})
	if err != nil {
		return fmt.Errorf("archive partition %d %s: %w", partition, r, err)
	}
	if missing := need.Len() - have[partition]; missing > 0 {
		return &shortError{r: r, missing: missing}
	}
	return nil
}

// seal lấy dải của m từ kho vào tmp, đã mã hoá, và điền hai băm cùng cỡ tệp vào m. Dữ liệu chảy thẳng:
//
//	kho → băm Parquet → age → băm tệp → tmp
//
// nên bộ nhớ không tăng theo cỡ tệp. Bản chưa mã hoá không bao giờ chạm đĩa.
func (a *Archiver) seal(ctx context.Context, tmp *os.File, m *Manifest) error {
	plain, stored := sha256.New(), sha256.New()
	sealed, err := age.Encrypt(io.MultiWriter(tmp, stored), a.recipients...)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	rows, err := a.cfg.Replica.WriteParquet(ctx, m.TopicID, m.Partition, m.Range, io.MultiWriter(plain, sealed))
	if err != nil {
		return err
	}
	if err := sealed.Close(); err != nil { // khối cuối của age chỉ được ghi ở đây; quên là một tệp không giải mã được
		return fmt.Errorf("encrypt: %w", err)
	}
	if rows != m.Rows {
		// Kho vừa xoá một phần đúng lúc này, hay câu trả lời bị cắt. Lượt sau hỏi lại từ đầu.
		return fmt.Errorf("the store sent %d rows, it had %d a moment ago", rows, m.Rows)
	}
	if m.Bytes, err = tmp.Seek(0, io.SeekCurrent); err != nil {
		return err
	}
	m.SHA256Plain, m.SHA256Stored = Digest(plain.Sum(nil)), Digest(stored.Sum(nil))
	return nil
}

// upload gửi tmp lên kho đối tượng, tải đúng phiên bản vừa ghi về để băm lại, rồi mới gửi bản kê. Băm lại vì kho nói "đã
// nhận" không có nghĩa là nó giữ đúng những byte đó, và phát hiện ra một năm sau thì không còn gì để gửi lại.
func (a *Archiver) upload(ctx context.Context, key string, tmp *os.File, m *Manifest) error {
	ctx, cancel := context.WithTimeout(ctx, 2*transferTime(m.Bytes))
	defer cancel()
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var err error
	if m.VersionID, err = a.cfg.Store.Put(ctx, key, tmp, m.Bytes); err != nil {
		return err
	}
	got, err := digestOf(ctx, a.cfg.Store, key, m.VersionID)
	if err != nil {
		return err
	}
	if got != m.SHA256Stored {
		return fmt.Errorf("object store: %q version %q reads back with a different hash: %w", key, m.VersionID, ErrDamaged)
	}
	body, err := encodeManifest(m)
	if err != nil {
		return err
	}
	_, err = a.cfg.Store.Put(ctx, manifestKey(key), bytes.NewReader(body), int64(len(body)))
	return err
}

// encodeManifest viết bản kê đúng như nó nằm trên kho.
func encodeManifest(m *Manifest) ([]byte, error) {
	body, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return nil, fmt.Errorf("encode manifest: %w", err)
	}
	return body, nil
}

// ErrDamaged là lỗi khi một tệp của bản lưu đọc về không khớp băm đã ghi.
var ErrDamaged = errors.New("archived file does not match its recorded hash")

// digestOf tải một phiên bản và băm nó, không giữ nội dung. ctx phải có hạn.
func digestOf(ctx context.Context, store Store, key, version string) (Digest, error) {
	body, err := store.Get(ctx, key, version)
	if err != nil {
		return Digest{}, err
	}
	defer func() { _ = body.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, body); err != nil {
		return Digest{}, fmt.Errorf("object store: read %q: %w", key, err)
	}
	return Digest(h.Sum(nil)), nil
}

// transferTime là hạn để gửi hay tải size byte: một phút, cộng thời gian ở 256 KB mỗi giây. Đường truyền chậm hơn thế thì
// không theo kịp chính lượng log đang vào.
func transferTime(size int64) time.Duration {
	return time.Minute + time.Duration(size/(256<<10))*time.Second
}
