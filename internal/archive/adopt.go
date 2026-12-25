package archive

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// Tệp này là phần "làm lại không ghi thêm" (LLD 05 mục 3.11). Lần trước chết sau khi gửi bản kê mà chưa kịp ghi vào
// PostgreSQL, hay PostgreSQL vừa quay về hôm qua, thì dải kế tiếp đã nằm trọn trên kho đối tượng. Xuất lại nó là có hai tệp
// cho cùng những offset đó. Dấu hiệu "đã xong" là bản kê, không phải băm: age mã hoá ra byte khác nhau mỗi lần.

// maxManifest là cỡ lớn nhất của một bản kê được đọc: 10.000 dải có lý do dài khoảng 1 MB. Trần đứng đó vì nội dung đến từ
// ngoài (biên B8).
const maxManifest = 4 << 20

// shelf là những bản kê thấy được trên kho đối tượng, đọc từng ngày một khi cần tới. Sống trong một lượt.
type shelf struct {
	store Store
	days  map[string]map[string]s3x.Version // ngày → tên bản kê → phiên bản ĐẦU TIÊN của nó
}

// newShelf trả một shelf chưa đọc gì.
func newShelf(store Store) *shelf {
	return &shelf{store: store, days: map[string]map[string]s3x.Version{}}
}

// day liệt kê các bản kê của một ngày, một lần cho mỗi ngày. Tên có nhiều phiên bản thì lấy bản đầu tiên: khoá của jobs
// đè được một bản kê, nhưng không xoá được bản gốc (T-34).
func (s *shelf) day(ctx context.Context, day string) (map[string]s3x.Version, error) {
	if seen, ok := s.days[day]; ok {
		return seen, nil
	}
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	seen := map[string]s3x.Version{}
	for v, err := range s.store.Versions(ctx, Prefix+"dt="+day+"/") {
		if err != nil {
			return nil, err
		}
		if !v.Deleted && strings.HasSuffix(v.Key, manifestSuffix) {
			seen[v.Key] = v // cùng tên thì mới trước cũ sau, nên lần ghi cuối cùng là bản đầu tiên
		}
	}
	s.days[day] = seen
	return seen, nil
}

// listTimeout là hạn liệt kê một ngày: khoảng 1.200 tên, hai lần hỏi.
const listTimeout = 2 * time.Minute

// find tìm bản kê của dải bắt đầu đúng ở from, trong mọi ngày từ since tới now; key rỗng khi không có. Lùi thêm một ngày vì
// ngày trong tên lấy theo dòng nhận sớm nhất của dải cũ, mà dải đó có thể dài hơn dải ta đang xét.
func (s *shelf) find(ctx context.Context, topicID uuid.UUID, partition int32, from int64, since, now time.Time) (key, version string, err error) {
	for d := since.UTC().AddDate(0, 0, -1); !d.After(now.UTC().AddDate(0, 0, 1)); d = d.AddDate(0, 0, 1) {
		names, err := s.day(ctx, d.Format(time.DateOnly))
		if err != nil {
			return "", "", err
		}
		prefix := filePrefix(d, topicID, partition, from)
		for name, first := range names {
			if strings.HasPrefix(name, prefix) {
				return name, first.ID, nil
			}
		}
	}
	return "", "", nil
}

// adopt ghi nhận tệp có sẵn trên kho đối tượng cho dải bắt đầu ở from, nếu có và nếu nó đúng là của ta. ok = false thì
// người gọi xuất như thường.
//
// Bản kê đến từ ngoài nên không được tin suông: ai có khoá ghi bucket đều đặt được một bản kê vào đúng chỗ này, và nhận nó
// là bỏ qua dải thật. Nó phải mang đúng mã bản cài, topic, partition, đầu dải; tệp nó trỏ tới phải tải về được và khớp băm;
// và số dòng phải bằng số kho đang có. Sai chỗ nào thì ghi log rồi xuất lại.
func (a *Archiver) adopt(ctx context.Context, h *lease.Held, s *shelf, topicID uuid.UUID, partition int32, from int64, since time.Time) (f File, ok bool, err error) {
	name, version, err := s.find(ctx, topicID, partition, from, since, time.Now())
	if err != nil || name == "" {
		return File{}, false, err
	}
	m, err := readManifest(ctx, a.cfg.Store, name, version)
	if err != nil {
		return File{}, false, err
	}
	why, err := a.doubt(ctx, name, m, topicID, partition, from)
	if err != nil {
		return File{}, false, err
	}
	if why != "" {
		a.cfg.Log.ErrorContext(ctx, "ignoring a manifest in the archive that does not match this installation, exporting the range again",
			logging.KeyFile, name, logging.KeyReason, why)
		return File{}, false, nil
	}
	f = File{Key: fileOf(name), Manifest: *m}
	if err := h.Tx(ctx, func(tx pgx.Tx) error { return insertFile(ctx, tx, f) }); err != nil {
		return File{}, false, err
	}
	a.cfg.Log.InfoContext(ctx, "recorded a file that was already in the archive", logging.KeyFile, f.Key, logging.KeyPartition, partition,
		logging.KeyFirstOffset, f.From, logging.KeyLastOffset, f.To-1, logging.KeyCount, f.Rows)
	return f, true, nil
}

// readManifest tải và đọc một bản kê. m là nil khi nội dung không đọc được: đó là kết luận về bản kê, còn err là không tải
// được.
func readManifest(ctx context.Context, store Store, name, version string) (m *Manifest, err error) {
	ctx, cancel := context.WithTimeout(ctx, transferTime(maxManifest))
	defer cancel()
	body, err := store.Get(ctx, name, version)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(body, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("object store: read %q: %w", name, err)
	}
	m = new(Manifest)
	if len(raw) > maxManifest || json.Unmarshal(raw, m) != nil {
		return nil, nil
	}
	return m, nil
}

// doubt trả lý do không được nhận bản kê m; rỗng là nhận được. err là chưa kiểm được, vì kho nào đó không trả lời.
func (a *Archiver) doubt(ctx context.Context, name string, m *Manifest, topicID uuid.UUID, partition int32, from int64) (why string, err error) {
	switch {
	case m == nil:
		return "it is not a readable manifest", nil
	case m.Version != manifestVersion:
		return fmt.Sprintf("it has format version %d", m.Version), nil
	case m.Install != a.cfg.Install:
		return "it belongs to another installation", nil
	case m.TopicID != topicID || m.Partition != partition || m.From != from || m.Len() == 0 || manifestKey(fileKey(dayOf(name), topicID, partition, m.Range)) != name:
		return "its content does not match its name", nil
	}
	sum, err := a.cfg.Replica.Summarize(ctx, topicID, partition, m.Range)
	if err != nil {
		return "", fmt.Errorf("check manifest %q: %w", name, err)
	}
	if sum.Offsets != m.Rows || sum.EventIDs != m.EventIDs {
		return fmt.Sprintf("it counts %d rows, the store has %d", m.Rows, sum.Offsets), nil
	}
	dctx, cancel := context.WithTimeout(ctx, transferTime(max(0, m.Bytes)))
	defer cancel()
	got, err := digestOf(dctx, a.cfg.Store, fileOf(name), m.VersionID)
	if err != nil {
		return "", err
	}
	if got != m.SHA256Stored {
		return "its file has a different hash", nil
	}
	return "", nil
}
