// Package catalog là phần tệp nguồn mà normalizer cần: parser, múi giờ và lớp thời hạn của từng
// nguồn. Hiện đọc cùng tệp YAML với cửa nhận (TD-01); giai đoạn 1 thay bằng bản chụp nguồn đọc từ
// PostgreSQL, giữ nguyên Lookup.
//
// Normalizer không import mã của cửa nhận (F-01), nên gói này tự đọc tệp. Nó khai đủ mọi khoá, kể
// cả khoá chỉ cửa nhận dùng, để khoá lạ (và tệp kiểu cũ) thành lỗi khởi động ở cả hai bên. Bài
// TestRegistry_BothReaders ở internal/app canh hai bên khai giống nhau.
package catalog

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"time"
	// Nạp cơ sở dữ liệu múi giờ vào binary: image distroless không có /usr/share/zoneinfo,
	// thiếu nó thì nguồn khai "Asia/Ho_Chi_Minh" làm Normalizer không khởi động được.
	_ "time/tzdata"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/normalize/retention"
)

// maxRetentionDays là số ngày giữ lớn nhất, khoảng 27 năm. Cột expires_at là DateTime, hết ở năm
// 2105: số lớn hơn mức đó trừ đi ngày nhận đẩy mọi sự kiện của nguồn vào topic lỗi, mà tiến trình
// vẫn chạy như thường. Trần này còn đúng cho log nhận tới năm 2078.
const maxRetentionDays = 10000

// Source là cấu hình một nguồn mà Normalizer dùng.
type Source struct {
	Parser   string         // tên parser gán cho nguồn
	Location *time.Location // múi giờ cho định dạng không có múi giờ (RFC 3164)
}

// Catalog tra nguồn và lớp thời hạn theo source_id. Chỉ đọc sau Parse, dùng đồng thời được.
type Catalog struct {
	sources map[string]entry
}

// entry là một nguồn đã kiểm.
type entry struct {
	source Source
	policy retention.Policy
}

// Lookup trả cấu hình nguồn và lớp thời hạn của nó; false khi sourceID không có trong tệp.
func (c *Catalog) Lookup(sourceID string) (Source, retention.Policy, bool) {
	e, ok := c.sources[sourceID]
	return e.source, e.policy, ok
}

// file là toàn bộ tệp nguồn. Các khoá đánh dấu "cửa nhận" được khai để không bị coi là khoá lạ,
// và không dùng ở đây.
type file struct {
	StorageClasses []struct {
		StorageClass  *int   `yaml:"storage_class"`
		Name          string `yaml:"name"`
		RetentionDays int    `yaml:"retention_days"`
	} `yaml:"storage_classes"`
	Sources []struct {
		SourceID        string   `yaml:"source_id"`
		Kind            string   `yaml:"kind"`             // cửa nhận
		AllowedChannels []string `yaml:"allowed_channels"` // cửa nhận
		Parser          string   `yaml:"parser"`
		Timezone        string   `yaml:"timezone"`
		MaxRecordBytes  int      `yaml:"max_record_bytes"` // cửa nhận
		StorageClass    *int     `yaml:"storage_class"`
		CertFingerprint string   `yaml:"cert_fingerprint_sha256"` // cửa nhận
	} `yaml:"sources"`
}

// Load đọc và kiểm tệp nguồn ở path.
func Load(path string) (*Catalog, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: đường dẫn do người vận hành cấu hình
	if err != nil {
		return nil, fmt.Errorf("read registry file: %w", err)
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("registry file %s: %w", path, err)
	}
	return c, nil
}

// Parse dựng Catalog từ nội dung YAML. Lỗi liệt kê mọi chỗ sai một lần, để người vận hành
// sửa một lượt (quy-tac-code mục 6).
func Parse(b []byte) (*Catalog, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var f file
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("decode yaml: %w", err)
	}
	var errs []error
	classes := map[int]retention.Policy{}
	for _, sc := range f.StorageClasses {
		switch {
		case sc.StorageClass == nil || *sc.StorageClass < 0 || *sc.StorageClass > 7:
			errs = append(errs, fmt.Errorf("storage class %q: storage_class must be 0..7", sc.Name))
		case sc.RetentionDays <= 0:
			errs = append(errs, fmt.Errorf("storage class %q: retention_days must be positive", sc.Name))
		case sc.RetentionDays > maxRetentionDays:
			errs = append(errs, fmt.Errorf("storage class %q: retention_days must be at most %d", sc.Name, maxRetentionDays))
		default:
			if _, dup := classes[*sc.StorageClass]; dup {
				errs = append(errs, fmt.Errorf("storage_class %d: duplicate", *sc.StorageClass))
			}
			classes[*sc.StorageClass] = retention.Policy{
				StorageClass:  uint32(*sc.StorageClass), //nolint:gosec // G115: đã kiểm 0..7
				RetentionDays: sc.RetentionDays,
			}
		}
	}

	c := &Catalog{sources: map[string]entry{}}
	for _, s := range f.Sources {
		if s.SourceID == "" {
			errs = append(errs, errors.New("source without source_id"))
			continue
		}
		if _, dup := c.sources[s.SourceID]; dup {
			errs = append(errs, fmt.Errorf("source %s: duplicate", s.SourceID))
			continue
		}
		if s.StorageClass == nil {
			errs = append(errs, fmt.Errorf("source %s: storage_class missing", s.SourceID))
			continue
		}
		p, ok := classes[*s.StorageClass]
		if !ok {
			errs = append(errs, fmt.Errorf("source %s: unknown storage_class %d", s.SourceID, *s.StorageClass))
			continue
		}
		tz := s.Timezone
		if tz == "" {
			tz = "UTC"
		}
		loc, err := time.LoadLocation(tz)
		if err != nil {
			errs = append(errs, fmt.Errorf("source %s: timezone %q: %w", s.SourceID, tz, err))
			continue
		}
		c.sources[s.SourceID] = entry{source: Source{Parser: s.Parser, Location: loc}, policy: p}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}
