// Package catalog là phần Registry mà Normalizer cần: parser và múi giờ của nguồn, gói lưu
// trữ của tenant. Phase 1 đọc cùng tệp YAML với Ingest Gateway (06-4 mục 5.1, TD-01);
// Phase 2 thay bằng Registry PostgreSQL mà giữ nguyên Lookup.
//
// Normalizer không import mã của Ingest Gateway (F-01), nên gói này tự đọc phần nó cần và
// bỏ qua các khoá khác của tệp (vân tay chứng chỉ, hạn mức).
package catalog

import (
	"errors"
	"fmt"
	"os"
	"time"
	// Nạp cơ sở dữ liệu múi giờ vào binary: image distroless không có /usr/share/zoneinfo,
	// thiếu nó thì nguồn khai "Asia/Ho_Chi_Minh" làm Normalizer không khởi động được.
	_ "time/tzdata"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/mini-siem/internal/normalize/retention"
	"github.com/duongbui234/mini-siem/internal/tenant"
)

// Source là cấu hình một nguồn mà Normalizer dùng.
type Source struct {
	Parser   string         // tên parser gán cho nguồn (06-5 mục 2.2 quy tắc 1)
	Location *time.Location // múi giờ cho định dạng không có múi giờ (RFC 3164)
}

// Catalog tra nguồn và gói lưu trữ theo (tenant, nguồn). Chỉ đọc sau Parse, dùng đồng thời được.
type Catalog struct {
	sources  map[string]Source           // khoá "tenant|source"
	policies map[string]retention.Policy // khoá tenant
}

// Lookup trả cấu hình nguồn và gói lưu trữ của tenant; false khi cặp không có trong Registry.
func (c *Catalog) Lookup(t tenant.ID, sourceID string) (Source, retention.Policy, bool) {
	s, ok := c.sources[t.String()+"|"+sourceID]
	if !ok {
		return Source{}, retention.Policy{}, false
	}
	return s, c.policies[t.String()], true
}

// file là phần của tệp Registry mà Normalizer đọc.
type file struct {
	StorageClasses []struct {
		StorageClass  *int   `yaml:"storage_class"`
		Name          string `yaml:"name"`
		HotDays       int    `yaml:"hot_days"`
		RetentionDays int    `yaml:"retention_days"`
	} `yaml:"storage_classes"`
	Tenants []struct {
		TenantID     string `yaml:"tenant_id"`
		StorageClass *int   `yaml:"storage_class"`
		Sources      []struct {
			SourceID string `yaml:"source_id"`
			Parser   string `yaml:"parser"`
			Timezone string `yaml:"timezone"`
		} `yaml:"sources"`
	} `yaml:"tenants"`
}

// Load đọc và kiểm tệp Registry ở path.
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
	var f file
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("decode yaml: %w", err)
	}
	var errs []error
	classes := map[int]retention.Policy{}
	for _, sc := range f.StorageClasses {
		switch {
		case sc.StorageClass == nil || *sc.StorageClass < 0 || *sc.StorageClass > 7:
			errs = append(errs, fmt.Errorf("storage class %q: storage_class must be 0..7", sc.Name))
		case sc.HotDays <= 0 || sc.RetentionDays < sc.HotDays:
			errs = append(errs, fmt.Errorf("storage class %q: want 0 < hot_days <= retention_days", sc.Name))
		default:
			classes[*sc.StorageClass] = retention.Policy{
				StorageClass:  uint32(*sc.StorageClass), //nolint:gosec // G115: đã kiểm 0..7
				HotDays:       sc.HotDays,
				RetentionDays: sc.RetentionDays,
			}
		}
	}

	c := &Catalog{sources: map[string]Source{}, policies: map[string]retention.Policy{}}
	for _, t := range f.Tenants {
		if _, err := tenant.FromRecordKey([]byte(t.TenantID)); err != nil {
			errs = append(errs, fmt.Errorf("tenant %q: %w", t.TenantID, err))
			continue
		}
		if t.StorageClass == nil {
			errs = append(errs, fmt.Errorf("tenant %s: storage_class missing", t.TenantID))
			continue
		}
		p, ok := classes[*t.StorageClass]
		if !ok {
			errs = append(errs, fmt.Errorf("tenant %s: unknown storage_class %d", t.TenantID, *t.StorageClass))
			continue
		}
		c.policies[t.TenantID] = p
		for _, s := range t.Sources {
			tz := s.Timezone
			if tz == "" {
				tz = "UTC"
			}
			loc, err := time.LoadLocation(tz)
			if err != nil {
				errs = append(errs, fmt.Errorf("source %s/%s: timezone %q: %w", t.TenantID, s.SourceID, tz, err))
				continue
			}
			if s.SourceID == "" {
				errs = append(errs, fmt.Errorf("tenant %s: source without source_id", t.TenantID))
				continue
			}
			c.sources[t.TenantID+"|"+s.SourceID] = Source{Parser: s.Parser, Location: loc}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}
