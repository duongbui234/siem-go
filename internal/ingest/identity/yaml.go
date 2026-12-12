package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/mini-siem/internal/ingest/framing"
)

// Registry YAML của Phase 1 (06-4 mục 5.1, TD-01): nạp một lần lúc khởi động, sai thì
// gateway không khởi động. Không có thu hồi hay theo dõi thay đổi: đổi tệp thì khởi động lại.

var (
	slug        = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// knownChannels là tên kênh của 06-4 mục 2. Phase 1 chỉ nghe syslog_tls, nhưng tệp
	// được khai kênh của phase sau mà không phải sửa lại.
	knownChannels = []string{"syslog_udp", "syslog_tcp", ChannelSyslogTLS, "relp", "http"}
)

type yamlFile struct {
	StorageClasses []yamlStorageClass `yaml:"storage_classes"`
	Tenants        []yamlTenant       `yaml:"tenants"`
}

type yamlStorageClass struct {
	StorageClass  int    `yaml:"storage_class"`
	Name          string `yaml:"name"`
	HotDays       int    `yaml:"hot_days"`
	RetentionDays int    `yaml:"retention_days"`
}

type yamlTenant struct {
	TenantID     string       `yaml:"tenant_id"`
	StorageClass int          `yaml:"storage_class"`
	EPSLimit     int          `yaml:"eps_limit"`
	Sources      []yamlSource `yaml:"sources"`
}

type yamlSource struct {
	SourceID        string   `yaml:"source_id"`
	Kind            string   `yaml:"kind"`
	AllowedChannels []string `yaml:"allowed_channels"`
	Parser          string   `yaml:"parser"`
	Timezone        string   `yaml:"timezone"`
	MaxRecordBytes  int      `yaml:"max_record_bytes"`
	CertFingerprint string   `yaml:"cert_fingerprint_sha256"`
}

// Static là Resolver trên bảng nạp sẵn trong bộ nhớ; chỉ đọc sau khi tạo nên dùng chung
// giữa các goroutine mà không cần khoá.
type Static struct {
	byFingerprint map[string]entry
}

type entry struct {
	source Source
	tenant Tenant
}

// Resolve tra danh tính; không có thì trả ErrUnknownIdentity.
func (s *Static) Resolve(_ context.Context, id Identity) (Source, Tenant, error) {
	e, ok := s.byFingerprint[id.CertFingerprintSHA256]
	if !ok {
		return Source{}, Tenant{}, ErrUnknownIdentity
	}
	src := e.source
	src.AllowedChannels = slices.Clone(src.AllowedChannels) // người gọi sửa được bản sao mà không đụng bảng
	return src, e.tenant, nil
}

// LoadYAMLFile đọc tệp Registry YAML ở path.
func LoadYAMLFile(path string) (*Static, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: đường dẫn do người vận hành cấu hình, không từ mạng
	if err != nil {
		return nil, fmt.Errorf("read registry file: %w", err)
	}
	s, err := ParseYAML(b)
	if err != nil {
		return nil, fmt.Errorf("registry file %s: %w", path, err)
	}
	return s, nil
}

// ParseYAML dựng Static từ nội dung YAML và kiểm hợp lệ. Lỗi liệt kê mọi chỗ sai một lần.
// Trường lạ là lỗi: gõ sai tên trường (ví dụ cert_fingerprint) không được âm thầm thành
// một nguồn không ai kết nối được.
func ParseYAML(b []byte) (*Static, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var f yamlFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("decode registry yaml: %w", err)
	}

	var errs []error
	classes := map[int]bool{}
	for _, c := range f.StorageClasses {
		if c.StorageClass < 0 || c.StorageClass > 7 {
			errs = append(errs, fmt.Errorf("storage_class %d: want 0..7", c.StorageClass))
		}
		if c.HotDays <= 0 || c.HotDays > c.RetentionDays {
			errs = append(errs, fmt.Errorf("storage_class %d: want 0 < hot_days <= retention_days", c.StorageClass))
		}
		classes[c.StorageClass] = true
	}

	s := &Static{byFingerprint: map[string]entry{}}
	seenTenant := map[string]bool{}
	for _, t := range f.Tenants {
		if !slug.MatchString(t.TenantID) {
			errs = append(errs, fmt.Errorf("tenant_id %q: want slug ^[a-z][a-z0-9-]{1,31}$", t.TenantID))
			continue
		}
		if seenTenant[t.TenantID] {
			errs = append(errs, fmt.Errorf("tenant %s: duplicate", t.TenantID))
		}
		seenTenant[t.TenantID] = true
		if !classes[t.StorageClass] {
			errs = append(errs, fmt.Errorf("tenant %s: storage_class %d not defined", t.TenantID, t.StorageClass))
		}
		if t.EPSLimit <= 0 {
			errs = append(errs, fmt.Errorf("tenant %s: eps_limit must be positive", t.TenantID))
		}
		ten := Tenant{TenantID: t.TenantID, StorageClass: t.StorageClass, EPSLimit: t.EPSLimit}
		seenSource := map[string]bool{}
		for _, src := range t.Sources {
			e, err := buildSource(t.TenantID, src)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if seenSource[src.SourceID] {
				errs = append(errs, fmt.Errorf("source %s/%s: duplicate", t.TenantID, src.SourceID))
			}
			seenSource[src.SourceID] = true
			// Một vân tay chỉ thuộc một nguồn: nếu không, tenant của kết nối là mơ hồ (T-01).
			if prev, dup := s.byFingerprint[src.CertFingerprint]; dup {
				errs = append(errs, fmt.Errorf("source %s/%s: cert_fingerprint_sha256 already used by %s/%s",
					t.TenantID, src.SourceID, prev.source.TenantID, prev.source.SourceID))
				continue
			}
			s.byFingerprint[src.CertFingerprint] = entry{source: e, tenant: ten}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return s, nil
}

func buildSource(tenantID string, src yamlSource) (Source, error) {
	name := tenantID + "/" + src.SourceID
	var errs []error
	if !slug.MatchString(src.SourceID) {
		errs = append(errs, fmt.Errorf("source %s: source_id want slug ^[a-z][a-z0-9-]{1,31}$", name))
	}
	if !fingerprint.MatchString(src.CertFingerprint) {
		errs = append(errs, fmt.Errorf("source %s: cert_fingerprint_sha256 want 64 lowercase hex", name))
	}
	if len(src.AllowedChannels) == 0 {
		errs = append(errs, fmt.Errorf("source %s: allowed_channels must not be empty", name))
	}
	for _, c := range src.AllowedChannels {
		if !slices.Contains(knownChannels, c) {
			errs = append(errs, fmt.Errorf("source %s: unknown channel %q", name, c))
		}
	}
	maxBytes := src.MaxRecordBytes
	if maxBytes == 0 {
		maxBytes = framing.DefaultMaxRecordBytes
	}
	if maxBytes < 1024 || maxBytes > framing.HardLimitBytes {
		errs = append(errs, fmt.Errorf("source %s: max_record_bytes %d want 1024..%d", name, maxBytes, framing.HardLimitBytes))
	}
	tz := src.Timezone
	if tz == "" {
		tz = "UTC"
	}
	return Source{
		TenantID:        tenantID,
		SourceID:        src.SourceID,
		Kind:            src.Kind,
		AllowedChannels: src.AllowedChannels,
		Parser:          src.Parser,
		Timezone:        tz,
		MaxRecordBytes:  maxBytes,
	}, errors.Join(errs...)
}
