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

	"github.com/duongbui234/siem-go/internal/ingest/framing"
)

// Tệp nguồn YAML (TD-01): nạp một lần lúc khởi động, sai thì gateway không khởi động. Không có
// thu hồi hay theo dõi thay đổi: đổi tệp thì khởi động lại. normalize/catalog đọc cùng tệp này;
// thêm khoá ở đây thì thêm cả bên đó, bài TestRegistry_BothReaders ở internal/app canh việc này.

var (
	slug        = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// knownChannels là các kênh mà tệp được khai. Hôm nay chỉ nghe syslog_tls, nhưng tệp được
	// khai kênh sẽ có sau mà không phải sửa lại.
	knownChannels = []string{"syslog_udp", "syslog_tcp", ChannelSyslogTLS, "relp", "http"}
)

// maxRetentionDays là số ngày giữ lớn nhất, bằng trần ở normalize/catalog: số lớn hơn đẩy mốc hết
// hạn qua giới hạn của cột kho. Cửa nhận không dùng số này, chỉ từ chối để hai bên nhận cùng một tệp.
const maxRetentionDays = 10000

// yamlFile là toàn bộ tệp nguồn. Khoá lạ là lỗi, nên tệp bọc nguồn dưới một khoá gốc khác (tệp
// kiểu cũ) bị từ chối thay vì thành một tệp không có nguồn nào.
type yamlFile struct {
	StorageClasses []yamlStorageClass `yaml:"storage_classes"`
	Sources        []yamlSource       `yaml:"sources"`
}

// yamlStorageClass là một lớp thời hạn: số của lớp đi vào khoá phân vùng của kho.
type yamlStorageClass struct {
	StorageClass  *int   `yaml:"storage_class"` // con trỏ để phân biệt "lớp 0" với "quên khai"
	Name          string `yaml:"name"`
	RetentionDays int    `yaml:"retention_days"`
}

// yamlSource là một dòng nguồn.
type yamlSource struct {
	SourceID        string   `yaml:"source_id"`
	Kind            string   `yaml:"kind"`
	AllowedChannels []string `yaml:"allowed_channels"`
	Parser          string   `yaml:"parser"`
	Timezone        string   `yaml:"timezone"`
	MaxRecordBytes  int      `yaml:"max_record_bytes"`
	StorageClass    *int     `yaml:"storage_class"`
	CertFingerprint string   `yaml:"cert_fingerprint_sha256"`
}

// Static là Resolver trên bảng nạp sẵn trong bộ nhớ; chỉ đọc sau khi tạo nên dùng chung
// giữa các goroutine mà không cần khoá.
type Static struct {
	byFingerprint map[string]Source
}

// Resolve tra danh tính; không có thì trả ErrUnknownIdentity.
func (s *Static) Resolve(_ context.Context, id Identity) (Source, error) {
	src, ok := s.byFingerprint[id.CertFingerprintSHA256]
	if !ok {
		return Source{}, ErrUnknownIdentity
	}
	src.AllowedChannels = slices.Clone(src.AllowedChannels) // người gọi sửa được bản sao mà không đụng bảng
	return src, nil
}

// LoadYAMLFile đọc tệp nguồn ở path.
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
		switch {
		case c.StorageClass == nil || *c.StorageClass < 0 || *c.StorageClass > 7:
			errs = append(errs, fmt.Errorf("storage class %q: storage_class must be 0..7", c.Name))
			continue
		case classes[*c.StorageClass]:
			errs = append(errs, fmt.Errorf("storage_class %d: duplicate", *c.StorageClass))
		case c.RetentionDays <= 0:
			errs = append(errs, fmt.Errorf("storage_class %d: retention_days must be positive", *c.StorageClass))
		case c.RetentionDays > maxRetentionDays:
			errs = append(errs, fmt.Errorf("storage_class %d: retention_days must be at most %d", *c.StorageClass, maxRetentionDays))
		}
		classes[*c.StorageClass] = true
	}

	s := &Static{byFingerprint: map[string]Source{}}
	seen := map[string]bool{}
	for _, raw := range f.Sources {
		src, err := buildSource(raw, classes)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if seen[src.SourceID] {
			errs = append(errs, fmt.Errorf("source %s: duplicate", src.SourceID))
		}
		seen[src.SourceID] = true
		// Một vân tay chỉ thuộc một nguồn: nếu không, nguồn của kết nối là mơ hồ (T-01).
		if prev, dup := s.byFingerprint[raw.CertFingerprint]; dup {
			errs = append(errs, fmt.Errorf("source %s: cert_fingerprint_sha256 already used by %s", src.SourceID, prev.SourceID))
			continue
		}
		s.byFingerprint[raw.CertFingerprint] = src
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return s, nil
}

// buildSource kiểm một dòng nguồn và điền giá trị mặc định (múi giờ UTC, trần bản ghi 64 KiB).
// classes là các lớp thời hạn đã khai. Lỗi gom mọi trường sai của dòng đó.
func buildSource(src yamlSource, classes map[int]bool) (Source, error) {
	var errs []error
	if !slug.MatchString(src.SourceID) {
		errs = append(errs, fmt.Errorf("source %q: source_id want slug ^[a-z][a-z0-9-]{1,31}$", src.SourceID))
	}
	switch {
	case src.StorageClass == nil:
		errs = append(errs, fmt.Errorf("source %s: storage_class missing", src.SourceID))
	case !classes[*src.StorageClass]:
		errs = append(errs, fmt.Errorf("source %s: storage_class %d not defined", src.SourceID, *src.StorageClass))
	}
	if !fingerprint.MatchString(src.CertFingerprint) {
		errs = append(errs, fmt.Errorf("source %s: cert_fingerprint_sha256 want 64 lowercase hex", src.SourceID))
	}
	if len(src.AllowedChannels) == 0 {
		errs = append(errs, fmt.Errorf("source %s: allowed_channels must not be empty", src.SourceID))
	}
	for _, c := range src.AllowedChannels {
		if !slices.Contains(knownChannels, c) {
			errs = append(errs, fmt.Errorf("source %s: unknown channel %q", src.SourceID, c))
		}
	}
	maxBytes := src.MaxRecordBytes
	if maxBytes == 0 {
		maxBytes = framing.DefaultMaxRecordBytes
	}
	if maxBytes < 1024 || maxBytes > framing.HardLimitBytes {
		errs = append(errs, fmt.Errorf("source %s: max_record_bytes %d want 1024..%d", src.SourceID, maxBytes, framing.HardLimitBytes))
	}
	tz := src.Timezone
	if tz == "" {
		tz = "UTC"
	}
	return Source{
		SourceID:        src.SourceID,
		Kind:            src.Kind,
		AllowedChannels: src.AllowedChannels,
		Parser:          src.Parser,
		Timezone:        tz,
		MaxRecordBytes:  maxBytes,
	}, errors.Join(errs...)
}
