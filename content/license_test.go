package content_test

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
	"testing/fstest"

	"go.yaml.in/yaml/v3"
)

// allowedLicenses là giấy phép mà một tệp đi kèm bản phát hành được mang (F-22). Tất cả cho phép phát hành lại cùng mã
// MIT. DRL-1.1 có mặt vì luật Sigma công khai mang nó. LicenseRef-MITRE-ATTACK là giấy phép riêng của bảng ATT&CK: cho
// chép và dùng thương mại, miễn bản sao mang cả giấy phép và dòng bản quyền (ADR-0032; TestAttack_Notice kiểm). Thêm một
// giấy phép vào đây là quyết định, không phải sửa cho bài xanh: giấy phép lây sang cả bản phát hành như AGPL không được
// có mặt.
var allowedLicenses = map[string]bool{
	"MIT": true, "Apache-2.0": true, "BSD-2-Clause": true, "BSD-3-Clause": true, "CC0-1.0": true, "CC-BY-4.0": true, "DRL-1.1": true,
	"LicenseRef-MITRE-ATTACK": true,
}

// checkLicense kiểm một tệp của thư mục content, đường dẫn name tính từ gốc fsys. Tệp YAML phải khai khoá license trong
// danh sách; dòng mẫu của parser dùng chung giấy phép với parser cùng tên; zip luật Sigma mang giấy phép của pin.yaml cạnh
// nó; mã Go và tài liệu không phải nội dung. Loại tệp khác là lỗi: thêm một loại thì phải nói trước giấy phép của nó khai ở
// đâu.
func checkLicense(fsys fs.FS, name string) error {
	dir, file := path.Split(name)
	switch {
	case path.Ext(file) == ".go" || path.Ext(file) == ".md":
		return nil
	case name == "sigma/rules.zip":
		return checkLicense(fsys, "sigma/pin.yaml")
	case dir == "parsers/samples/" && path.Ext(file) == ".ndjson":
		parser := "parsers/" + strings.TrimSuffix(file, ".ndjson") + ".yaml"
		if _, err := fs.Stat(fsys, parser); err != nil {
			return fmt.Errorf("%s: samples carry the license of %s, which is missing", name, parser)
		}
		return nil
	case path.Ext(file) != ".yaml":
		return fmt.Errorf("%s: say where a file of this kind declares its license before shipping one", name)
	}
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return err
	}
	var head struct {
		License string `yaml:"license"`
	}
	if err := yaml.Unmarshal(data, &head); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if !allowedLicenses[head.License] {
		return fmt.Errorf("%s: license %q is not one that can ship", name, head.License)
	}
	return nil
}

// TestContent_License_F22: mọi tệp trong content/ trên đĩa, kể cả tệp chưa được nhúng, mang giấy phép cho phép.
func TestContent_License_F22(t *testing.T) {
	t.Parallel()
	fsys, checked := os.DirFS("."), 0
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if err := checkLicense(fsys, name); err != nil {
			t.Error(err)
		}
		if path.Ext(name) == ".yaml" {
			checked++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Đi nhầm thư mục thì không tệp nào sai, nên phải thấy ít nhất parser và ba luật đi kèm.
	if checked < 4 {
		t.Errorf("chỉ thấy %d tệp YAML", checked)
	}
}

// TestCheckLicense: từng lý do làm TestContent_License_F22 đỏ.
func TestCheckLicense(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{
		"rules/dung.yaml":          {Data: []byte("id: a\nlicense: MIT\n")},
		"rules/thieu.yaml":         {Data: []byte("id: a\n")},
		"rules/agpl.yaml":          {Data: []byte("id: a\nlicense: AGPL-3.0\n")},
		"rules/long-trong.yaml":    {Data: []byte("meta:\n  license: MIT\n")},
		"rules/hong.yaml":          {Data: []byte("license: [\n")},
		"parsers/x.yaml":           {Data: []byte("license: Apache-2.0\n")},
		"parsers/samples/x.ndjson": {Data: []byte("{}\n")},
		"parsers/samples/y.ndjson": {Data: []byte("{}\n")},
		"lookups/ip.csv":           {Data: []byte("10.0.0.1\n")},
		"dashboards/README.md":     {Data: []byte("# trang\n")},
		"content.go":               {Data: []byte("package content\n")},
		"sigma/rules.zip":          {Data: []byte("PK")},
		"sigma/pin.yaml":           {Data: []byte("license: DRL-1.1\n")},
		"khac/rules.zip":           {Data: []byte("PK")},
	}
	for name, want := range map[string]string{
		"rules/dung.yaml": "", "parsers/x.yaml": "", "parsers/samples/x.ndjson": "", "dashboards/README.md": "", "content.go": "",
		"rules/thieu.yaml": `license "" is not one`, "rules/agpl.yaml": `license "AGPL-3.0"`, "rules/long-trong.yaml": `license ""`,
		"rules/hong.yaml": "yaml:", "parsers/samples/y.ndjson": "parsers/y.yaml, which is missing",
		"lookups/ip.csv": "say where a file of this kind", "khac/rules.zip": "say where a file of this kind",
		"sigma/rules.zip": "", "sigma/pin.yaml": "",
	} {
		err := checkLicense(fsys, name)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s = %v, muốn %q", name, err, want)
		}
	}
}
