package lookup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Definition là một bảng đi kèm binary (content/lookups/<tên>.yaml): loại khoá và cột. Bảng đi kèm chưa có dữ liệu cho
// tới khi người vận hành nạp, và loại cùng cột khoá của nó cố định vì luật đi kèm dựa vào chúng.
type Definition struct {
	Name        string   `yaml:"name"`
	Author      string   `yaml:"author"`
	License     string   `yaml:"license"`
	Description string   `yaml:"description"`
	Kind        Kind     `yaml:"kind"`
	Key         string   `yaml:"key"`     // tên cột khoá
	Columns     []string `yaml:"columns"` // tên các cột giá trị gợi ý; bản nạp vào được có cột khác
}

// maxDefinition là số byte đọc nhiều nhất của một tệp khai.
const maxDefinition = 64 << 10

// Shipped đọc mọi tệp lookups/*.yaml của fsys (content.Lookups), xếp theo tên. Lỗi là tệp đi kèm viết sai, tức lỗi của
// bản phát hành: khoá lạ, tên không khớp tên tệp, loại hay tên cột không hợp lệ.
func Shipped(fsys fs.FS) ([]Definition, error) {
	files, err := fs.Glob(fsys, "lookups/*.yaml")
	if err != nil {
		return nil, fmt.Errorf("list shipped lookups: %w", err)
	}
	out := make([]Definition, 0, len(files))
	for _, file := range files {
		d, err := readDefinition(fsys, file)
		if err != nil {
			return nil, fmt.Errorf("shipped lookup %s: %w", file, err)
		}
		out = append(out, d)
	}
	return out, nil
}

// readDefinition đọc và kiểm một tệp khai.
func readDefinition(fsys fs.FS, file string) (Definition, error) {
	f, err := fsys.Open(file)
	if err != nil {
		return Definition{}, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxDefinition))
	if err != nil {
		return Definition{}, err
	}
	var d Definition
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&d); err != nil {
		return Definition{}, err
	}
	if want := strings.TrimSuffix(path.Base(file), ".yaml"); d.Name != want || !ValidName(d.Name) {
		return Definition{}, fmt.Errorf("name must be %q", want)
	}
	if _, err := ParseKind(string(d.Kind)); err != nil {
		return Definition{}, err
	}
	if d.License == "" {
		return Definition{}, errors.New("license is missing")
	}
	return d, checkColumns(append([]string{d.Key}, d.Columns...))
}
