package detect

import (
	"fmt"
	"io/fs"
)

// Shipped đọc thư mục dir của fsys, thường là content.Rules nhúng trong binary, và trả nguyên văn của từng luật theo mã.
// Người gọi dùng nó để biết luật nào đi kèm: nội dung của luật đó không sửa tại chỗ (ADR-0032). Lỗi nghĩa là bản build
// hỏng, không phải người dùng làm sai.
func Shipped(fsys fs.FS, dir string) (map[string]string, error) {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("shipped rules: %w", err)
	}
	rules, err := Load(sub)
	if err != nil {
		return nil, fmt.Errorf("shipped rules: %w", err)
	}
	out := make(map[string]string, len(rules))
	for _, r := range rules {
		out[r.ID] = r.Source
	}
	return out, nil
}
