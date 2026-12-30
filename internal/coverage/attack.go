package coverage

import (
	"fmt"
	"io/fs"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// Bảng kỹ thuật MITRE ATT&CK đi kèm, sinh bằng scripts/attack-trim.sh. Nó đi vào binary cùng giấy phép của MITRE, và giấy
// phép đòi mọi bản sao mang dòng bản quyền, nên trang hiện bảng phải hiện dòng đó (ADR-0032).

// AttackPath là tệp bảng trong FS nội dung đi kèm.
const AttackPath = "attack/enterprise.yaml"

// attackLicense là mã giấy phép mà tệp bảng phải khai; content/license_test.go chỉ cho đúng mã này đi kèm.
const attackLicense = "LicenseRef-MITRE-ATTACK"

// techniqueID là dạng id kỹ thuật và kỹ thuật con.
var techniqueID = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

// Tactic là một chiến thuật, một cột của lưới.
type Tactic struct {
	ID        string `yaml:"id"`
	Shortname string `yaml:"shortname"` // tên mà kỹ thuật dùng để trỏ tới
	Name      string `yaml:"name"`
}

// Technique là một kỹ thuật hay kỹ thuật con còn hiệu lực.
type Technique struct {
	ID      string   `yaml:"id"`
	Name    string   `yaml:"name"`
	Tactics []string `yaml:"tactics"` // shortname
}

// Attack là bảng đã đọc. Không đổi sau LoadAttack, dùng chung giữa nhiều goroutine được.
type Attack struct {
	Version    string      `yaml:"version"`
	Copyright  string      `yaml:"copyright"`
	License    string      `yaml:"license_text"` // chữ đầy đủ của giấy phép
	Tactics    []Tactic    `yaml:"tactics"`      // theo thứ tự cột của ma trận
	Techniques []Technique `yaml:"techniques"`   // xếp theo id

	Code string `yaml:"license"` // mã giấy phép, LicenseRef-MITRE-ATTACK
}

// LoadAttack đọc bảng từ tệp AttackPath của fsys. Sai dạng, thiếu giấy phép hay bản quyền, id lặp, hay kỹ thuật trỏ tới
// chiến thuật không có thì trả lỗi: bảng nằm trong binary, nên lỗi ở đây là lỗi dựng bản phát hành.
func LoadAttack(fsys fs.FS) (*Attack, error) {
	data, err := fs.ReadFile(fsys, AttackPath)
	if err != nil {
		return nil, fmt.Errorf("read the ATT&CK table: %w", err)
	}
	var a Attack
	if err := yaml.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("parse the ATT&CK table: %w", err)
	}
	if a.Code != attackLicense || a.Version == "" || a.Copyright == "" || a.License == "" {
		return nil, fmt.Errorf("the ATT&CK table lacks its license %s, version or copyright notice", attackLicense)
	}
	tactics := map[string]bool{}
	for _, t := range a.Tactics {
		tactics[t.Shortname] = true
	}
	seen := map[string]bool{}
	for _, t := range a.Techniques {
		if !techniqueID.MatchString(t.ID) || seen[t.ID] || t.Name == "" || len(t.Tactics) == 0 {
			return nil, fmt.Errorf("the ATT&CK table has a bad entry %q", t.ID)
		}
		seen[t.ID] = true
		for _, name := range t.Tactics {
			if !tactics[name] {
				return nil, fmt.Errorf("technique %s names the unknown tactic %q", t.ID, name)
			}
		}
	}
	if len(a.Tactics) == 0 || len(a.Techniques) == 0 {
		return nil, fmt.Errorf("the ATT&CK table is empty")
	}
	return &a, nil
}
