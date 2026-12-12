package chmigrate

import "strings"

// Split tách nội dung tệp SQL thành từng lệnh tại dấu ';' nằm ngoài chuỗi và comment, vì
// clickhouse-go chạy một lệnh mỗi lần Exec. Đoạn chỉ có khoảng trắng hay comment bị bỏ.
// Chuỗi theo cú pháp ClickHouse: nháy đơn, escape bằng '\' hoặc nhân đôi nháy; định danh
// trong nháy kép hay backtick cũng có thể chứa ';'.
func Split(sql string) []string {
	var (
		out   []string
		cur   strings.Builder
		quote byte // ', " hoặc ` khi đang trong chuỗi hay định danh
		line  bool // trong comment "--" tới hết dòng
		block bool // trong comment /* */
		code  bool // đoạn hiện tại có gì ngoài khoảng trắng và comment
	)
	flush := func() {
		if code {
			out = append(out, strings.TrimSpace(cur.String()))
		}
		cur.Reset()
		code = false
	}
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case line:
			if c == '\n' {
				line = false
			}
		case block:
			if c == '*' && i+1 < len(sql) && sql[i+1] == '/' {
				block = false
				cur.WriteByte(c)
				i++
				c = sql[i]
			}
		case quote != 0:
			if c == '\\' && i+1 < len(sql) {
				cur.WriteByte(c)
				i++
				c = sql[i]
			} else if c == quote {
				quote = 0
			}
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			line = true
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			block = true
		case c == '\'' || c == '"' || c == '`':
			quote = c
			code = true
		case c == ';':
			flush()
			continue
		case c != ' ' && c != '\t' && c != '\n' && c != '\r':
			code = true
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}
