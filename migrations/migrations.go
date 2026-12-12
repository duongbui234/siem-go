// Package migrations nhúng tệp migration của ClickHouse và PostgreSQL vào binary, để
// `siemctl migrate` tự chứa lược đồ đúng với phiên bản của nó (LLD 06-13 mục 3).
package migrations

import (
	"embed"
	"io/fs"
)

//go:embed clickhouse/*.sql postgres/*.sql postgres/*/*.sql
var files embed.FS

// ClickHouse trả thư mục migrations/clickhouse.
func ClickHouse() fs.FS { return sub("clickhouse") }

// Postgres trả thư mục migrations/postgres: bootstrap.sql và mỗi schema một thư mục con.
func Postgres() fs.FS { return sub("postgres") }

func sub(dir string) fs.FS {
	f, err := fs.Sub(files, dir)
	if err != nil {
		// Chỉ xảy ra khi tên thư mục sai, mà tên là hằng ở trên: lỗi lập trình.
		panic(err)
	}
	return f
}
