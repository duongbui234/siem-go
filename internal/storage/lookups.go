package storage

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Tệp này giữ bản sao của bảng tra trong ClickHouse (LLD 12 mục 3.10.3): dòng của mọi bản nằm ở bảng lookup_rows, và mỗi
// bản có một dictionary đọc đúng phần của nó. Dùng bằng tài khoản siem_lookup_writer; dictionary đọc bảng nguồn bằng tài
// khoản siem_lookup_source (ADR-0052). Gói không quyết bản nào cần có: việc đó của internal/lookup.

const (
	// lookupChunk là số dòng của một lần INSERT vào lookup_rows.
	lookupChunk = 100_000
	// lookupBuildTimeout là hạn đưa một bản vào kho và nạp dictionary của nó. Bản một triệu dòng cần vài giây; hạn rộng
	// vì máy có thể đang bận, và hết hạn chỉ làm lượt sau chạy lại.
	lookupBuildTimeout = 5 * time.Minute
)

// identifier là tên database và tài khoản được ghép vào DDL.
var identifier = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// quoteSQL viết s thành chữ trong câu SQL của ClickHouse. Chỉ dùng cho DDL của dictionary, nơi không có tham số phía máy
// chủ.
var quoteSQL = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// LookupSource là tài khoản mà dictionary dùng để đọc lookup_rows. Mật khẩu nằm trong DDL của dictionary.
type LookupSource struct {
	User     string
	Password logging.Secret
}

// Lookups ghi và xoá bản sao của bảng tra. Dùng được từ nhiều goroutine; người gọi đóng bằng Close.
type Lookups struct {
	reader   *chquery.Client
	writer   *chquery.Inserter
	database string
	source   LookupSource
}

// OpenLookups mở kết nối của tài khoản ghi mà chưa nối, để jobs khởi động được khi ClickHouse đang chết.
func OpenLookups(cfg chquery.Config, source LookupSource) (*Lookups, error) {
	if !identifier.MatchString(cfg.Database) || !identifier.MatchString(source.User) {
		return nil, errors.New("lookup copies: the database and the source user must be plain identifiers")
	}
	cfg.MaxConns = 2
	reader, err := chquery.OpenLazy(cfg)
	if err != nil {
		return nil, err
	}
	writer, err := chquery.OpenInserter(cfg)
	if err != nil {
		return nil, errors.Join(err, reader.Close())
	}
	return &Lookups{reader: reader, writer: writer, database: cfg.Database, source: source}, nil
}

// Close đóng các kết nối.
func (l *Lookups) Close() error { return errors.Join(l.reader.Close(), l.writer.Close()) }

// Dictionaries trả tên các dictionary bảng tra đang có trong database: usable là bản dùng được (kể cả chưa nạp vào bộ
// nhớ: nó nạp ở lần tra đầu), failed là bản nạp hỏng.
func (l *Lookups) Dictionaries(ctx context.Context) (usable, failed []string, err error) {
	var p chquery.Params
	p.String("db", l.database)
	rows, err := l.reader.Query(ctx, "SELECT name, status IN ('FAILED', 'FAILED_AND_RELOADING') FROM system.dictionaries "+
		"WHERE database = {db:String} AND startsWith(name, 'lk_') ORDER BY name", &p)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		var broken uint8
		if err := rows.Scan(&name, &broken); err != nil {
			return nil, nil, err
		}
		if broken != 0 {
			failed = append(failed, name)
		} else {
			usable = append(usable, name)
		}
	}
	return usable, failed, rows.Err()
}

// Create tạo, hay tạo lại, dictionary name từ một bản có cột columns (cột khoá đứng đầu) và count dòng, mỗi dòng row(i)
// trả đủ ô theo thứ tự cột. addresses là bảng khoá địa chỉ. Chỉ trả nil khi ClickHouse đã nạp dictionary và đếm đủ
// count dòng. Chạy lại được: dòng đã ghi không ghi lại.
func (l *Lookups) Create(ctx context.Context, name string, addresses bool, columns []string, count int, row func(int) []string) error {
	if !dictionaryName.MatchString(name) || len(columns) == 0 || count < 1 {
		return errors.New("lookup copy: invalid name or empty version")
	}
	for _, c := range columns {
		if !columnName.MatchString(c) {
			return errors.New("lookup copy: invalid column name")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, lookupBuildTimeout)
	defer cancel()
	if err := l.copyRows(ctx, name, count, row); err != nil {
		return fmt.Errorf("copy the rows: %w", err)
	}
	// Không dùng CREATE OR REPLACE: nó đòi thêm quyền trên bảng. Giữa hai câu, câu tìm gọi tên này tính bằng Go.
	if err := l.Drop(ctx, name); err != nil {
		return err
	}
	if err := l.writer.Exec(ctx, l.createSQL(name, addresses, columns)); err != nil {
		return fmt.Errorf("create the dictionary: %w", err)
	}
	return l.verify(ctx, name, addresses, columns[0], count)
}

// Drop xoá dictionary name; không có thì thôi. Dòng của nó còn lại trong lookup_rows (TD-97).
func (l *Lookups) Drop(ctx context.Context, name string) error {
	if !dictionaryName.MatchString(name) {
		return errors.New("lookup copy: invalid name")
	}
	if err := l.writer.Exec(ctx, "DROP DICTIONARY IF EXISTS "+l.database+"."+name); err != nil {
		return fmt.Errorf("drop the dictionary: %w", err)
	}
	return nil
}

// copyRows ghi các dòng của bản vào lookup_rows, bỏ qua khi đã có đủ khoá. Mỗi khối mang token riêng, nên lần chạy lại
// sau một lần ghi dở không nhân đôi khối đã ghi.
func (l *Lookups) copyRows(ctx context.Context, name string, count int, row func(int) []string) error {
	var p chquery.Params
	p.String("d", name)
	held, err := l.number(ctx, "SELECT uniqExact(key) FROM lookup_rows WHERE dictionary = {d:String}", &p)
	if err != nil {
		return err
	}
	if held == uint64(count) { //nolint:gosec // G115: count dương vừa kiểm
		return nil
	}
	for from := 0; from < count; from += lookupChunk {
		n := min(lookupChunk, count-from)
		dictionaries, keys, values := make([]string, n), make([]string, n), make([][]string, n)
		for i := range n {
			cells := row(from + i)
			dictionaries[i], keys[i], values[i] = name, cells[0], cells
		}
		err := l.writer.Insert(ctx, "lookup_rows", name+"-"+strconv.Itoa(from), []chquery.Column{
			{Name: "dictionary", Values: dictionaries}, {Name: "key", Values: keys}, {Name: "vals", Values: values},
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// createSQL dựng DDL của dictionary. Tên, cột, database và tài khoản đã được kiểm dạng; mật khẩu được viết thành chữ SQL.
// Lỗi của câu này không mang thông điệp máy chủ, nên mật khẩu không ra log.
func (l *Lookups) createSQL(name string, addresses bool, columns []string) string {
	var attributes, selected strings.Builder
	for i, c := range columns {
		attributes.WriteString(", `" + c + "` String")
		selected.WriteString(", vals[" + strconv.Itoa(i+1) + "] AS `" + c + "`")
	}
	layout := "COMPLEX_KEY_HASHED"
	if addresses {
		layout = "IP_TRIE" // khớp dải hẹp nhất, như đường Go
	}
	source := "SELECT key AS _key" + selected.String() + " FROM " + l.database + ".lookup_rows WHERE dictionary = '" + name + "'"
	quote := func(s string) string { return "'" + quoteSQL.Replace(s) + "'" }
	return "CREATE DICTIONARY " + l.database + "." + name + " (`_key` String" + attributes.String() + ") PRIMARY KEY `_key` " +
		"SOURCE(CLICKHOUSE(HOST 'localhost' PORT tcpPort() USER " + quote(l.source.User) +
		" PASSWORD " + quote(l.source.Password.Reveal()) + " QUERY " + quote(source) + ")) " +
		"LAYOUT(" + layout + "()) LIFETIME(0)"
}

// verify tra một lần để ClickHouse nạp dictionary ngay (tài khoản nguồn sai thì lỗi ở đây), rồi so số dòng nó giữ với số
// dòng của bản.
func (l *Lookups) verify(ctx context.Context, name string, addresses bool, column string, count int) error {
	key := "''"
	if addresses {
		key = "toIPv6('::')"
	}
	rows, err := l.reader.Query(ctx, "SELECT dictGetOrDefault('"+l.database+"."+name+"', '"+column+"', tuple("+key+"), '')", nil)
	if err != nil {
		return fmt.Errorf("load the dictionary: %w", err)
	}
	for rows.Next() {
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("load the dictionary: %w", err)
	}
	var p chquery.Params
	p.String("db", l.database)
	p.String("name", name)
	held, err := l.number(ctx, "SELECT element_count FROM system.dictionaries WHERE database = {db:String} AND name = {name:String}", &p)
	if err != nil {
		return err
	}
	if held != uint64(count) { //nolint:gosec // G115: count dương vừa kiểm
		return fmt.Errorf("the dictionary holds %d of %d rows", held, count)
	}
	return nil
}

// number chạy một câu trả một số nguyên không âm; không có dòng nào là 0.
func (l *Lookups) number(ctx context.Context, sql string, p *chquery.Params) (uint64, error) {
	rows, err := l.reader.Query(ctx, sql, p)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	var n uint64
	if rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return 0, err
		}
	}
	return n, rows.Err()
}
