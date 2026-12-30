package storage

import (
	"context"
	"crypto/rand"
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
// khoản siem_lookup_source (ADR-0052). Gói không quyết bản nào cần có hay được xoá: việc đó của internal/lookup, kể cả
// việc xoá dòng của bản đã bỏ (ADR-0054).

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
	chunk    int // số dòng một khối INSERT: lookupChunk, riêng bài thử đặt nhỏ để thử một lần ghi dở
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
	return &Lookups{reader: reader, writer: writer, database: cfg.Database, source: source, chunk: lookupChunk}, nil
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

// Drop xoá dictionary name; không có thì thôi. Dòng của nó còn lại trong lookup_rows tới khi DeleteRows xoá.
func (l *Lookups) Drop(ctx context.Context, name string) error {
	if !dictionaryName.MatchString(name) {
		return errors.New("lookup copy: invalid name")
	}
	if err := l.writer.Exec(ctx, "DROP DICTIONARY IF EXISTS "+l.database+"."+name); err != nil {
		return fmt.Errorf("drop the dictionary: %w", err)
	}
	return nil
}

// Copies trả tên mọi bản còn dòng trong lookup_rows, kể cả bản không còn dictionary, xếp theo tên. Publisher so danh
// sách này với tập bản cần giữ để biết dòng nào không còn ai đọc (ADR-0054). Câu quét cột dictionary của cả bảng: đo
// trên 26.8 với 10 triệu dòng là 7 ms, mỗi 5 giây một lần là rẻ.
func (l *Lookups) Copies(ctx context.Context) ([]string, error) {
	rows, err := l.reader.Query(ctx,
		"SELECT DISTINCT dictionary FROM lookup_rows WHERE startsWith(dictionary, 'lk_') ORDER BY dictionary", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		// Tên không đúng dạng không do siem-go viết, và không ghép được vào câu xoá: để yên.
		if dictionaryName.MatchString(name) {
			out = append(out, name)
		}
	}
	return out, rows.Err()
}

// DeleteRows xoá khỏi lookup_rows mọi dòng của các bản trong names, và chỉ trả nil khi ClickHouse đã xoá xong. Người
// gọi chịu trách nhiệm rằng không bản nào trong đó còn được đọc: xoá nhầm thì dictionary vẫn trả lời tới lần nạp lại,
// rồi ra rỗng mà không ai biết.
//
// Dùng ALTER TABLE ... DELETE (mutation) chứ không DELETE FROM: DELETE FROM chỉ đánh dấu dòng và đĩa giữ nguyên tới khi
// ClickHouse gộp phần, mà phần của bảng tra có khi không bao giờ được gộp. mutations_sync = 1 đợi bản sao này xoá xong,
// để lượt sau không thấy lại tên đó mà xếp thêm mutation. Mutation hỏng (đĩa đầy) thì ClickHouse giữ nó lại và tự thử;
// câu gọi báo lỗi, và lượt sau xếp thêm một mutation cho tới khi hết lỗi.
func (l *Lookups) DeleteRows(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	quoted := make([]string, len(names))
	for i, name := range names {
		if !dictionaryName.MatchString(name) {
			return errors.New("lookup copy: invalid name")
		}
		quoted[i] = "'" + name + "'" // chỉ [a-z0-9_], vừa kiểm ở trên
	}
	ctx, cancel := context.WithTimeout(ctx, lookupBuildTimeout)
	defer cancel()
	return l.writer.Exec(ctx, "ALTER TABLE "+l.database+".lookup_rows DELETE WHERE dictionary IN ("+
		strings.Join(quoted, ", ")+") SETTINGS mutations_sync = 1")
}

// copyRows ghi các dòng của bản vào lookup_rows, bỏ qua khi đã có đủ khoá. Lần chạy lại sau một lần ghi dở chỉ ghi các
// khối còn thiếu: mỗi INSERT là một khối nên khối có đủ dòng hoặc không có dòng nào, và khoá đầu của khối đủ để hỏi.
//
// Token khử trùng là ngẫu nhiên, không tính từ tên và vị trí như trước ADR-0054: ClickHouse giữ token đã thấy một giờ,
// và xoá dòng không xoá token (đo trên 26.8). Bản đã xoá dòng rồi cần lại, như sau khi khôi phục PostgreSQL về bản cũ,
// sẽ bị bỏ lặng lẽ nếu ghi lại bằng token cũ. Hai jobs cùng ghi một bản (quyền chạy vừa đổi tay) thì có thể thừa dòng
// trùng khoá; dictionary giữ một dòng cho mỗi khoá, và cả hai bản giống nhau.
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
	for from := 0; from < count; from += l.chunk {
		n := min(l.chunk, count-from)
		if held > 0 {
			var k chquery.Params
			k.String("d", name)
			k.String("k", row(from)[0])
			present, err := l.number(ctx,
				"SELECT count() FROM lookup_rows WHERE dictionary = {d:String} AND key = {k:String}", &k)
			if err != nil {
				return err
			}
			if present > 0 {
				continue
			}
		}
		dictionaries, keys, values := make([]string, n), make([]string, n), make([][]string, n)
		for i := range n {
			cells := row(from + i)
			dictionaries[i], keys[i], values[i] = name, cells[0], cells
		}
		err := l.writer.Insert(ctx, "lookup_rows", name+"-"+rand.Text(), []chquery.Column{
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
