package siemctl

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/installer"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/buildinfo"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/sink"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/migrations"
)

// `siemctl doctor` (LLD 13 mục 3.9). Không cờ -inside: khám từ máy chủ, thân nằm ở gói installer. Có -inside: chạy
// trong container của bản cài, nơi nối được Kafka, ClickHouse, PostgreSQL bằng mật khẩu của nó, và trả kết quả cho
// nửa ngoài. Mỗi phép tách làm hai phần: hỏi hệ (cần hệ thật) và quyết mức (hàm thuần, thử được từng kiểu hỏng).

const (
	// stallWindow là khoảng giữa hai lần đọc vị trí của nhóm đọc: nhóm còn bản ghi chờ từ lần đầu mà sau ngần này vẫn
	// đứng yên thì coi là đứng. Các dịch vụ chốt sau mỗi lô và chờ lô tối đa cỡ một giây, nên 5 giây là dư.
	stallWindow = 5 * time.Second
	// lagLarge là số bản ghi chờ mà từ đó coi là trễ lớn, dù nhóm vẫn tiến.
	lagLarge = 10_000
	// certWarnBefore và backupLate, restoreLate là các mốc của bảng LLD 13 mục 3.9.
	certWarnBefore  = 30 * 24 * time.Hour
	backupLate      = 26 * time.Hour
	restoreLate     = 8 * 24 * time.Hour
	doctorKafkaName = "siemctl-doctor"

	// Lệnh trong gợi ý. Thư mục cài là chỗ giữ chỗ: nửa ngoài thay vào.
	composeHint = "siemctl compose -dir " + installer.DirPlaceholder + " "
	dirHint     = "siemctl -dir " + installer.DirPlaceholder + " "
	migrateHint = composeHint + "run --rm siemctl migrate up -config " + containerConfig
)

// runDoctor chạy `siemctl doctor`. env là os.Environ(); kết quả ra out. Lỗi bọc installer.ErrDoctorYellow hay
// ErrDoctorRed khi có thứ không xanh.
func runDoctor(ctx context.Context, args, env []string, out io.Writer) error {
	flags := newFlags("siemctl doctor")
	dir := flags.String("dir", defaultInstallDir, "directory of the installation")
	inside := flags.Bool("inside", false, "run only the checks that need the installation network (used by doctor itself)")
	asJSON := flags.Bool("json", false, "with -inside: print the results as JSON")
	path := flags.String("config", "", "with -inside: path to the YAML config file")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	if !*inside {
		if *asJSON || *path != "" {
			return &UsageError{Err: errors.New("-json and -config only go with -inside")}
		}
		opts := installer.Options{Dir: *dir, Version: buildinfo.Version()}
		return installer.New(opts, env, installer.Host{}, installer.CLI{Env: env}, out).Doctor(ctx)
	}
	findings, err := doctorInside(ctx, env, *path)
	if err != nil {
		return err
	}
	// JSON là đường của nửa ngoài: mã thoát luôn 0, để "có thứ đỏ" không bị đọc thành "không khám được".
	if *asJSON {
		return json.NewEncoder(out).Encode(findings)
	}
	worst, err := installer.PrintFindings(out, findings)
	switch {
	case err != nil:
		return err
	case worst == installer.Red:
		return installer.ErrDoctorRed
	case worst == installer.Yellow:
		return installer.ErrDoctorYellow
	}
	return nil
}

// insideDoctor giữ những gì các phép trong container cần. Chỉ đọc sau khi dựng, nên các phép chạy đồng thời được.
type insideDoctor struct {
	cfg        config.Config
	postgres   logging.Secret // DSN quản trị
	chUser     string
	chPassword logging.Secret
}

// doctorInside chạy năm phép cần mạng của bản cài. Lỗi chỉ khi cấu hình không đọc được; hệ hỏng là kết quả, không
// phải lỗi.
func doctorInside(ctx context.Context, env []string, path string) ([]installer.Finding, error) {
	cfg, err := config.Load(env, path)
	if err != nil {
		return nil, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	vars := envVars(env)
	d := insideDoctor{
		cfg:        cfg,
		postgres:   logging.Secret(vars[config.EnvPostgresAdminDSN]),
		chUser:     vars[config.EnvClickHouseAdminUser],
		chPassword: logging.Secret(vars[config.EnvClickHouseAdminPassword]),
	}
	return installer.RunChecks(ctx, []installer.Check{
		{Name: installer.CheckKafka, Run: d.examineKafka},
		{Name: installer.CheckClickHouse, Run: d.examineClickHouse},
		{Name: installer.CheckPostgres, Run: d.examinePostgres},
		{Name: installer.CheckCerts, Run: d.examineCerts},
		{Name: installer.CheckBackup, Run: d.examineBackup},
	}), nil
}

// finding dựng một dòng kết quả; gợi ý chỉ giữ khi không xanh.
func finding(check string, level installer.Level, detail, hint string) installer.Finding {
	if level == installer.Green {
		hint = ""
	}
	return installer.Finding{Check: check, Level: level, Detail: detail, Hint: hint}
}

// failureKind đổi lỗi của một kho ra loại, không in chuỗi của thư viện: nó có thể mang DSN kèm mật khẩu (T-17). Mã
// lỗi của PostgreSQL thì an toàn và đáng in, vì nó phân biệt sai mật khẩu với chưa có database.
func failureKind(err error) string {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "quá hạn"
	case errors.As(err, &pg):
		return "PostgreSQL trả mã " + pg.Code
	}
	return "không nối được hay không trả lời"
}

// consumer là một nhóm đọc Kafka phải tiến.
type consumer struct{ name, group, topic string }

// consumers trả bốn nhóm đọc của một bản cài chạy -target=all, cùng topic của từng nhóm.
func consumers(prefix string, names kafkax.Names) []consumer {
	return []consumer{
		{normalize.Group, kafkax.Group(prefix, normalize.Group), names.IngestRaw},
		{sink.Group, kafkax.Group(prefix, sink.Group), names.EventsNorm},
		{match.Group, kafkax.Group(prefix, match.Group), names.EventsNorm},
		{detect.AlertGroup, kafkax.Group(prefix, detect.AlertGroup), names.Alert},
	}
}

// position là chỗ một nhóm đã đọc tới và cuối topic, theo partition.
type position struct{ at, end map[int32]int64 }

// readPosition đọc vị trí của một nhóm. Partition chưa chốt, hay chốt vào chỗ Kafka đã xoá, tính từ đầu còn giữ:
// consumer của siem-go đọc từ đầu.
func readPosition(ctx context.Context, insp *kafkax.Inspector, c consumer) (position, error) {
	committed, err := insp.Committed(ctx, c.group, c.topic)
	if err != nil {
		return position{}, err
	}
	bounds, err := insp.Bounds(ctx, c.topic, time.Time{})
	if err != nil {
		return position{}, err
	}
	p := position{at: map[int32]int64{}, end: bounds.End}
	for partition := range bounds.End {
		at, ok := committed[partition]
		if !ok || at < bounds.Start[partition] {
			at = bounds.Start[partition]
		}
		p.at[partition] = at
	}
	return p, nil
}

// examineKafka: tới được, đủ năm topic, và bốn nhóm đọc không đứng. Đọc vị trí hai lần cách stallWindow.
func (d insideDoctor) examineKafka(ctx context.Context) []installer.Finding {
	hint := composeHint + "logs kafka siem-go"
	unreachable := func(err error) []installer.Finding {
		return []installer.Finding{finding(installer.CheckKafka, installer.Red, "không tới được ("+failureKind(err)+")", hint)}
	}
	cfg := kafkax.Config{Brokers: d.cfg.Kafka.Brokers, ClientID: doctorKafkaName}
	names := kafkax.NewNames(d.cfg.Kafka.TopicPrefix)
	admin, err := kafkax.NewTopicAdmin(cfg)
	if err != nil {
		return unreachable(err)
	}
	defer admin.Close()
	load := kafkax.Load{EPS: d.cfg.Install.DesignEPS, LogBytes: d.cfg.Install.DesignLogBytes}
	changes, err := admin.Plan(ctx, kafkax.Topics(names, d.cfg.Install.Profile, load))
	if err != nil {
		return unreachable(err)
	}
	var missing []string
	for _, c := range changes {
		if c.Create {
			missing = append(missing, c.Spec.Name)
		}
	}
	if len(missing) > 0 {
		return []installer.Finding{finding(installer.CheckKafka, installer.Red, "thiếu topic: "+strings.Join(missing, ", "),
			"tạo lại: "+migrateHint)}
	}
	insp, err := kafkax.NewInspector(cfg)
	if err != nil {
		return unreachable(err)
	}
	defer insp.Close()
	list := consumers(d.cfg.Kafka.TopicPrefix, names)
	read := func() ([]position, error) {
		out := make([]position, len(list))
		for i, c := range list {
			p, err := readPosition(ctx, insp, c)
			if err != nil {
				return nil, err
			}
			out[i] = p
		}
		return out, nil
	}
	first, err := read()
	if err != nil {
		return unreachable(err)
	}
	select {
	case <-ctx.Done():
		return unreachable(ctx.Err())
	case <-time.After(stallWindow):
	}
	second, err := read()
	if err != nil {
		return unreachable(err)
	}
	return consumerFindings(list, first, second)
}

// consumerFindings quyết mức của từng nhóm từ hai lần đọc. Đứng: có partition còn bản ghi chờ ở lần đầu mà vị trí
// không nhúc nhích ở lần sau. Bản ghi mới tới giữa hai lần thì không tính, nên nguồn đang gửi không làm nhóm khoẻ
// thành đứng. Mọi nhóm ổn thì gộp một dòng.
func consumerFindings(list []consumer, first, second []position) []installer.Finding {
	var found []installer.Finding
	var total int64
	for i, c := range list {
		var lag int64
		stalled := false
		for partition, end := range second[i].end {
			at := second[i].at[partition]
			lag += max(end-at, 0)
			if first[i].end[partition] > first[i].at[partition] && at == first[i].at[partition] {
				stalled = true
			}
		}
		total += lag
		switch {
		case stalled:
			found = append(found, finding(installer.CheckKafka, installer.Yellow,
				fmt.Sprintf("nhóm %s đứng: %d bản ghi của %s chờ, không đọc thêm trong %s", c.name, lag, c.topic, stallWindow),
				composeHint+"logs siem-go; kho đích có sống không"))
		case lag > lagLarge:
			found = append(found, finding(installer.CheckKafka, installer.Yellow,
				fmt.Sprintf("nhóm %s trễ lớn: %d bản ghi của %s chờ", c.name, lag, c.topic),
				"đang đọc chậm hơn đang nhận; xem "+composeHint+"logs siem-go"))
		}
	}
	if len(found) == 0 {
		found = append(found, finding(installer.CheckKafka, installer.Green,
			fmt.Sprintf("đủ topic, %d nhóm đọc đang tiến, %d bản ghi chờ", len(list), total), ""))
	}
	return found
}

// examineClickHouse: tới được, không bảng nhân bản nào của database bản cài chỉ đọc, và việc canh đĩa không thấy kho
// đang đầy dần. Chỉ xét database đang dùng (currentDatabase): một máy chủ ClickHouse có thể chứa database của việc
// khác, và bảng hỏng ở đó không phải là sự cố của siem-go, nên đếm cả máy chủ thì doctor kêu đỏ oan. Tỉ lệ trống của ổ
// không đo lại ở đây: phép đĩa của máy chủ đã đo đúng ổ đó.
func (d insideDoctor) examineClickHouse(ctx context.Context) []installer.Finding {
	hint := composeHint + "logs clickhouse"
	bad := func(err error) []installer.Finding {
		return []installer.Finding{finding(installer.CheckClickHouse, installer.Red, "không tới được ("+failureKind(err)+")", hint)}
	}
	client, err := chquery.Open(ctx, chquery.Config{
		Addr: d.cfg.ClickHouse.Addr, Database: d.cfg.ClickHouse.Database, Username: d.chUser, Password: d.chPassword,
	})
	if err != nil {
		return bad(err)
	}
	defer func() { _ = client.Close() }()
	var readOnly uint64
	if err := scanRow(ctx, client, "SELECT count() FROM system.replicas WHERE is_readonly AND database = currentDatabase()", &readOnly); err != nil {
		return bad(err)
	}
	return clickHouseFindings(readOnly, d.diskProblems(ctx))
}

// diskProblems đọc sự cố mà việc disk-check của jobs đang thấy (đĩa sẽ đầy trong vài ngày). PostgreSQL không đọc được
// thì bỏ qua: phép PostgreSQL đã nói chuyện đó.
func (d insideDoctor) diskProblems(ctx context.Context) []string {
	conn, err := connectAdmin(ctx, d.postgres)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	status, err := lease.ReadStatus(ctx, conn, monitor.DiskJobName)
	if err != nil {
		return nil
	}
	var texts []string
	for _, p := range status.Problems {
		texts = append(texts, p.Text)
	}
	return texts
}

// scanRow chạy một câu đọc một dòng vào dest.
func scanRow(ctx context.Context, client *chquery.Client, query string, dest ...any) error {
	rows, err := client.Query(ctx, query, nil)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return errors.Join(errors.New("no row"), rows.Err())
	}
	return rows.Scan(dest...)
}

// clickHouseFindings quyết mức của ClickHouse: bản sao chỉ đọc là đỏ, đĩa kho đầy dần (problems) là vàng.
func clickHouseFindings(readOnly uint64, problems []string) []installer.Finding {
	if readOnly > 0 {
		return []installer.Finding{finding(installer.CheckClickHouse, installer.Red,
			fmt.Sprintf("%d bảng nhân bản đang chỉ đọc", readOnly), composeHint+"logs clickhouse")}
	}
	var found []installer.Finding
	for _, p := range problems {
		found = append(found, finding(installer.CheckClickHouse, installer.Yellow, p, "giảm hạn giữ log: "+dirHint+"retention show, rồi retention set <lớp> <số ngày>; hay thêm đĩa"))
	}
	if len(found) == 0 {
		found = append(found, finding(installer.CheckClickHouse, installer.Green, "tới được, không bảng nào chỉ đọc", ""))
	}
	return found
}

// examinePostgres: tới được, và lược đồ đúng phiên bản mà binary này mang.
func (d insideDoctor) examinePostgres(ctx context.Context) []installer.Finding {
	bad := func(err error) []installer.Finding {
		return []installer.Finding{finding(installer.CheckPostgres, installer.Red, "không tới được ("+failureKind(err)+")",
			composeHint+"logs postgres")}
	}
	conn, err := connectAdmin(ctx, d.postgres)
	if err != nil {
		return bad(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	latest, err := pgmigrate.Latest(migrations.Postgres())
	if err != nil {
		return bad(err)
	}
	applied, err := pgmigrate.Applied(ctx, conn, migrations.Postgres())
	if err != nil {
		return bad(err)
	}
	return schemaFindings(applied, latest)
}

// schemaFindings so phiên bản đã áp với phiên bản binary mang. Thiếu bảng là đỏ. Database mới hơn là vàng, không đỏ:
// sau một lần nâng cấp quay lui thì đúng như vậy, và bản cũ chạy được vì migration chỉ thêm.
func schemaFindings(applied, latest map[string]int64) []installer.Finding {
	var behind, ahead, all []string
	names := make([]string, 0, len(latest))
	for name := range latest {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		have, want := applied[name], latest[name]
		all = append(all, fmt.Sprintf("%s %d", name, have))
		switch {
		case have < want:
			behind = append(behind, fmt.Sprintf("%s đang ở %d, bản này cần %d", name, have, want))
		case have > want:
			ahead = append(ahead, fmt.Sprintf("%s đang ở %d, bản này biết tới %d", name, have, want))
		}
	}
	switch {
	case len(behind) > 0:
		return []installer.Finding{finding(installer.CheckPostgres, installer.Red, "lược đồ thiếu: "+strings.Join(behind, "; "),
			migrateHint)}
	case len(ahead) > 0:
		return []installer.Finding{finding(installer.CheckPostgres, installer.Yellow, "lược đồ mới hơn bản đang chạy: "+strings.Join(ahead, "; "),
			"đúng nếu vừa quay lui; không thì chạy siemctl của bản mới")}
	}
	return []installer.Finding{finding(installer.CheckPostgres, installer.Green, "tới được, lược đồ khớp ("+strings.Join(all, ", ")+")", "")}
}

// namedCert là một tệp chứng chỉ và các cổng dùng nó.
type namedCert struct {
	labels []string
	path   string
}

// certFiles trả các tệp chứng chỉ mà cấu hình khai, mỗi tệp một lần: bản cài thường dùng một chứng chỉ cho cả cửa
// nhận lẫn web.
func certFiles(cfg config.Config) []namedCert {
	var list []namedCert
	for _, c := range []struct{ label, path string }{
		{"cửa nhận", cfg.Ingest.TLSCert}, {"web", cfg.API.TLSCert}, {"CA", cfg.Ingest.ClientCA},
	} {
		if c.path == "" {
			continue
		}
		if i := slices.IndexFunc(list, func(n namedCert) bool { return n.path == c.path }); i >= 0 {
			list[i].labels = append(list[i].labels, c.label)
			continue
		}
		list = append(list, namedCert{labels: []string{c.label}, path: c.path})
	}
	return list
}

// examineCerts đọc hạn của từng tệp chứng chỉ. Chỉ đọc tệp công khai, không đọc khoá.
func (d insideDoctor) examineCerts(context.Context) []installer.Finding {
	files := certFiles(d.cfg)
	if len(files) == 0 {
		return []installer.Finding{finding(installer.CheckCerts, installer.Yellow, "cấu hình không khai chứng chỉ nào: không cổng nào chạy TLS", "")}
	}
	var found []installer.Finding
	for _, f := range files {
		label := strings.Join(f.labels, " và ")
		notAfter, err := expiry(f.path)
		if err != nil {
			found = append(found, finding(installer.CheckCerts, installer.Red, label+": không đọc được chứng chỉ "+f.path, "docs/van-hanh/cai-ca.md"))
			continue
		}
		found = append(found, certFinding(label, notAfter, time.Now()))
	}
	return found
}

// expiry trả hạn sớm nhất của các chứng chỉ trong một tệp PEM: một chuỗi hỏng ở mắt nào cũng là hỏng.
func expiry(path string) (time.Time, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: đường dẫn do cấu hình của chính bản cài nêu
	if err != nil {
		return time.Time{}, err
	}
	var soonest time.Time
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return time.Time{}, err
		}
		if soonest.IsZero() || cert.NotAfter.Before(soonest) {
			soonest = cert.NotAfter
		}
	}
	if soonest.IsZero() {
		return time.Time{}, errors.New("no certificate in the file")
	}
	return soonest, nil
}

// certFinding quyết mức theo thời gian còn lại của một chứng chỉ.
func certFinding(label string, notAfter, now time.Time) installer.Finding {
	left := notAfter.Sub(now)
	day := notAfter.UTC().Format("2006-01-02")
	hint := "cấp lại hay thay chứng chỉ: docs/van-hanh/cai-ca.md"
	switch {
	case left <= 0:
		return finding(installer.CheckCerts, installer.Red, label+": đã hết hạn từ "+day, hint)
	case left < certWarnBefore:
		return finding(installer.CheckCerts, installer.Yellow, fmt.Sprintf("%s: còn %d ngày (hết hạn %s)", label, int(left.Hours()/24), day), hint)
	}
	return finding(installer.CheckCerts, installer.Green, fmt.Sprintf("%s: còn %d ngày", label, int(left.Hours()/24)), "")
}

// backupState là những gì phép sao lưu đọc được.
type backupState struct {
	wal             bool // PostgreSQL đang đẩy bản sao ra ngoài máy
	events          bool // sự kiện đang được xuất ra kho ngoài (archive)
	backup, restore lease.Status
	walProblems     []lease.Problem
}

// examineBackup đọc trạng thái sao lưu và khôi phục thử mà chính chúng đã ghi vào PostgreSQL. Không hỏi kho ngoài.
func (d insideDoctor) examineBackup(ctx context.Context) []installer.Finding {
	bad := func(err error) []installer.Finding {
		return []installer.Finding{finding(installer.CheckBackup, installer.Yellow,
			"chưa khám được: không đọc được PostgreSQL ("+failureKind(err)+")", "")}
	}
	conn, err := connectAdmin(ctx, d.postgres)
	if err != nil {
		return bad(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	state := backupState{events: d.cfg.Archive.Endpoint != ""}
	wal, err := recovery.ReadWAL(ctx, conn)
	if err != nil {
		return bad(err)
	}
	state.wal, state.walProblems = wal.On, wal.Problems()
	for _, job := range []struct {
		name string
		into *lease.Status
	}{{recovery.BackupJobName, &state.backup}, {recovery.VerifyJobName, &state.restore}} {
		status, err := lease.ReadStatus(ctx, conn, job.name)
		if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
			return bad(err)
		}
		*job.into = status
	}
	return backupFindings(state)
}

// backupFindings quyết mức của sao lưu. Chưa khai nơi chép ra ngoài máy là vàng và không có cách tắt: mất máy là mất
// hết. Lần chạy cuối hỏng là đỏ.
func backupFindings(s backupState) []installer.Finding {
	declare := "khai chỗ lưu ngoài máy: deploy/single/storage.sh " + installer.DirPlaceholder + " (README, mục Chạy thử)"
	var found []installer.Finding
	add := func(level installer.Level, detail, hint string) {
		found = append(found, finding(installer.CheckBackup, level, detail, hint))
	}
	switch {
	case !s.wal && !s.events:
		add(installer.Yellow, "chưa khai nơi chép ra ngoài máy: mất máy là mất hết", declare)
	case !s.wal:
		add(installer.Yellow, "PostgreSQL chưa được sao lưu ra ngoài máy (chỉ sự kiện được xuất)", declare)
	case !s.events:
		add(installer.Yellow, "sự kiện chưa được xuất ra ngoài máy (chỉ PostgreSQL được sao lưu)", declare)
	}
	if !s.wal {
		return found
	}
	for _, p := range []struct {
		what    string
		status  lease.Status
		late    time.Duration
		command string
	}{
		{"sao lưu", s.backup, backupLate, dirHint + "backup run; journalctl -u siem-go-backup"},
		{"khôi phục thử", s.restore, restoreLate, dirHint + "restore verify; journalctl -u siem-go-restore-verify"},
	} {
		switch {
		case p.status.LastError != "":
			add(installer.Red, p.what+" lần cuối hỏng: "+p.status.LastError, p.command)
		case p.status.LastOK.IsZero():
			add(installer.Yellow, p.what+" chưa lần nào chạy xong", p.command)
		case p.status.Age > p.late:
			add(installer.Yellow, fmt.Sprintf("%s lần cuối cách đây %s, quá %s", p.what, p.status.Age.Truncate(time.Hour), p.late), p.command)
		default:
			add(installer.Green, fmt.Sprintf("%s tốt %s trước", p.what, p.status.Age.Truncate(time.Minute)), "")
		}
	}
	for _, problem := range s.walProblems {
		level := installer.Yellow
		if problem.Urgent {
			level = installer.Red
		}
		add(level, problem.Text, dirHint+"backup status")
	}
	return found
}
