// Package siemctl là thân của CLI quản trị siemctl (quy-trinh-ky-thuat mục 3.1). Mọi lệnh đổi dữ liệu trong
// PostgreSQL ghi một dòng kiểm toán trong cùng giao dịch (audited, LLD 07 mục 3.6). Mười tám nhóm lệnh:
// `siemctl migrate up|down` áp lược đồ ClickHouse và PostgreSQL; `up` còn tạo và chỉnh topic Kafka
// (LLD 02 mục 3.5) và ghi mã bản cài (mục 3.3). `siemctl install` cài một bản kiểu một máy (LLD 11b, gói installer);
// `siemctl install timezone` khai múi giờ để in giờ cho người (LLD 07
// mục 3.8). `siemctl source ...` quản nguồn log và chứng chỉ của
// chúng, `siemctl source address` khai địa chỉ của thiết bị chỉ biết syslog không mã hoá (LLD 10 mục 3.11), `siemctl source health` nói nguồn nào im hay gửi log hỏng (LLD 06 mục 3.6), `siemctl token ...` quản token (LLD 03 mục 3.2); `block` và `unblock` của hai nhóm đó ghi tệp
// chặn khẩn trên máy (mục 3.6). `siemctl query` gọi REST bằng khoá API (LLD 08 mục 3.2).
// `siemctl rule validate` kiểm tệp luật và `rule test` chạy mẫu của chúng, không nối tới đâu cả (LLD 11c mục 3.3); `rule
// diff`, `rule sync` và `rule release` giữ bộ luật trong Git (mục 3.5); `rule status` đọc trạng thái chạy (LLD 04 mục
// 3.11). `siemctl retention show|set` xem và đổi hạn giữ log (LLD 05 mục 3.13).
// `siemctl content report` đo việc dịch kho Sigma đi kèm, `content import` nhập luật, parser, bảng tra và trang dashboard
// của người dùng, `content update geoip` tải tệp DB-IP ngay (LLD 13 mục 3.4, 3.5; LLD 11d mục 6.2).
// `siemctl reconcile status` cho biết kho có đủ mọi sự kiện đã nhận không, `reconcile run` làm ngay một
// lượt, `reconcile ack` đóng sự cố mất hẳn (mục 3.3, 3.4). `siemctl archive status` cho biết bản lưu dùng
// được không và đã tới đâu, `archive verify` tải tệp về băm lại, `archive ack` xác nhận đã xem chỗ bị phá (mục 3.10 tới 3.12). `siemctl backup run`
// sao lưu PostgreSQL, `backup status` nói bản gần nhất và WAL có ra khỏi máy đều không, `backup kit` in
// phiếu khôi phục và kiểm nó, `siemctl restore verify` dựng lại cả hai kho ở chỗ tạm rồi so (mục 3.14 tới 3.16).
// `siemctl issues` nói siem-go đang hỏng gì, từ bao giờ (LLD 06 mục 3.1). `siemctl smoke setup` tạo nguồn và token cho sự kiện thử,
// `smoke status` nói bao nhiêu phần sự kiện thử được nhận và tìm thấy kịp (mục 3.3), còn `siemctl smoke` không thôi thì đi thử cả đường từ cửa nhận tới tin báo (mục 3.10; -no-notify bỏ chặng tin báo, cho
// bản vừa cài).
// `siemctl notify` khai kênh gửi tin ra ngoài và xem hộp thư chờ (mục 3.7).
// `siemctl audit list` xem kiểm toán, `audit verify` kiểm chuỗi băm của nó và so với bản sao ngoài PostgreSQL, `audit
// restored` khai một lần khôi phục từ bản sao lưu (LLD 07 mục 3.6, LLD 10 mục 3.13). `siemctl role` và
// `siemctl user` tạo vai trò, người và đặt mật khẩu (mục 3.3, 3.5; `user first-admin` là bước 7 của `install`,
// LLD 11b). `siemctl apikey` tạo và thu hồi khoá API của
// script (LLD 08 mục 3.1).
// migrate đọc cùng mục cấu hình với siem-go (config.Load); mật khẩu quản trị chỉ lấy từ biến
// môi trường của riêng siemctl, hay tệp cùng tên trong SIEM_SECRETS_DIR (config.WithSecretFiles).
package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/installer"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb/pgmigrate"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chmigrate"
	"github.com/duongbui234/siem-go/migrations"
)

const usage = `usage: siemctl migrate up|down [-config path] [-new-store]
       siemctl install [-dir path] [-project name] [-subnet a.b.c] [-port-offset n] [-image ref] [-postgres-image ref] [-name host]... [-ip address]... [-no-geoip-download] [-adopt [-without-backup]] [-demo]
       siemctl upgrade [-dir path] [-image ref] [-postgres-image ref] [-stores]
       siemctl doctor [-dir path]
       siemctl compose [-dir path] <docker compose arguments>...
       (put -dir path before any command above to run it on the installation in path)
       siemctl install timezone <name> [-if-unset]
       siemctl source create <name> -parser <parser> [-tz <timezone>] [-class <class>] [-silent-after <duration>] [-mask=false]
       siemctl source update <name> [-parser <parser>] [-tz <timezone>] [-class <class>] [-silent-after <duration>] [-mask=true|false]
       siemctl source limit <name> <bytes-per-second>
       siemctl source list
       siemctl source health [-config path]
       siemctl source accept-format <name>
       siemctl source confirm
       siemctl parser list
       siemctl parser show <name>
       siemctl parser samples <name>
       siemctl parser test [<file> [<samples>]]
       siemctl parser add [<file> [<samples>]]
       siemctl parser update [<file> [<samples>]]
       siemctl lookup list
       siemctl lookup load <name> <file>|- [-kind ip|domain|hash|text] [-allow-empty] [-wait 30s]
       siemctl lookup show <name>
       siemctl feed list
       siemctl feed enable <name> -accept-terms [-alert=false]
       siemctl feed disable <name>
       siemctl feed key <name>
       siemctl source address add|remove <name> -channel udp|tcp -cidr <address-or-range>
       siemctl source address list
       siemctl source cert add <name> -file <pem>
       siemctl source cert list
       siemctl source cert revoke <id>
       siemctl source cert block|unblock <id> --local [-config path]
       siemctl token create <name>
       siemctl token list
       siemctl token revoke <id>
       siemctl token block|unblock <id> --local [-config path]
       siemctl retention show [-config path]
       siemctl retention set <class> <days> [-confirm <days>]
       siemctl reconcile status
       siemctl reconcile run [-partition <n> -from <offset> -to <offset> [-mark-lost]]
       siemctl reconcile ack
       siemctl archive status [-config path]
       siemctl archive verify [-config path] (<file> | -all)
       siemctl archive ack
       siemctl backup run [-config path]
       siemctl backup status
       siemctl backup kit [-config path] [-force]
       siemctl backup kit [-config path] check
       siemctl backup keygen [-classic]
       siemctl restore verify [-config path] [-last]
       siemctl issues [-all]
       siemctl content report
       siemctl content import <dir>
       siemctl content update geoip [-config path] [-force]
       siemctl notify add <name> -kind email -target <address> -server <host:port> [-user <login>] [-from <address>] [-min-severity <n>] [-urgent-only]
       siemctl notify add <name> -kind telegram -target <chat id> [-min-severity <n>] [-urgent-only]
       siemctl notify add <name> -kind slack|webhook|teams [-min-severity <n>] [-urgent-only]
       siemctl notify update <name> [-secret] [-enabled=false] [the flags of add, except -kind]
       siemctl notify test|retry|drop <name>
       siemctl notify list
       siemctl smoke [-config path] [-wait <duration>] [-no-notify]
       siemctl smoke setup
       siemctl smoke status
       siemctl role create <name> -like viewer|analyst [-source <name>]...
       siemctl role update <name> [-like viewer|analyst] [-source <name>]... [-all-sources]
       siemctl role list
       siemctl user create <name> -role <role> [-password-stdin]
       siemctl user create -emergency <name>
       siemctl user first-admin <name> [-reissue]
       siemctl user password <name> [-password-stdin]
       siemctl user role <name> <role>
       siemctl user disable|enable|unlock|mfa-remove <name>
       siemctl user link <name> -subject <id> [-config path]
       siemctl user unlink <name>
       siemctl user list
       siemctl apikey create <name> -user <login> -perm <permission>... -expires-in <1h..365d>
       siemctl apikey list [-user <login>]
       siemctl apikey revoke <name> -user <login>
       siemctl audit list [-last <n>]
       siemctl audit verify [-config path] [-chain-only]
       siemctl audit restored [-config path]
       siemctl query [-url address] [-ca file] [-config path] [-from <time>] [-to <time>] '<query>'
       siemctl rule validate|test [dir]
       siemctl rule diff <dir>
       siemctl rule sync <dir> [-prune]
       siemctl rule release <id>
       siemctl rule status`

// installLock là khoá advisory của PostgreSQL mà `migrate up` giữ trong lúc đọc rồi ghi mã bản cài.
// Không có nó, hai lệnh chạy cùng lúc trên bản cài mới sinh hai mã và ghi cả hai vào kho.
const installLock = 0x7369656d_696e7374 // "siem" "inst"

// topicTimeout là hạn của mỗi lượt đọc hay sửa topic. Kafka không trả lời thì migrate báo lỗi thay
// vì treo.
const topicTimeout = time.Minute

// UsageError là lỗi dùng sai lệnh hay thiếu cấu hình; main thoát mã 2.
type UsageError struct{ Err error }

// Error trả thông điệp của lỗi bên trong.
func (e *UsageError) Error() string { return e.Err.Error() }

// Unwrap cho errors.Is và errors.As nhìn vào lỗi bên trong.
func (e *UsageError) Unwrap() error { return e.Err }

// ExitCode trả mã thoát: 0 khi nil; 2 khi dùng sai, khi quay lui của upgrade cũng hỏng (người phải vào xử lý), hay khi
// doctor thấy thứ đỏ; 3 khi khôi phục thử không chạy được nên chưa kết luận gì; 1 với lỗi khác, gồm doctor chỉ thấy
// thứ vàng.
func ExitCode(err error) int {
	var u *UsageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &u), errors.Is(err, installer.ErrRollbackFailed), errors.Is(err, installer.ErrDoctorRed):
		return 2
	case errors.Is(err, recovery.ErrNotRun):
		return notRunCode
	default:
		return 1
	}
}

// Run chạy một lệnh siemctl. env là os.Environ(); in là đường vào của lệnh phải hỏi lại người vận hành.
// Dữ liệu người dùng hỏi ra out; câu hỏi, lời báo, cảnh báo và log ra errOut, để out dùng được trong
// script. Lỗi dùng sai hay thiếu cấu hình là *UsageError:
// với lỗi của dòng lệnh và biến môi trường thì chưa có kết nối nào được mở, với giá trị mà kho từ
// chối thì đã nối nhưng chưa ghi gì. Chặn tới khi xong hoặc ctx huỷ.
func Run(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	env, err := config.WithSecretFiles(env)
	if err != nil {
		return &UsageError{Err: err}
	}
	if len(args) > 0 {
		switch args[0] {
		case "-dir", "--dir":
			if len(args) < 2 {
				return &UsageError{Err: errors.New(usage)}
			}
			return runInDir(ctx, args[1], args[2:], env, in, out, errOut)
		case "upgrade":
			return runUpgrade(ctx, args[1:], env, out)
		case "doctor":
			return runDoctor(ctx, args[1:], env, out)
		case "migrate":
			return runMigrate(ctx, args[1:], env, out, errOut)
		case "source":
			return runSource(ctx, args[1:], env, out, errOut)
		case "parser":
			return runParser(ctx, args[1:], env, in, out, errOut)
		case "lookup":
			return runLookup(ctx, args[1:], env, in, out, errOut)
		case "feed":
			return runFeed(ctx, args[1:], env, in, out, errOut)
		case "token":
			return runIdentity(ctx, source.KindToken, args[1:], env, out, errOut)
		case "retention":
			return runRetention(ctx, args[1:], env, in, out, errOut)
		case "reconcile":
			return runReconcile(ctx, args[1:], env, out, errOut)
		case "archive":
			return runArchive(ctx, args[1:], env, in, out, errOut)
		case "backup":
			return runBackup(ctx, args[1:], env, in, out, errOut)
		case "restore":
			return runRestore(ctx, args[1:], env, out, errOut)
		case "issues":
			return runIssues(ctx, args[1:], env, out, errOut)
		case "content":
			return runContent(ctx, args[1:], env, out, errOut)
		case "notify":
			return runNotify(ctx, args[1:], env, in, out, errOut)
		case "smoke":
			return runSmoke(ctx, args[1:], env, out, errOut)
		case "query":
			return runQuery(ctx, args[1:], env, out, errOut)
		case "rule":
			return runRule(ctx, args[1:], env, out, errOut)
		case "audit":
			return runAudit(ctx, args[1:], env, out, errOut)
		case "role":
			return runRole(ctx, args[1:], env, out, errOut)
		case "user":
			return runUser(ctx, args[1:], env, in, out, errOut)
		case "apikey":
			return runAPIKey(ctx, args[1:], env, out, errOut)
		case "install":
			return runInstall(ctx, args[1:], env, out, errOut)
		case "compose":
			return runCompose(ctx, args[1:], env, in, out, errOut)
		}
	}
	return &UsageError{Err: errors.New(usage)}
}

// runMigrate chạy `siemctl migrate up|down`; args là phần đứng sau "migrate". Kết quả ra out, log
// của migration ra errOut.
func runMigrate(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	if len(args) == 0 || (args[0] != "up" && args[0] != "down") {
		return &UsageError{Err: errors.New(usage)}
	}
	isUp := args[0] == "up"
	flags := newFlags("siemctl migrate " + args[0])
	path := flags.String("config", "", "path to the YAML config file")
	var newStore bool
	if isUp {
		flags.BoolVar(&newStore, "new-store", false, "the ClickHouse database is new: write the existing install id to it")
	}
	if err := parseFlags(flags, args[1:], 0); err != nil {
		return err
	}
	cfg, err := loadMigrateConfig(env, *path, isUp)
	if err != nil {
		return &UsageError{Err: err}
	}
	log := slog.New(slog.NewTextHandler(errOut, nil))
	warnUnknownEnv(ctx, log, env)
	if isUp {
		return up(ctx, cfg, newStore, out, log)
	}
	return down(ctx, cfg, out, log)
}

// envVars đổi env kiểu os.Environ() ("TÊN=giá trị") thành map.
func envVars(env []string) map[string]string {
	vars := map[string]string{}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			vars[k] = v
		}
	}
	return vars
}

// warnUnknownEnv nêu tên biến SIEM_* không ai đọc, để gõ sai tên biến không trôi qua im lặng. Chỉ
// nêu tên, không nêu giá trị.
func warnUnknownEnv(ctx context.Context, log *slog.Logger, env []string) {
	if unknown := config.UnknownEnv(env); len(unknown) > 0 {
		log.WarnContext(ctx, "ignoring unknown SIEM_ environment variables", logging.KeyEnvVars, unknown)
	}
}

type migrateConfig struct {
	env               []string // cho tên người làm trong kiểm toán
	install           config.Install
	kafka             kafkax.Config
	topics            kafkax.Names
	clickhouse        chquery.Config
	postgresAdmin     logging.Secret
	clickhousePasswds map[string]logging.Secret
	postgresPasswds   map[string]logging.Secret
	rules             []detect.Rule // hạt giống của bảng luật, đọc từ jobs.rules_dir; chỉ up
}

// loadMigrateConfig đọc cấu hình chung (config.Load) và các biến bí mật riêng của siemctl. Thiếu gì
// thì liệt kê hết một lần. up đòi thêm mục install.* (trừ install.id, lần đầu được sinh), địa chỉ
// Kafka, mật khẩu của mọi tài khoản sẽ tạo, và bộ luật của jobs.rules_dir đọc được: một tệp sai dừng
// lệnh trước khi đổi gì.
func loadMigrateConfig(env []string, path string, isUp bool) (migrateConfig, error) {
	shared, err := config.Load(env, path)
	if err != nil {
		return migrateConfig{}, fmt.Errorf("invalid config: %w", err)
	}
	vars := envVars(env)
	var missing []string
	get := func(name string) string {
		v := vars[name]
		if v == "" {
			missing = append(missing, name)
		}
		return v
	}
	if len(shared.ClickHouse.Addr) == 0 {
		missing = append(missing, "SIEM_CLICKHOUSE_ADDR")
	}
	if isUp && len(shared.Kafka.Brokers) == 0 {
		missing = append(missing, "SIEM_KAFKA_BROKERS")
	}
	cfg := migrateConfig{
		env:     env,
		install: shared.Install,
		kafka:   kafkax.Config{Brokers: shared.Kafka.Brokers, ClientID: "siemctl"},
		topics:  kafkax.NewNames(shared.Kafka.TopicPrefix),
		clickhouse: chquery.Config{
			Addr:     shared.ClickHouse.Addr,
			Database: shared.ClickHouse.Database,
			Username: get(config.EnvClickHouseAdminUser),
			Password: logging.Secret(get(config.EnvClickHouseAdminPassword)),
		},
		postgresAdmin:     logging.Secret(get(config.EnvPostgresAdminDSN)),
		clickhousePasswds: map[string]logging.Secret{},
		postgresPasswds:   map[string]logging.Secret{},
	}
	var errs []error
	if isUp {
		for _, a := range chmigrate.Accounts {
			cfg.clickhousePasswds[a] = logging.Secret(get(passwordVar(a)))
		}
		for _, r := range pgmigrate.ServiceRoles {
			cfg.postgresPasswds[r] = logging.Secret(get(passwordVar(r)))
		}
		errs = append(errs, shared.MissingInstall(false))
		if cfg.rules, err = detect.LoadDir(shared.Jobs.RulesDir); err != nil {
			errs = append(errs, err)
		}
	}
	if len(missing) > 0 {
		errs = append(errs, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", ")))
	}
	if err := errors.Join(errs...); err != nil {
		return migrateConfig{}, err
	}
	return cfg, nil
}

// passwordVar trả tên biến mật khẩu của một tài khoản: siem_writer → SIEM_PASSWORD_SIEM_WRITER.
func passwordVar(account string) string { return config.EnvPasswordPrefix + strings.ToUpper(account) }

// up áp lược đồ, tạo topic rồi ghi mã bản cài. Thứ tự: khoá, đọc ba chỗ giữ mã và các topic, quyết
// định, và chỉ khi không có gì lệch mới sửa. Ghi vào kho trước PostgreSQL: dở giữa chừng thì lần
// chạy sau thấy "trống PostgreSQL, kho có A" và ghi nốt, không cần -new-store.
func up(ctx context.Context, cfg migrateConfig, newStore bool, out io.Writer, log *slog.Logger) error {
	m, err := chmigrate.New(ctx, cfg.clickhouse, migrations.ClickHouse(), cfg.clickhousePasswds, cfg.install.Profile, log)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	admin, err := connectAdmin(ctx, cfg.postgresAdmin)
	if err != nil {
		return err
	}
	// Đóng kết nối là nhả khoá advisory.
	defer func() { _ = admin.Close(context.WithoutCancel(ctx)) }()
	if _, err := admin.Exec(ctx, "SELECT pg_advisory_lock($1)", int64(installLock)); err != nil {
		return fmt.Errorf("lock install identity: %w", err)
	}

	state := installState{config: cfg.install.UUID(), profile: cfg.install.Profile, newStore: newStore}
	if state.store, err = m.InstallID(ctx); err != nil {
		return err
	}
	stored, found, err := install.Load(ctx, admin)
	if err != nil {
		return err
	}
	if found {
		state.postgres, state.storedProfile = stored.ID, stored.Profile
	}
	plan, err := resolveInstall(state, uuid.NewRandom)
	if err != nil {
		return fmt.Errorf("install identity, nothing was changed: %w", err)
	}
	topics, err := kafkax.NewTopicAdmin(cfg.kafka)
	if err != nil {
		return err
	}
	defer topics.Close()
	changes, err := planTopics(ctx, topics, cfg)
	if err != nil {
		return fmt.Errorf("kafka topics, nothing was changed: %w", err)
	}

	if _, err := m.Up(ctx); err != nil {
		return fmt.Errorf("clickhouse: %w", err)
	}
	chv, err := m.Version(ctx)
	if err != nil {
		return err
	}
	pgv, err := pgmigrate.Up(ctx, cfg.postgresAdmin, migrations.Postgres(), cfg.postgresPasswds, log)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	actx, cancel := context.WithTimeout(ctx, topicTimeout)
	defer cancel()
	if err := topics.Apply(actx, changes); err != nil {
		return err
	}
	if plan.writeStore {
		if err := m.SetInstallID(ctx, plan.id); err != nil {
			return err
		}
	}
	if plan.writePostgres {
		if err := install.Save(ctx, admin, install.Identity{ID: plan.id, Profile: cfg.install.Profile}); err != nil {
			return err
		}
	}
	if cfg.install.Key != "" {
		key, err := secretbox.ParseKey(cfg.install.Key)
		if err != nil {
			return err
		}
		if err := install.BindKey(ctx, admin, plan.id, key); err != nil {
			return err
		}
	}
	// Ghi sau cùng: tới đây mọi phần đã xong, kể cả phần ngoài PostgreSQL, vốn không chung giao dịch được. Luật được gieo
	// trong chính giao dịch của dòng kiểm toán, nên không có luật nào xuất hiện mà không có dấu vết.
	var seeded detect.Seeded
	err = audited(ctx, admin, cfg.env, "migrate.up", "", func(tx pgx.Tx, e *audit.Entry) error {
		var err error
		if seeded, err = detect.Seed(ctx, tx, cfg.rules); err != nil {
			return err
		}
		detail := map[string]any{"clickhouse": latest(chv), "postgres": pgv}
		if len(seeded.Added) > 0 {
			ids := make([]string, len(seeded.Added))
			for i, r := range seeded.Added {
				ids[i] = r.ID
			}
			detail["rules_seeded"] = ids
		}
		e.Detail = detail
		return nil
	})
	if err != nil {
		return fmt.Errorf("the migration is applied but was not recorded in the audit log: %w", err)
	}
	if err := cleanOutbox(ctx, admin, cfg.env, out); err != nil {
		return err
	}
	report(out, cfg.clickhouse.Database, chv, pgv)
	reportTopics(out, cfg.install, changes)
	reportRules(out, seeded)
	if plan.printID {
		_, _ = fmt.Fprintf(out, "\ninstall id is %s: put it in the configuration of every siem-go process, "+
			"either install.id in the YAML file or\nSIEM_INSTALL_ID=%s\n", plan.id, plan.id)
	}
	return nil
}

// cleanOutbox dọn tin cũ của hộp thư (TD-40) ở mỗi lần nâng cấp, và ghi vào kiểm toán số dòng đã xoá: đó là lịch sử
// bị bỏ đi. Dọn dở vẫn ghi phần đã xoá.
func cleanOutbox(ctx context.Context, admin *pgx.Conn, env []string, out io.Writer) error {
	deleted, cleanErr := notify.Cleanup(ctx, admin)
	if deleted > 0 {
		err := audited(ctx, admin, env, notify.ActionCleanup, "", func(_ pgx.Tx, e *audit.Entry) error {
			e.Detail = map[string]int64{"messages": deleted}
			return nil
		})
		if err != nil {
			return errors.Join(cleanErr, fmt.Errorf("record the cleanup of the outbox: %w", err))
		}
		_, _ = fmt.Fprintf(out, "outbox: deleted %d messages older than 90 days\n", deleted)
	}
	return cleanErr
}

// reportRules in luật vừa gieo, và tệp nào khác bản trong bảng: người sửa tệp phải biết nó không còn tác dụng.
func reportRules(out io.Writer, seeded detect.Seeded) {
	for _, r := range seeded.Added {
		_, _ = fmt.Fprintf(out, "rules: seeded %s version %d from %s\n", r.ID, r.Version, cell(r.File))
	}
	for _, d := range seeded.Differing {
		_, _ = fmt.Fprintf(out, "rules: %s differs from version %d in the database; the database is the truth\n", cell(d.File), d.Version)
	}
}

// planTopics đọc năm topic của bản cài trên Kafka và trả việc phải làm; không sửa gì.
func planTopics(ctx context.Context, admin *kafkax.TopicAdmin, cfg migrateConfig) ([]kafkax.TopicChange, error) {
	ctx, cancel := context.WithTimeout(ctx, topicTimeout)
	defer cancel()
	load := kafkax.Load{EPS: cfg.install.DesignEPS, LogBytes: cfg.install.DesignLogBytes}
	return admin.Plan(ctx, kafkax.Topics(cfg.topics, cfg.install.Profile, load))
}

// reportTopics in việc đã làm với từng topic, rồi lời hứa về thời gian giữ kèm hai con số mà nó dựa
// vào: người cài phải thấy 72 giờ chỉ đúng ở tải nào.
func reportTopics(out io.Writer, in config.Install, changes []kafkax.TopicChange) {
	for _, c := range changes {
		_, _ = fmt.Fprintln(out, c)
	}
	_, _ = fmt.Fprintf(out, "kafka keeps 72 hours of logs at %d events/s with %d-byte log lines; "+
		"a higher rate or longer lines shorten that\n", in.DesignEPS, in.DesignLogBytes)
}

// connectAdmin mở một kết nối PostgreSQL bằng tài khoản quản trị (TD-11). Lỗi nêu máy và cổng,
// không nêu DSN.
func connectAdmin(ctx context.Context, dsn logging.Secret) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(dsn.Reveal())
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err) // pgx che mật khẩu trong lỗi
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres %s:%d: %w", cfg.Host, cfg.Port, err)
	}
	return conn, nil
}

// down gỡ phiên bản mới nhất của mỗi kho. Không đụng mã bản cài: gỡ bảng nào thì bảng đó mất.
func down(ctx context.Context, cfg migrateConfig, out io.Writer, log *slog.Logger) error {
	m, err := chmigrate.New(ctx, cfg.clickhouse, migrations.ClickHouse(), nil, "", log)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Down(ctx); err != nil {
		return fmt.Errorf("clickhouse: %w", err)
	}
	chv, err := m.Version(ctx)
	if err != nil {
		return err
	}
	pgv, err := pgmigrate.Down(ctx, cfg.postgresAdmin, migrations.Postgres(), log)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	if err := recordDown(ctx, cfg, latest(chv), pgv, log); err != nil {
		return err
	}
	report(out, cfg.clickhouse.Database, chv, pgv)
	return nil
}

// recordDown ghi dòng kiểm toán "migrate.down". Bước vừa gỡ có thể chính là bước tạo bảng kiểm toán: khi đó
// không còn chỗ ghi, và cũng không còn dòng cũ nào, nên chỉ nói ra ở log.
func recordDown(ctx context.Context, cfg migrateConfig, clickhouse int, postgres map[string]int64, log *slog.Logger) error {
	admin, err := connectAdmin(ctx, cfg.postgresAdmin)
	if err != nil {
		return err
	}
	defer func() { _ = admin.Close(context.WithoutCancel(ctx)) }()
	var exists bool
	if err := admin.QueryRow(ctx, "SELECT to_regclass('siem.audit_log') IS NOT NULL").Scan(&exists); err != nil {
		return fmt.Errorf("look for the audit log: %w", err)
	}
	if !exists {
		log.WarnContext(ctx, "this step removed the audit log, so it is not recorded")
		return nil
	}
	err = audited(ctx, admin, cfg.env, "migrate.down", "", func(_ pgx.Tx, e *audit.Entry) error {
		e.Detail = map[string]any{"clickhouse": clickhouse, "postgres": postgres}
		return nil
	})
	if err != nil {
		return fmt.Errorf("the migration is rolled back but was not recorded in the audit log: %w", err)
	}
	return nil
}

// report in phiên bản đang áp của mỗi kho, để người vận hành thấy migrate đã tới đâu.
func report(out io.Writer, db string, ch []int, pg map[string]int64) {
	_, _ = fmt.Fprintf(out, "clickhouse %s: version %d\n", db, latest(ch))
	for _, s := range slices.Sorted(maps.Keys(pg)) {
		_, _ = fmt.Fprintf(out, "postgres %s: version %d\n", s, pg[s])
	}
}

// latest trả phiên bản ClickHouse cao nhất đang áp; 0 khi chưa áp gì.
func latest(versions []int) int {
	if len(versions) == 0 {
		return 0
	}
	return versions[len(versions)-1]
}
