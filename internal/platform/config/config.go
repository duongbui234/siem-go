// Package config đọc cấu hình chung của tiến trình siem-go một lần lúc khởi động
// và kiểm hợp lệ trước khi mở bất kỳ cổng nào (quy-tac-code mục 6).
//
// Thứ tự nguồn: mặc định, rồi tệp YAML (nếu có), rồi biến môi trường SIEM_* đè lên,
// để triển khai đổi một giá trị mà không phải sửa tệp. Bí mật còn vào được bằng tệp, mỗi biến một tệp
// (WithSecretFiles): container không để lộ chúng qua `docker inspect`.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/google/uuid"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"

	"github.com/duongbui234/siem-go/internal/platform/clientaddr"
	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// Config là cấu hình chung. Mỗi target thêm phần của nó dưới khoá riêng ở ticket của nó.
type Config struct {
	// Install là mã, kiểu cài và tải thiết kế của bản cài; siem-go và siemctl đọc cùng mục này.
	Install Install `koanf:"install"`
	// Instance là tên cố định của tiến trình này, không bắt buộc (LLD 04 mục 3.10). Đặt thì
	// normalizer, event-sink là thành viên có tên của nhóm Kafka và jobs giữ quyền chạy luật dưới tên
	// đó, nên bật lại sau sập là làm tiếp ngay. Cái mất: tắt hẳn một bản thì phần việc Kafka của nó
	// chờ 45 giây mới sang bản khác. Hai tiến trình cùng tên thì bản vào trước bị loại và thoát, nên
	// không bao giờ lấy tên máy làm mặc định.
	Instance string `koanf:"instance"`
	// Admin là cổng quản trị (/healthz, /readyz, /metrics).
	Admin Admin `koanf:"admin"`
	// Log điều khiển mức log.
	Log Log `koanf:"log"`
	// ShutdownTimeout là hạn tắt êm sau SIGTERM, mặc định 30 s. Phải nhỏ hơn hạn chờ của
	// nền tảng chạy; ≤ 0 là lỗi vì target sẽ không kịp làm xong việc dở.
	ShutdownTimeout time.Duration `koanf:"shutdown_timeout"`
	// ShutdownDrainDelay là khoảng vẫn nhận việc sau SIGTERM, để máy cân bằng tải kịp thôi gửi tới (LLD 15c mục 3.5). Chỉ
	// có nghĩa với tiến trình chạy ingest hay api. Không khai thì theo kiểu cài: single 0, lab và cluster 8 giây. Đặt ngắn
	// hơn thời gian máy cân bằng tải cần để thấy /readyz 503 thì người gửi gặp lỗi nối ở mỗi lần thay tiến trình. Lớn hơn 0
	// thì phải nhỏ hơn ShutdownTimeout ít nhất drainedStop.
	ShutdownDrainDelay time.Duration `koanf:"shutdown_drain_delay"`
	// Kafka là địa chỉ cụm Kafka; chỉ bắt buộc với target dùng Kafka (kiểm ở New của target).
	Kafka Kafka `koanf:"kafka"`
	// Postgres là kết nối PostgreSQL; chỉ bắt buộc với target dùng PostgreSQL.
	Postgres Postgres `koanf:"postgres"`
	// ClickHouse là địa chỉ kho sự kiện; chỉ bắt buộc với target dùng ClickHouse. Tài khoản nằm ở
	// phần của từng target, vì mỗi target một tài khoản.
	ClickHouse ClickHouse `koanf:"clickhouse"`
	// StateDir là thư mục giữ bản chụp cấu hình trên đĩa (state_dir), bắt buộc với normalizer. Mỗi
	// máy một thư mục, không đặt trên ổ mạng dùng chung: nó là thứ cho tiến trình khởi động lại được
	// khi PostgreSQL chết. Không có mặc định.
	StateDir string `koanf:"state_dir"`
	// Ingest là phần của target ingest.
	Ingest Ingest `koanf:"ingest"`
	// API là phần của target api.
	API API `koanf:"api"`
	// OIDC là đăng nhập qua một nhà cung cấp danh tính; để trống issuer là không dùng (OIDC.Enabled).
	OIDC OIDC `koanf:"oidc"`
	// Jobs là phần của target jobs.
	Jobs Jobs `koanf:"jobs"`
	// Sink là phần của target event-sink.
	Sink Sink `koanf:"sink"`
	// Archive là nơi đặt bản lưu ngoài máy; để trống cả mục là không có bản lưu (Archive.Enabled).
	Archive Archive `koanf:"archive"`
	// Recovery là phần của siemctl backup và siemctl restore; siem-go không đọc.
	Recovery Recovery `koanf:"recovery"`
	// Egress là ngoại lệ của cửa ra Internet.
	Egress Egress `koanf:"egress"`
	// Enrich là dữ liệu làm giàu sự kiện lúc chuẩn hoá.
	Enrich Enrich `koanf:"enrich"`
	// Probe là sự kiện thử mà target jobs tự gửi; không có token thì không gửi.
	Probe Probe `koanf:"probe"`
	// Notify là phần gửi ra ngoài mà không nằm trong PostgreSQL. Các kênh thì khai bằng siemctl notify.
	Notify Notify `koanf:"notify"`
}

// Notify cấu hình chuông canh ở ngoài.
type Notify struct {
	// HeartbeatURL là địa chỉ nhận một nhịp mỗi phút, ví dụ https://hc-ping.com/<mã>. Trống thì không có chuông: siem-go chết hẳn thì không ai báo. Ai có địa chỉ này thì giả được nhịp, nên đặt nó bằng
	// SIEM_NOTIFY_HEARTBEAT_URL thay vì trong tệp.
	HeartbeatURL logging.Secret `koanf:"heartbeat_url"`
}

// Probe khai cửa nhận mà target jobs gửi sự kiện thử vào mỗi mười giây (LLD 06 mục 3.3). Công tắc là Token: hai trường kia trỏ vào chính bản cài nên có mặt sẵn trong Compose, còn token phải tạo bằng `siemctl smoke setup`.
type Probe struct {
	// URL là địa chỉ POST /ingest, ví dụ https://127.0.0.1:8444/ingest. Khai Token thì phải khai nó.
	URL string `koanf:"url"`
	// CAFile là tệp PEM của CA ký chứng chỉ cửa nhận; trống thì tin CA của hệ điều hành.
	CAFile string `koanf:"ca_file"`
	// Token là token của nguồn dành riêng smoke. Nên đi bằng SIEM_PROBE_TOKEN thay vì nằm trong tệp.
	Token logging.Secret `koanf:"token"`
}

// Egress khai những địa chỉ nội bộ mà siem-go vẫn được gọi tới khi gửi thông báo, ví dụ máy chủ thư trong nhà. Mọi địa chỉ nội bộ khác bị chặn (T-37, gói egress). Khai ở tệp của máy, không ở nơi khai kênh gửi: người thêm được kênh
// chưa chắc là người được mở mạng nội bộ.
type Egress struct {
	// Allow là các địa chỉ hay dải nhỏ, ví dụ 192.168.1.20/32; rộng hơn /16 (IPv4) hay /48 (IPv6) thì bị từ chối.
	Allow []string `koanf:"allow"`
}

// Install là mục install.* (LLD 02 mục 3.2). Load chỉ kiểm dạng của giá trị đã khai; bên đòi phải có
// thì gọi Config.MissingInstall, vì siemctl lần cài đầu được để trống install.id để sinh.
type Install struct {
	// ID là UUID của bản cài, khác 0. Lần cài đầu để trống, siemctl sinh rồi in dòng phải chép.
	ID string `koanf:"id"`
	// Profile là single, lab hay cluster.
	Profile install.Profile `koanf:"profile"`
	// DesignEPS là số sự kiện mỗi giây mà bản cài phải chịu, từ 1; dùng để tính dung lượng.
	DesignEPS int `koanf:"design_eps"`
	// DesignLogBytes là cỡ trung bình một dòng log, byte, từ 1.
	DesignLogBytes int `koanf:"design_log_bytes"`
	// AcceptIDs là mã bản cài khác mà bên đọc vẫn nhận, ví dụ bản ghi còn trong Kafka từ một lần
	// cấu hình sai (ADR-0036 mục 8). Trong biến môi trường ngăn bởi dấu phẩy.
	AcceptIDs []string `koanf:"accept_ids"`
	// Key là khoá của bản cài, 64 ký tự hex: nó khoá mọi bí mật nằm trong PostgreSQL, như mật khẩu của kênh gửi (gói secretbox). Đặt bằng SIEM_INSTALL_KEY thay vì trong tệp. Trống thì không khai được kênh nào cần bí mật.
	Key logging.Secret `koanf:"key"`
}

// UUID trả mã bản cài đã khai; uuid.Nil khi để trống. Chỉ gọi sau khi Load đã kiểm dạng.
func (i Install) UUID() uuid.UUID {
	id, _ := uuid.Parse(i.ID) // validate đã kiểm; trống thì ra uuid.Nil
	return id
}

// Accepted trả AcceptIDs đã đổi sang UUID. Chỉ gọi sau khi Load đã kiểm dạng.
func (i Install) Accepted() []uuid.UUID {
	out := make([]uuid.UUID, len(i.AcceptIDs))
	for n, s := range i.AcceptIDs {
		out[n], _ = uuid.Parse(s) // validate đã kiểm
	}
	return out
}

// MissingInstall trả một lỗi nêu mọi mục install.* còn thiếu, để người vận hành điền một lượt;
// nil khi đủ. needID = false cho siemctl, vốn sinh mã ở lần cài đầu.
func (c Config) MissingInstall(needID bool) error {
	var errs []error
	missing := func(cond bool, key, env, hint string) {
		if cond {
			errs = append(errs, fmt.Errorf("%s (%s) is not set: %s", key, env, hint))
		}
	}
	in := c.Install
	missing(needID && in.ID == "", "install.id", "SIEM_INSTALL_ID", "copy the id printed by siemctl migrate up")
	missing(in.Profile == "", "install.profile", "SIEM_INSTALL_PROFILE", "want single, lab or cluster")
	missing(in.DesignEPS == 0, "install.design_eps", "SIEM_INSTALL_DESIGN_EPS", "events per second the installation is sized for")
	missing(in.DesignLogBytes == 0, "install.design_log_bytes", "SIEM_INSTALL_DESIGN_LOG_BYTES", "average size of one log line in bytes")
	return errors.Join(errs...)
}

// Admin cấu hình cổng quản trị.
type Admin struct {
	// Addr là host:port của cổng quản trị, mặc định 127.0.0.1:9464 (plan.md mục 7);
	// trong Compose đặt ":9464". Cổng bận thì tiến trình không khởi động.
	Addr string `koanf:"addr"`
}

// Log cấu hình log.
type Log struct {
	// Level là debug, info, warn hoặc error (không phân biệt hoa thường); mặc định info.
	// Giá trị khác thì tiến trình không khởi động (mã 2). debug có thể ghi nhiều, chỉ bật
	// khi điều tra; không mức nào ghi nội dung log (T-17).
	Level string `koanf:"level"`
}

// Kafka cấu hình client Kafka.
type Kafka struct {
	// Brokers là danh sách host:port; trong biến môi trường ngăn bởi dấu phẩy, khoảng trắng
	// quanh mỗi phần tử bị bỏ. Không có mặc định. Phần tử rỗng là lỗi khởi động; trống cả
	// danh sách thì target cần Kafka báo lỗi ở New; sai địa chỉ thì target không sẵn sàng.
	Brokers []string `koanf:"brokers"`
	// TopicPrefix đứng trước tên mọi topic và nhóm đọc, để nhiều bản cài (hay nhiều bài thử)
	// dùng chung một cụm mà không thấy dữ liệu của nhau. Tối đa 64 ký tự [A-Za-z0-9._-]; mặc định
	// rỗng. Đổi trên bản đang chạy là chuyển sang topic khác, log cũ nằm lại ở topic cũ.
	TopicPrefix string `koanf:"topic_prefix"`
}

// Postgres cấu hình kết nối PostgreSQL.
type Postgres struct {
	// DSN là chuỗi kết nối dạng URL postgres://; kiểu Secret để tóm tắt cấu hình trong log
	// không lộ mật khẩu. Không có mặc định. Trống thì target cần PostgreSQL báo lỗi ở New;
	// sai thì pgdb.Open trả lỗi sau tối đa 5 s và target không khởi động.
	DSN logging.Secret `koanf:"dsn"`
}

// ClickHouse cấu hình nơi chứa kho sự kiện.
type ClickHouse struct {
	// Addr là danh sách host:port giao thức native; trong biến môi trường ngăn bởi dấu phẩy. Không
	// có mặc định. Phần tử rỗng là lỗi khởi động; trống cả danh sách thì target cần ClickHouse báo
	// lỗi ở New; sai địa chỉ thì target chạy nhưng không sẵn sàng và thử lại.
	Addr []string `koanf:"addr"`
	// HTTPURL là cổng HTTP của ClickHouse, http://host:port. Chỉ target jobs dùng, để lấy tệp Parquet cho bản lưu; bắt
	// buộc khi mục archive.* đã khai.
	HTTPURL string `koanf:"http_url"`
	// Database là database chứa bảng sự kiện, mặc định siem.
	Database string `koanf:"database"`
}

// Sink cấu hình target event-sink.
type Sink struct {
	// ClickHouseUser là tài khoản ghi, mặc định siem_writer: chỉ có quyền INSERT, và profile của nó
	// tắt async_insert. Tài khoản thiếu quyền thì target dừng ở INSERT đầu tiên.
	ClickHouseUser string `koanf:"clickhouse_user"`
	// ClickHousePassword không có mặc định; sai thì target dừng ở INSERT đầu tiên.
	ClickHousePassword logging.Secret `koanf:"clickhouse_password"`
}

// Ingest cấu hình cửa nhận, target ingest. Các tệp TLS chỉ bắt buộc khi chạy target
// đó: thiếu thì target báo lỗi ở New, tiến trình không khởi động.
type Ingest struct {
	// HTTPAddr là host:port của POST /ingest, mặc định 127.0.0.1:8444 (plan.md mục 7). Có TLSCert và
	// TLSKey thì cổng chạy TLS và nghe đâu cũng được; không có thì chỉ nhận localhost hay địa chỉ
	// loopback (T-21).
	HTTPAddr string `koanf:"http_addr"`
	// SyslogTLSAddr là host:port của listener syslog TLS, mặc định 127.0.0.1:6514 (plan.md mục 7);
	// trong Compose đặt ":6514". Cổng bận thì target không khởi động.
	SyslogTLSAddr string `koanf:"syslog_tls_addr"`
	// TLSCert, TLSKey là chứng chỉ và khoá PEM của gateway (make lab-certs: ingest.crt, ingest.key).
	TLSCert string `koanf:"tls_cert"`
	TLSKey  string `koanf:"tls_key"`
	// ClientCA là PEM của CA ingest ký chứng chỉ nguồn; chứng chỉ client không do CA này ký
	// bị từ chối ở bước bắt tay.
	ClientCA string `koanf:"client_ca"`
	// QueueBytes là trần hàng đợi chờ Kafka xác nhận của mỗi nguồn, byte; mặc định 8 MiB. Đầy thì
	// cửa nhận ngừng đọc socket của nguồn đó. Âm là lỗi.
	QueueBytes int64 `koanf:"queue_bytes"`
	// TotalQueueBytes là trần hàng đợi của cả tiến trình, byte; mặc định 64 MiB. Phải ít nhất gấp
	// đôi QueueBytes, để một nguồn đầy trần của nó vẫn còn chỗ cho nguồn khác (INV-10). Âm là lỗi.
	TotalQueueBytes int64 `koanf:"total_queue_bytes"`
	// GatewayID ghi vào gateway_id của mỗi bản ghi; trống thì dùng tên máy.
	GatewayID string `koanf:"gateway_id"`
	// SyslogTCPAddr là host:port của cửa syslog TCP thường, theo địa chỉ đã khai (LLD 10 mục 3.11); trống là tắt, mặc
	// định. Cửa này không mã hoá và danh tính là địa chỉ gửi, nên bật nó là ngoại lệ có khai của T-21. plan.md mục 7
	// dùng cổng 5514.
	SyslogTCPAddr string `koanf:"syslog_tcp_addr"`
	// SyslogUDPAddr là host:port của cửa syslog UDP, cùng danh tính yếu (LLD 10 mục 3.11); trống là tắt, mặc định. Cổng
	// dùng chung số được với cửa TCP thường. UDP chịu mất gói, và địa chỉ gửi chỉ đúng khi ingest nghe thẳng trên mạng
	// của máy chủ (mạng container ánh xạ cổng thì đổi địa chỉ gửi).
	SyslogUDPAddr string `koanf:"syslog_udp_addr"`
	// TrustedProxies là địa chỉ của từng máy cân bằng tải đứng trước ingest (T-30, LLD 15c mục 3.1); rỗng, mặc định, là
	// không tin ai. Chỉ máy trong danh sách được nói hộ địa chỉ người gửi: bằng X-Forwarded-For ở cửa HTTP, bằng header
	// PROXY ở hai cửa syslog. Khai địa chỉ của chính máy hay container HAProxy, đừng khai gateway của mạng Docker: kết
	// nối vào cổng đã publish có thể mang địa chỉ gateway, và khai nó là tin mọi máy bên ngoài.
	TrustedProxies []string `koanf:"trusted_proxies"`
}

// API cấu hình target api. PostgresDSN và install.key bắt buộc khi chạy target này: thiếu thì target báo lỗi ở New,
// tiến trình không khởi động.
type API struct {
	// ListenAddr là host:port của REST và trang web, mặc định 127.0.0.1:8086 (plan.md mục 7). Có TLSCert và
	// TLSKey thì cổng chạy TLS và nghe đâu cũng được; không có thì mật khẩu và khoá API đi ở dạng rõ, nên chỉ nhận
	// localhost hay địa chỉ loopback (T-21, T-25). Cổng bận thì target không khởi động.
	ListenAddr string `koanf:"listen_addr"`
	// TLSCert, TLSKey là chứng chỉ và khoá PEM của cổng này, cùng nghĩa với ingest.tls_cert, ingest.tls_key (LLD 10
	// mục 3.3); bản cài một máy dùng chung một cặp. Khai cả hai hoặc không khai gì. Khoá chỉ chủ sở hữu được đọc.
	TLSCert string `koanf:"tls_cert"`
	TLSKey  string `koanf:"tls_key"`
	// Token là token tĩnh đã bỏ (khoá API thay nó, LLD 08 mục 3.1). Trường còn lại để bản cài cũ còn khai nó vẫn lên
	// được bản mới, và api in một dòng nhắc gỡ.
	Token logging.Secret `koanf:"token"`
	// PostgresDSN là DSN của api, đăng nhập bằng role siem_api (ADR-0046). Bắt buộc khi chạy target
	// api; không rơi về postgres.dsn, vì đó là role siem_app (ADR-0016).
	PostgresDSN logging.Secret `koanf:"postgres_dsn"`
	// ClickHouseUser là tài khoản api đọc sự kiện khi chạy câu tìm, mặc định siem_search: chỉ SELECT trên events, có trần
	// thời gian, bộ nhớ và số câu đồng thời riêng (LLD 08 mục 3.2), để tìm kiếm nặng không làm luật đói (NFR-17).
	ClickHouseUser string `koanf:"clickhouse_user"`
	// ClickHousePassword không có mặc định. Trống thì target api không khởi động.
	ClickHousePassword logging.Secret `koanf:"clickhouse_password"`
	// TrustedProxies là địa chỉ của từng máy cân bằng tải đứng trước api, cùng nghĩa và cùng lời dặn với
	// ingest.trusted_proxies. Khai thiếu thì mọi người dùng mang chung địa chỉ của máy cân bằng tải, nên một người gõ sai
	// mật khẩu nhiều lần làm cả tổ chức phải chờ.
	TrustedProxies []string `koanf:"trusted_proxies"`
}

// OIDC cấu hình đăng nhập qua một nhà cung cấp danh tính (LLD 10 mục 3.5). Chỉ khai được bằng tệp: ai đổi được mục này
// thì tự cho mình làm quản trị (role_map), nên nó đi cùng quyền sửa tệp của máy, không đi qua web hay biến môi trường.
// siem-go và siemctl đọc cùng mục này.
type OIDC struct {
	// Issuer là địa chỉ của nhà cung cấp, đúng từng ký tự như nó tự xưng (kể cả dấu "/" cuối). Phải là https; http chỉ
	// nhận localhost hay địa chỉ loopback. Trống là tắt OIDC.
	Issuer string `koanf:"issuer"`
	// ClientID là mã của siem-go ở nhà cung cấp.
	ClientID string `koanf:"client_id"`
	// ClientSecretFile là tệp giữ client secret. Là tệp chứ không phải giá trị: tệp cấu hình hay được chép đi khắp nơi.
	ClientSecretFile string `koanf:"client_secret_file"`
	// RedirectURL là địa chỉ của /login/oidc/callback mà trình duyệt tới được, ví dụ https://may-siem:8086/login/oidc/callback.
	// Khai tay: suy từ header Host là để người gửi yêu cầu chọn chỗ mã đăng nhập được trả về.
	RedirectURL string `koanf:"redirect_url"`
	// Scopes là những gì xin ở nhà cung cấp; mặc định openid, profile, email, offline_access. Phải có openid. Nhà cung
	// cấp nào đòi scope riêng cho claim nhóm (Dex: groups) thì thêm ở đây.
	Scopes []string `koanf:"scopes"`
	// GroupsClaim là tên claim mang danh sách nhóm, mặc định groups.
	GroupsClaim string `koanf:"groups_claim"`
	// CAFile là tệp PEM của CA ký chứng chỉ nhà cung cấp, không bắt buộc. Đặt thì chỉ tin CA đó.
	CAFile string `koanf:"ca_file"`
	// RoleMap đổi nhóm ở nhà cung cấp thành vai trò. Dòng đầu tiên khớp thắng. Để trống thì nhà cung cấp không quyết
	// vai trò: chỉ người đã được nối sẵn mới vào được, với vai trò đang có.
	RoleMap []RoleRule `koanf:"role_map"`
}

// RoleRule là một dòng của oidc.role_map: ai thuộc nhóm Group thì mang vai trò Role.
type RoleRule struct {
	Group string `koanf:"group"`
	Role  string `koanf:"role"`
}

// Enabled cho biết bản cài này có đăng nhập qua OIDC không.
func (o OIDC) Enabled() bool { return o.Issuer != "" }

// CallbackPath là đường của trang web mà nhà cung cấp trả người dùng về; oidc.redirect_url phải kết thúc ở đúng đường
// này. Khai ở đây vì validate và web cùng dùng.
const CallbackPath = "/login/oidc/callback"

// validate kiểm dạng mục oidc. Khai dở (có client_id mà không có issuer) là lỗi: coi nó là "chưa bật" thì người vận
// hành tưởng đã có OIDC. Không câu lỗi nào chép lại cả URL: chỗ này hay bị dán nhầm URL có mật khẩu.
func (o OIDC) validate() []error {
	if !o.Enabled() {
		if o.ClientID != "" || o.ClientSecretFile != "" || o.RedirectURL != "" || o.CAFile != "" || len(o.RoleMap) > 0 {
			return []error{errors.New("oidc.issuer: not set, but other oidc.* keys are")}
		}
		return nil
	}
	var errs []error
	secureURL := func(key, value string) *url.URL {
		u, err := url.Parse(value)
		switch {
		case err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "":
			errs = append(errs, fmt.Errorf("%s: want a URL like https://host/path, without user, query or fragment", key))
		case u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())):
			// http qua mạng thì client secret, mã đăng nhập và token đi trên dây ở dạng rõ.
			errs = append(errs, fmt.Errorf("%s: want https; http is only accepted for localhost or a loopback address", key))
		default:
			return u
		}
		return nil
	}
	secureURL("oidc.issuer", o.Issuer)
	if u := secureURL("oidc.redirect_url", o.RedirectURL); u != nil && u.Path != CallbackPath {
		errs = append(errs, fmt.Errorf("oidc.redirect_url: the path must be %s", CallbackPath))
	}
	if o.ClientID == "" {
		errs = append(errs, errors.New("oidc.client_id: must be set together with oidc.issuer"))
	}
	if o.ClientSecretFile == "" {
		errs = append(errs, errors.New("oidc.client_secret_file: must be set together with oidc.issuer"))
	}
	if !slices.Contains(o.Scopes, "openid") {
		errs = append(errs, errors.New(`oidc.scopes: must contain "openid"`))
	}
	if o.GroupsClaim == "" {
		errs = append(errs, errors.New("oidc.groups_claim: must not be empty"))
	}
	for i, r := range o.RoleMap {
		if r.Group == "" || r.Role == "" {
			errs = append(errs, fmt.Errorf("oidc.role_map[%d]: want both group and role", i))
		}
	}
	return errs
}

// Jobs cấu hình target jobs.
type Jobs struct {
	// RulesDir là thư mục tệp luật làm hạt giống: siemctl migrate up chèn luật bảng chưa có (LLD 09 mục 3.1). jobs đọc
	// luật từ PostgreSQL, không đọc thư mục này. Mặc định content/rules, tính từ thư mục làm việc.
	RulesDir string `koanf:"rules_dir"`
	// ClickHouseUser là tài khoản luật đọc sự kiện, mặc định siem_reader: chỉ SELECT, có trần thời
	// gian và bộ nhớ cho mỗi câu.
	ClickHouseUser string `koanf:"clickhouse_user"`
	// ClickHousePassword không có mặc định; sai thì luật không chạy được và mốc đứng yên.
	ClickHousePassword logging.Secret `koanf:"clickhouse_password"`
	// LookupClickHouseUser là tài khoản đưa bảng tra vào ClickHouse, mặc định siem_lookup_writer: chỉ ghi lookup_rows và
	// tạo, xoá, đọc dictionary (ADR-0052).
	LookupClickHouseUser string `koanf:"lookup_clickhouse_user"`
	// LookupClickHousePassword và LookupSourcePassword không có mặc định; thiếu thì target jobs không khởi động.
	// LookupSourcePassword là mật khẩu của siem_lookup_source, ghi vào DDL của dictionary.
	LookupClickHousePassword logging.Secret `koanf:"lookup_clickhouse_password"`
	LookupSourcePassword     logging.Secret `koanf:"lookup_source_password"`
}

// Archive cấu hình bản lưu ngoài máy: một bucket S3 (LLD 05 mục 3.10). jobs xuất vào đó, siemctl kiểm nó.
// Để trống cả mục là không dùng; khai một trường thì phải khai hết, trừ CAFile, MaxBytes và Every. Bên dùng hỏi Enabled.
type Archive struct {
	// Endpoint là host hoặc host:port của S3, không có scheme: kết nối luôn là TLS.
	Endpoint string `koanf:"endpoint"`
	// Region là vùng mà nhà cung cấp đòi trong chữ ký, ví dụ eu-central-003.
	Region string `koanf:"region"`
	// Bucket phải giữ phiên bản và có khoá chống xoá từ 365 ngày; không thì không xuất gì (T-34).
	Bucket string `koanf:"bucket"`
	// AccessKey và SecretKey là khoá ghi, đọc và liệt kê, không có quyền xoá phiên bản hay gỡ khoá chống
	// xoá. SecretKey nên đi bằng SIEM_ARCHIVE_SECRET_KEY thay vì nằm trong tệp.
	AccessKey logging.Secret `koanf:"access_key"`
	SecretKey logging.Secret `koanf:"secret_key"`
	// Recipient là khoá công khai age (age1…) mà mọi tệp được mã hoá cho nó trước khi rời máy. Khoá đọc
	// không bao giờ nằm ở đây (ADR-0044).
	Recipient string `koanf:"recipient"`
	// CAFile là tệp PEM của CA ký chứng chỉ máy chủ, không bắt buộc. Đặt thì chỉ tin CA đó; dành cho lab, nơi
	// chứng chỉ do CA tự ký cấp.
	CAFile string `koanf:"ca_file"`
	// MaxBytes là trần của cả bucket, byte, tính mọi phiên bản và cả tệp gửi dở. Tệp kế tiếp sẽ quá trần thì jobs ngừng gửi và mở sự cố; nó không
	// xoá gì để lấy chỗ, vì tệp đã gửi bị khoá 365 ngày. 0, là mặc định, thì không có trần.
	MaxBytes int64 `koanf:"max_bytes"`
	// Every là khoảng cách giữa hai lượt xuất, 5 phút tới 12 giờ; 0, là mặc định, thì 30 phút. Mỗi lượt gửi ít nhất một tệp cho mỗi partition và đọc lại nó,
	// nên thưa hơn là ít lượt gọi kho hơn. Cái mất: máy hỏng thì mất nhiều log cuối hơn, đúng bằng khoảng này.
	Every time.Duration `koanf:"every"`
}

// Recovery cho siemctl biết PostgreSQL chạy ở container nào. pgBackRest nằm trong container đó, và siemctl gọi nó qua docker trên
// máy chủ (LLD 05 mục 3.14).
//
// AccessKey, SecretKey và Identity là thứ đọc được mọi bản lưu. Chúng nằm ở recovery.env của thư mục cài, chỉ siemctl trên máy chủ đọc, và không
// bao giờ vào container nào (ADR-0044): siem-go chỉ cần khoá công khai.
type Recovery struct {
	PostgresContainer string `koanf:"postgres_container"`
	// MaxBytes là chỗ dành cho kho của pgBackRest, byte, tính cả bản cũ mà bucket còn giữ. Chỉ để báo khi gần hết: ngừng gửi WAL thì WAL dồn lại trên ổ
	// đĩa của PostgreSQL, tệ hơn là quá trần. 0, là mặc định, thì không báo.
	MaxBytes int64 `koanf:"max_bytes"`
	// VerifyDays là số ngày gần nhất mà khôi phục thử đọc hết bản kê, tối đa 31; 0, là mặc định, thì 7. Ngoài chúng luôn có một ngày cũ lấy ngẫu nhiên.
	VerifyDays int `koanf:"verify_days"`
	// VerifyFiles là số tệp tối đa mà khôi phục thử tải về; 0, là mặc định, thì chỉ còn trần theo dung lượng.
	VerifyFiles int `koanf:"verify_files"`
	// AccessKey và SecretKey là khoá chỉ đọc vào cả hai bucket.
	AccessKey logging.Secret `koanf:"access_key"`
	SecretKey logging.Secret `koanf:"secret_key"`
	// Identity là khoá đọc của bản lưu sự kiện, AGE-SECRET-KEY-…, đi với archive.recipient.
	Identity logging.Secret `koanf:"identity"`
}

// validate kiểm các con số của recovery.*.
func (r Recovery) validate() []error {
	var errs []error
	if r.MaxBytes < 0 {
		errs = append(errs, fmt.Errorf("recovery.max_bytes: want 0 (no warning) or more, got %d", r.MaxBytes))
	}
	if r.VerifyDays < 0 || r.VerifyDays > 31 {
		errs = append(errs, fmt.Errorf("recovery.verify_days: want 1 to 31, or 0 for the default, got %d", r.VerifyDays))
	}
	if r.VerifyFiles < 0 {
		errs = append(errs, fmt.Errorf("recovery.verify_files: want 0 (no limit) or more, got %d", r.VerifyFiles))
	}
	return errs
}

// Enabled trả true khi mục archive.* đã khai đủ, false khi chưa khai gì. Khai dở thì trả lỗi nêu mọi khoá còn
// thiếu, và bên gọi phải dừng: coi khai dở là "chưa bật" thì người vận hành tưởng log đang được lưu ra ngoài.
//
// Load không gọi nó, vì khoá bí mật thường chỉ có mặt ở tiến trình cần tới: `siemctl health` đọc cùng tệp cấu
// hình mà không được đòi khoá của bản lưu.
func (a Archive) Enabled() (bool, error) {
	if a == (Archive{}) {
		return false, nil
	}
	var errs []error
	for _, f := range []struct {
		missing  bool
		key, env string
	}{
		{a.Endpoint == "", "archive.endpoint", "SIEM_ARCHIVE_ENDPOINT"},
		{a.Region == "", "archive.region", "SIEM_ARCHIVE_REGION"},
		{a.Bucket == "", "archive.bucket", "SIEM_ARCHIVE_BUCKET"},
		{a.AccessKey == "", "archive.access_key", "SIEM_ARCHIVE_ACCESS_KEY"},
		{a.SecretKey == "", "archive.secret_key", "SIEM_ARCHIVE_SECRET_KEY"},
		{a.Recipient == "", "archive.recipient", "SIEM_ARCHIVE_RECIPIENT"},
	} {
		if f.missing {
			errs = append(errs, fmt.Errorf("%s (%s) is not set, but other archive.* keys are", f.key, f.env))
		}
	}
	return len(errs) == 0, errors.Join(errs...)
}

// validate kiểm dạng các giá trị archive.* đã khai; thiếu hay không là việc của Enabled. Không câu lỗi nào chép
// lại giá trị: chỗ này hay bị dán nhầm cả URL có mật khẩu, hoặc khoá riêng thay cho khoá công khai.
func (a Archive) validate() []error {
	var errs []error
	if strings.ContainsAny(a.Endpoint, "/@?#") {
		errs = append(errs, errors.New("archive.endpoint: want host or host:port without a scheme or path, the connection always uses TLS"))
	}
	if a.MaxBytes < 0 {
		errs = append(errs, fmt.Errorf("archive.max_bytes: want 0 (no limit) or more, got %d", a.MaxBytes))
	}
	if a.Every != 0 && (a.Every < 5*time.Minute || a.Every > 12*time.Hour) {
		errs = append(errs, fmt.Errorf("archive.every: want 5m to 12h, got %s", a.Every))
	}
	switch {
	case strings.HasPrefix(a.Recipient, "AGE-SECRET-KEY-"):
		errs = append(errs, errors.New("archive.recipient: this is the private key, which must never be in the configuration; want the public key, starting with age1"))
	case a.Recipient != "" && !strings.HasPrefix(a.Recipient, "age1"):
		errs = append(errs, errors.New("archive.recipient: want an age public key, starting with age1"))
	}
	return errs
}

// Biến chỉ siemctl đọc: tài khoản quản trị các kho, mật khẩu cấp cho tài khoản dịch vụ, và tên người đang
// gõ lệnh. Tên khai ở đây, không ở siemctl, để siem-go chạy chung shell không coi chúng là biến gõ sai.
const (
	EnvClickHouseAdminUser     = "SIEM_CLICKHOUSE_ADMIN_USER"
	EnvClickHouseAdminPassword = "SIEM_CLICKHOUSE_ADMIN_PASSWORD" //nolint:gosec // G101: tên biến môi trường, không phải mật khẩu
	EnvPostgresAdminDSN        = "SIEM_POSTGRES_ADMIN_DSN"
	// EnvPasswordPrefix đứng trước tên tài khoản dịch vụ viết hoa: SIEM_PASSWORD_SIEM_WRITER.
	EnvPasswordPrefix = "SIEM_PASSWORD_"
	// EnvOperator là tên người đang gõ lệnh, để kiểm toán ghi đúng người khi siemctl chạy trong container, nơi
	// người dùng của hệ điều hành chỉ là "nonroot". deploy/single/compose.sh đặt nó.
	EnvOperator = "SIEM_OPERATOR"
	// EnvAPIURL và EnvAPIKey là địa chỉ và khoá mà `siemctl query` gọi REST. Khoá chỉ đọc từ môi trường, để không hiện
	// trong ps.
	EnvAPIURL = "SIEM_API_URL"
	EnvAPIKey = "SIEM_API_KEY" //nolint:gosec // G101: tên biến, không phải khoá
	// EnvAPICAFile là tệp PEM của CA mà `siemctl query` tin khi gọi REST qua https. Không phải khoá cấu hình: nó là
	// đường dẫn ở máy chạy lệnh, không phải ở máy chạy api.
	EnvAPICAFile = "SIEM_API_CA_FILE"
)

// UnknownEnv trả tên các biến SIEM_* trong env (dạng "KEY=value") mà không chương trình nào của
// siem-go đọc, xếp theo tên, mỗi tên một lần. Bên gọi log chúng ở mức WARN sau khi Load: gõ sai
// tên biến thì giá trị bị bỏ qua, mà không được thành lỗi vì Kubernetes tự đặt biến SIEM_* theo
// tên service. Chỉ trả tên, không bao giờ giá trị: biến gõ sai có thể đang mang mật khẩu.
func UnknownEnv(env []string) []string {
	// Biến có người đọc mà không phải khoá cấu hình: các biến của riêng siemctl, và thư mục tệp bí mật.
	elsewhere := []string{EnvClickHouseAdminUser, EnvClickHouseAdminPassword, EnvPostgresAdminDSN, EnvOperator, EnvSecretsDir, EnvAPIURL, EnvAPIKey, EnvAPICAFile}
	var unknown []string
	for _, kv := range env {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, "SIEM_") || strings.HasPrefix(name, EnvPasswordPrefix) {
			continue
		}
		if _, known := envKeys[name]; known || slices.Contains(elsewhere, name) {
			continue
		}
		unknown = append(unknown, name)
	}
	slices.Sort(unknown)
	return slices.Compact(unknown)
}

// envKeys ánh xạ biến môi trường sang khoá cấu hình. Bảng tường minh thay vì suy từ dấu "_",
// vì "shutdown_timeout" và "admin.addr" không phân biệt được bằng quy tắc thay ký tự.
var envKeys = map[string]string{ //nolint:gosec // G101: tên biến môi trường và khoá cấu hình, không phải bí mật
	"SIEM_INSTALL_ID":               "install.id",
	"SIEM_INSTALL_PROFILE":          "install.profile",
	"SIEM_INSTALL_DESIGN_EPS":       "install.design_eps",
	"SIEM_INSTALL_DESIGN_LOG_BYTES": "install.design_log_bytes",
	"SIEM_INSTALL_ACCEPT_IDS":       "install.accept_ids",

	"SIEM_INSTANCE":             "instance",
	"SIEM_ADMIN_ADDR":           "admin.addr",
	"SIEM_LOG_LEVEL":            "log.level",
	"SIEM_SHUTDOWN_TIMEOUT":     "shutdown_timeout",
	"SIEM_SHUTDOWN_DRAIN_DELAY": "shutdown_drain_delay",
	"SIEM_STATE_DIR":            "state_dir",
	"SIEM_KAFKA_BROKERS":        "kafka.brokers",
	"SIEM_POSTGRES_DSN":         "postgres.dsn",

	"SIEM_KAFKA_TOPIC_PREFIX": "kafka.topic_prefix",

	"SIEM_CLICKHOUSE_ADDR":     "clickhouse.addr",
	"SIEM_CLICKHOUSE_HTTP_URL": "clickhouse.http_url",
	"SIEM_CLICKHOUSE_DATABASE": "clickhouse.database",

	"SIEM_INGEST_HTTP_ADDR":         "ingest.http_addr",
	"SIEM_INGEST_SYSLOG_TLS_ADDR":   "ingest.syslog_tls_addr",
	"SIEM_INGEST_TLS_CERT":          "ingest.tls_cert",
	"SIEM_INGEST_TLS_KEY":           "ingest.tls_key",
	"SIEM_INGEST_CLIENT_CA":         "ingest.client_ca",
	"SIEM_INGEST_QUEUE_BYTES":       "ingest.queue_bytes",
	"SIEM_INGEST_TOTAL_QUEUE_BYTES": "ingest.total_queue_bytes",
	"SIEM_INGEST_GATEWAY_ID":        "ingest.gateway_id",
	"SIEM_INGEST_SYSLOG_TCP_ADDR":   "ingest.syslog_tcp_addr",
	"SIEM_INGEST_SYSLOG_UDP_ADDR":   "ingest.syslog_udp_addr",
	"SIEM_INGEST_TRUSTED_PROXIES":   "ingest.trusted_proxies",

	"SIEM_API_LISTEN_ADDR":     "api.listen_addr",
	"SIEM_API_TLS_CERT":        "api.tls_cert",
	"SIEM_API_TLS_KEY":         "api.tls_key",
	"SIEM_API_TOKEN":           "api.token",
	"SIEM_API_POSTGRES_DSN":    "api.postgres_dsn",
	"SIEM_API_TRUSTED_PROXIES": "api.trusted_proxies",

	"SIEM_API_CLICKHOUSE_USER":     "api.clickhouse_user",
	"SIEM_API_CLICKHOUSE_PASSWORD": "api.clickhouse_password",

	"SIEM_JOBS_RULES_DIR":           "jobs.rules_dir",
	"SIEM_JOBS_CLICKHOUSE_USER":     "jobs.clickhouse_user",
	"SIEM_JOBS_CLICKHOUSE_PASSWORD": "jobs.clickhouse_password",

	"SIEM_JOBS_LOOKUP_CLICKHOUSE_USER":     "jobs.lookup_clickhouse_user",
	"SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD": "jobs.lookup_clickhouse_password",
	"SIEM_JOBS_LOOKUP_SOURCE_PASSWORD":     "jobs.lookup_source_password",

	"SIEM_SINK_CLICKHOUSE_USER":     "sink.clickhouse_user",
	"SIEM_SINK_CLICKHOUSE_PASSWORD": "sink.clickhouse_password",

	"SIEM_INSTALL_KEY":  "install.key",
	"SIEM_EGRESS_ALLOW": "egress.allow",

	"SIEM_ENRICH_GEOIP_CITY_FILE": "enrich.geoip.city_file",
	"SIEM_ENRICH_GEOIP_ASN_FILE":  "enrich.geoip.asn_file",
	"SIEM_ENRICH_GEOIP_DOWNLOAD":  "enrich.geoip.download",
	"SIEM_ENRICH_GEOIP_URL":       "enrich.geoip.url",

	"SIEM_NOTIFY_HEARTBEAT_URL": "notify.heartbeat_url",

	"SIEM_PROBE_URL":     "probe.url",
	"SIEM_PROBE_CA_FILE": "probe.ca_file",
	"SIEM_PROBE_TOKEN":   "probe.token",

	"SIEM_ARCHIVE_ENDPOINT":   "archive.endpoint",
	"SIEM_ARCHIVE_REGION":     "archive.region",
	"SIEM_ARCHIVE_BUCKET":     "archive.bucket",
	"SIEM_ARCHIVE_ACCESS_KEY": "archive.access_key",
	"SIEM_ARCHIVE_SECRET_KEY": "archive.secret_key",
	"SIEM_ARCHIVE_RECIPIENT":  "archive.recipient",
	"SIEM_ARCHIVE_CA_FILE":    "archive.ca_file",
	"SIEM_ARCHIVE_MAX_BYTES":  "archive.max_bytes",
	"SIEM_ARCHIVE_EVERY":      "archive.every",

	"SIEM_RECOVERY_POSTGRES_CONTAINER": "recovery.postgres_container",
	"SIEM_RECOVERY_ACCESS_KEY":         "recovery.access_key",
	"SIEM_RECOVERY_SECRET_KEY":         "recovery.secret_key",
	"SIEM_RECOVERY_IDENTITY":           "recovery.identity",
	"SIEM_RECOVERY_MAX_BYTES":          "recovery.max_bytes",
	"SIEM_RECOVERY_VERIFY_DAYS":        "recovery.verify_days",
	"SIEM_RECOVERY_VERIFY_FILES":       "recovery.verify_files",
}

// listKeys là các khoá kiểu danh sách, trong biến môi trường ngăn bởi dấu phẩy. Giá trị nói biến đặt mà rỗng nghĩa là gì:
// true là danh sách rỗng ("không có ngoại lệ nào"), false là một phần tử rỗng, để validate báo lỗi.
var listKeys = map[string]bool{
	"kafka.brokers": false, "clickhouse.addr": false,
	"install.accept_ids": true, "egress.allow": true, "ingest.trusted_proxies": true, "api.trusted_proxies": true,
}

var defaults = map[string]any{
	"admin.addr":       "127.0.0.1:9464",
	"log.level":        "info",
	"shutdown_timeout": "30s",

	"ingest.http_addr":         "127.0.0.1:8444",
	"ingest.syslog_tls_addr":   "127.0.0.1:6514",
	"ingest.queue_bytes":       8 << 20,
	"ingest.total_queue_bytes": 64 << 20,

	"oidc.scopes":       []string{"openid", "profile", "email", "offline_access"},
	"oidc.groups_claim": "groups",

	"api.listen_addr":      "127.0.0.1:8086",
	"api.clickhouse_user":  "siem_search",
	"jobs.rules_dir":       "content/rules",
	"jobs.clickhouse_user": "siem_reader",

	"jobs.lookup_clickhouse_user": "siem_lookup_writer",

	"clickhouse.database":  "siem",
	"sink.clickhouse_user": "siem_writer",

	"enrich.geoip.url": "https://download.db-ip.com/free",
}

const (
	// balancedDrainDelay là shutdown_drain_delay mặc định của kiểu cài nhiều bản. HAProxy của bản cài hỏi /readyz mỗi 2 giây
	// và bỏ máy sau 3 lần hỏng, tức 4 tới 6 giây; thêm 2 giây dư (ADR-0029).
	balancedDrainDelay = 8 * time.Second
	// drainedStop là phần việc còn lại sau khoảng chờ: 18 giây cho cửa nhận và hàng đợi, 2 ghi nốt số đếm, 1 đóng pool, 1 dư.
	drainedStop = 22 * time.Second
)

// defaultDrainDelay trả shutdown_drain_delay khi người vận hành không khai. Kiểu một máy không có ai để chuyển việc sang, nên
// chờ chỉ làm mỗi lần khởi động lại lâu thêm.
func defaultDrainDelay(p install.Profile) time.Duration {
	if p == install.Lab || p == install.Cluster {
		return balancedDrainDelay
	}
	return 0
}

// topicPrefixRe là tiền tố hợp lệ: đúng bộ ký tự Kafka nhận trong tên topic, đủ ngắn để tên
// ghép xong còn xa trần 249 ký tự của Kafka.
var topicPrefixRe = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)

// instanceRe là tên tiến trình hợp lệ khi có đặt: bộ ký tự mà Kafka nhận cho group.instance.id.
var instanceRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Load đọc cấu hình từ mặc định, tệp YAML path (bỏ qua khi rỗng) và env dạng "KEY=value",
// rồi kiểm hợp lệ. siem-go và siemctl cùng gọi nó, một lần lúc khởi động, trước khi mở cổng hay
// kết nối nào. Khoá không trường nào nhận là lỗi. Lỗi liệt kê mọi khoá lạ và mọi trường sai một
// lần, để người vận hành sửa một lượt. Biến SIEM_* lạ thì không lỗi: xem UnknownEnv.
func Load(env []string, path string) (Config, error) {
	k := koanf.New(".")
	if err := k.Load(confmap.Provider(defaults, "."), nil); err != nil {
		return Config{}, fmt.Errorf("load defaults: %w", err)
	}
	if path != "" {
		if err := k.Load(file.Provider(path), yaml.Parser()); err != nil {
			return Config{}, fmt.Errorf("load config file %s: %w", path, err)
		}
	}
	fromEnv := map[string]any{}
	for _, kv := range env {
		name, value, ok := strings.Cut(kv, "=")
		key, known := envKeys[name]
		if !ok || !known {
			continue
		}
		fromEnv[key] = value
		if emptyOK, isList := listKeys[key]; isList {
			// koanf không tự tách chuỗi thành []string: không tách thì cả "a:9092,b:9092"
			// thành một địa chỉ.
			items := strings.Split(value, ",")
			for i := range items {
				items[i] = strings.TrimSpace(items[i])
			}
			if emptyOK && value == "" {
				items = nil
			}
			fromEnv[key] = items
		}
	}
	if err := k.Load(confmap.Provider(fromEnv, "."), nil); err != nil {
		return Config{}, fmt.Errorf("load environment: %w", err)
	}

	var c Config
	unknown, err := decode(k, &c)
	if err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	// Không đặt trong defaults: mặc định này theo kiểu cài, mà ở đó chưa biết kiểu cài là gì.
	if !k.Exists("shutdown_drain_delay") {
		c.ShutdownDrainDelay = defaultDrainDelay(c.Install.Profile)
	}
	return c, errors.Join(append(unknown, c.validate())...)
}

// decode đổ cấu hình đã gộp vào c, và trả một lỗi cho mỗi khoá không trường nào nhận, xếp theo tên.
// Hỏi chính bộ giải mã (Metadata.Unused) thay vì tự giữ một danh sách khoá hợp lệ: danh sách thứ
// hai sẽ lệch dần khỏi thẻ koanf của Config. Khoá lạ chỉ có thể đến từ tệp, vì mặc định và
// envKeys đều trỏ vào trường có thật.
//
// Thay DecoderConfig của koanf thì mất hai hook riêng của nó: hậu tố ngày trong thời lượng ("1d",
// nay báo lỗi thay vì hiểu là 24 giờ) và UnmarshalText (không trường nào của Config cần).
func decode(k *koanf.Koanf, c *Config) (unknown []error, err error) {
	var meta mapstructure.Metadata
	err = k.UnmarshalWithConf("", c, koanf.UnmarshalConf{Tag: "koanf", DecoderConfig: &mapstructure.DecoderConfig{
		DecodeHook:       mapstructure.StringToTimeDurationHookFunc(),
		WeaklyTypedInput: true, // biến môi trường luôn là chuỗi, trường có thể là số
		Metadata:         &meta,
	}})
	if err != nil {
		return nil, err
	}
	slices.Sort(meta.Unused) // thứ tự duyệt map của Go là ngẫu nhiên
	for _, key := range meta.Unused {
		unknown = append(unknown, fmt.Errorf("unknown config key %q", key))
	}
	return unknown, nil
}

// LogLevel trả mức slog của Log.Level; chỉ gọi sau khi Load đã kiểm hợp lệ.
func (c Config) LogLevel() slog.Level {
	var l slog.Level
	_ = l.UnmarshalText([]byte(c.Log.Level)) // đã kiểm ở validate
	return l
}

// loopback báo địa chỉ nghe host chỉ tới được từ chính máy này. Tên khác "localhost" bị từ chối
// chứ không phân giải: DNS đổi được sau khi ta đã kiểm. host rỗng là mọi địa chỉ.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validate kiểm các trường đã nạp; Load gọi nó trước khi cổng nào được mở. Gom mọi lỗi bằng
// errors.Join để người vận hành sửa một lượt. Trường chỉ một target cần thì target tự kiểm ở New.
func (c Config) validate() error {
	errs := slices.Concat(c.Install.validate(), c.Archive.validate(), c.Recovery.validate(), c.OIDC.validate(), c.Enrich.GeoIP.validate(), c.publicSecrets())
	if _, err := egress.ParseAllow(c.Egress.Allow); err != nil {
		errs = append(errs, fmt.Errorf("egress.allow: %w", err))
	}
	if _, err := clientaddr.ParseProxies(c.Ingest.TrustedProxies); err != nil {
		errs = append(errs, fmt.Errorf("ingest.trusted_proxies: %w", err))
	}
	if _, err := clientaddr.ParseProxies(c.API.TrustedProxies); err != nil {
		errs = append(errs, fmt.Errorf("api.trusted_proxies: %w", err))
	}
	if c.Probe.Token != "" && c.Probe.URL == "" {
		errs = append(errs, errors.New("probe.url (SIEM_PROBE_URL): must be set together with probe.token"))
	}
	var l slog.Level
	if err := l.UnmarshalText([]byte(c.Log.Level)); err != nil {
		errs = append(errs, fmt.Errorf("log.level %q: want debug, info, warn or error", c.Log.Level))
	}
	if c.Instance != "" && !instanceRe.MatchString(c.Instance) {
		errs = append(errs, fmt.Errorf("instance %q: want 1 to 64 characters of A-Z a-z 0-9 . _ -", c.Instance))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, fmt.Errorf("shutdown_timeout %s: must be positive", c.ShutdownTimeout))
	}
	switch delay := c.ShutdownDrainDelay; {
	case delay < 0:
		errs = append(errs, fmt.Errorf("shutdown_drain_delay %s: must not be negative", delay))
	case delay > 0 && c.ShutdownTimeout > 0 && c.ShutdownTimeout-delay < drainedStop: // trừ thay vì cộng để không tràn số
		// Nhận lúc khởi động một lỗi nêu cả hai khoá, thay vì một lần tắt bị cắt giữa chừng.
		errs = append(errs, fmt.Errorf("shutdown_timeout %s: must be at least %s longer than shutdown_drain_delay %s (default %s for the lab and cluster profiles), or the queue cannot be flushed in time",
			c.ShutdownTimeout, drainedStop, delay, balancedDrainDelay))
	}
	if _, _, err := net.SplitHostPort(c.Admin.Addr); err != nil {
		errs = append(errs, fmt.Errorf("admin.addr %q: want host:port", c.Admin.Addr))
	}
	if _, _, err := net.SplitHostPort(c.Ingest.SyslogTLSAddr); err != nil {
		errs = append(errs, fmt.Errorf("ingest.syslog_tls_addr %q: want host:port", c.Ingest.SyslogTLSAddr))
	}
	if a := c.Ingest.SyslogTCPAddr; a != "" {
		if _, _, err := net.SplitHostPort(a); err != nil {
			errs = append(errs, fmt.Errorf("ingest.syslog_tcp_addr %q: want host:port, or empty to keep the door closed", a))
		}
	}
	if a := c.Ingest.SyslogUDPAddr; a != "" {
		if _, _, err := net.SplitHostPort(a); err != nil {
			errs = append(errs, fmt.Errorf("ingest.syslog_udp_addr %q: want host:port, or empty to keep the door closed", a))
		}
	}
	// Chứng chỉ và khoá đi cùng nhau, cho cả hai cửa. Khai thiếu một nửa mà bỏ qua im lặng thì người
	// vận hành tưởng đang có TLS.
	cert, key := c.Ingest.TLSCert != "", c.Ingest.TLSKey != ""
	switch {
	case cert && !key:
		errs = append(errs, errors.New("ingest.tls_key: must be set together with ingest.tls_cert"))
	case key && !cert:
		errs = append(errs, errors.New("ingest.tls_cert: must be set together with ingest.tls_key"))
	case !cert && !key && c.Ingest.ClientCA != "":
		errs = append(errs, errors.New("ingest.client_ca: the syslog TLS door also needs ingest.tls_cert and ingest.tls_key"))
	}
	httpTLS := cert && key
	if host, _, err := net.SplitHostPort(c.Ingest.HTTPAddr); err != nil {
		errs = append(errs, fmt.Errorf("ingest.http_addr %q: want host:port", c.Ingest.HTTPAddr))
	} else if !httpTLS && !loopback(host) {
		// Không có TLS thì token đi trên dây ở dạng rõ, nên chỉ được nghe trên chính máy (T-21).
		errs = append(errs, fmt.Errorf("ingest.http_addr %q: without ingest.tls_cert and ingest.tls_key the HTTP door only listens on localhost or a loopback address", c.Ingest.HTTPAddr))
	}
	switch q, total := c.Ingest.QueueBytes, c.Ingest.TotalQueueBytes; {
	case q < 0:
		errs = append(errs, fmt.Errorf("ingest.queue_bytes %d: must not be negative", q))
	case total < 0:
		errs = append(errs, fmt.Errorf("ingest.total_queue_bytes %d: must not be negative", total))
	case q > 0 && total > 0 && total/2 < q: // chia thay vì nhân đôi để không tràn số
		errs = append(errs, fmt.Errorf("ingest.total_queue_bytes %d: must be at least twice ingest.queue_bytes %d, or one source can fill it", total, q))
	}
	apiCert, apiKey := c.API.TLSCert != "", c.API.TLSKey != ""
	switch {
	case apiCert && !apiKey:
		errs = append(errs, errors.New("api.tls_key: must be set together with api.tls_cert"))
	case apiKey && !apiCert:
		errs = append(errs, errors.New("api.tls_cert: must be set together with api.tls_key"))
	}
	if host, _, err := net.SplitHostPort(c.API.ListenAddr); err != nil {
		errs = append(errs, fmt.Errorf("api.listen_addr %q: want host:port", c.API.ListenAddr))
	} else if (!apiCert || !apiKey) && !loopback(host) {
		// Không có TLS thì mật khẩu, cookie phiên và khoá API đi trên dây ở dạng rõ, nên chỉ được nghe trên chính
		// máy (T-21).
		errs = append(errs, fmt.Errorf("api.listen_addr %q: without api.tls_cert and api.tls_key the API only listens on localhost or a loopback address", c.API.ListenAddr))
	}
	if !topicPrefixRe.MatchString(c.Kafka.TopicPrefix) {
		errs = append(errs, fmt.Errorf("kafka.topic_prefix %q: want at most 64 characters of A-Z a-z 0-9 . _ -", c.Kafka.TopicPrefix))
	}
	if slices.Contains(c.Kafka.Brokers, "") {
		errs = append(errs, errors.New("kafka.brokers: empty entry"))
	}
	if slices.Contains(c.ClickHouse.Addr, "") {
		errs = append(errs, errors.New("clickhouse.addr: empty entry"))
	}
	if c.ClickHouse.Database == "" {
		errs = append(errs, errors.New("clickhouse.database: must not be empty"))
	}
	if c.API.ClickHouseUser == "" {
		// Cùng lý do với jobs.clickhouse_user: câu tìm chạy bằng tài khoản default là chạy không trần nào.
		errs = append(errs, errors.New("api.clickhouse_user: must not be empty"))
	}
	if c.Sink.ClickHouseUser == "" {
		// Rỗng thì ClickHouse dùng tài khoản default: không có profile của siem_writer, và lộ ra
		// thành lỗi quyền khó đọc.
		errs = append(errs, errors.New("sink.clickhouse_user: must not be empty"))
	}
	if c.Jobs.ClickHouseUser == "" {
		// Cùng lý do: luật đọc bằng tài khoản default là đọc không trần nào.
		errs = append(errs, errors.New("jobs.clickhouse_user: must not be empty"))
	}
	if c.Jobs.LookupClickHouseUser == "" {
		errs = append(errs, errors.New("jobs.lookup_clickhouse_user: must not be empty"))
	}
	return errors.Join(errs...)
}

// validate kiểm dạng các giá trị install.* đã khai; thiếu hay không là việc của MissingInstall.
func (i Install) validate() []error {
	var errs []error
	if i.ID != "" {
		if id, err := uuid.Parse(i.ID); err != nil || id == uuid.Nil {
			errs = append(errs, fmt.Errorf("install.id %q: want a non-zero UUID", i.ID))
		}
	}
	if i.Profile != "" && !i.Profile.Valid() {
		errs = append(errs, fmt.Errorf("install.profile %q: want single, lab or cluster", i.Profile))
	}
	if i.DesignEPS < 0 {
		errs = append(errs, fmt.Errorf("install.design_eps %d: want at least 1", i.DesignEPS))
	}
	if i.DesignLogBytes < 0 {
		errs = append(errs, fmt.Errorf("install.design_log_bytes %d: want at least 1", i.DesignLogBytes))
	}
	for _, s := range i.AcceptIDs {
		if _, err := uuid.Parse(s); err != nil {
			errs = append(errs, fmt.Errorf("install.accept_ids %q: want a UUID", s))
		}
	}
	if i.Key != "" {
		if _, err := secretbox.ParseKey(i.Key); err != nil {
			errs = append(errs, fmt.Errorf("install.key (SIEM_INSTALL_KEY): %w", err))
		}
	}
	return errs
}
