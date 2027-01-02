# Makefile gom các lệnh hay dùng. Gõ `make` (không tham số) để xem danh sách.
# Tương đương phần "scripts" trong package.json.

.DEFAULT_GOAL := help
GO ?= go
# gofmt của đúng toolchain mà go.mod chọn (GOTOOLCHAIN có thể tải bản mới hơn bản trên PATH),
# để định dạng ở máy dev và ở CI không lệch nhau.
GOFMT = $(shell $(GO) env GOROOT)/bin/gofmt
# Công cụ Go ghim trong tools/go.mod (quy-tac-code.md mục 1).
GOTOOL = $(GO) tool -modfile=tools/go.mod

# Công cụ không build chung được trong tools/ chạy bằng image ghim digest; tag chỉ để đọc.
GITLEAKS_IMAGE     ?= ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
ZIZMOR_IMAGE       ?= ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516
MARKDOWNLINT_IMAGE ?= davidanson/markdownlint-cli2:v0.24.2@sha256:c768e94d8bb161c449bde28f60656929ca1f02c3010a405f65c9cac71563a889
MERMAID_IMAGE      ?= minlag/mermaid-cli:12.0.0@sha256:18938e53497376d524e04b1fc0bf7b6d61a491ce9ff7032bb2855d57155acb10

.PHONY: help
help: ## Liệt kê các lệnh
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Biên dịch mọi chương trình trong cmd/ vào bin/
	$(GO) build -o bin/ ./cmd/...

.PHONY: test
test: ## Chạy unit test kèm race detector
	$(GO) test -race -count=1 ./...

# TEST_P là số gói test tích hợp chạy cùng lúc, và số bài song song trong gói e2e; đổi bằng
# `make test-integration TEST_P=8`.
TEST_P ?= 4

.PHONY: test-integration
test-integration: ## Test integration trên lab đang chạy (cần `make lab-up`)
	@# e2e chạy sau cùng, một mình: vài bài của nó đo giờ, và gói khác tranh CPU thì chúng đỏ trên runner 4 nhân.
	@# -p $(TEST_P): trên máy 20 luồng, mặc định là 20 gói cùng lúc. Máy lag cho mọi việc khác, và các bài xếp hàng
	@# chờ khoá role PostgreSQL (testkit) quá 3 phút rồi đỏ dù mã đúng. Runner CI 4 nhân vốn đã là 4.
	@# -parallel $(TEST_P) cho e2e: mỗi bài giết tiến trình dựng vài tiến trình siem-go. 20 bài cùng lúc thành khoảng 70
	@# tiến trình và gần 300 kết nối, hết max_connections của PostgreSQL lab (đo 31/12/2026); 4 bài thì đỉnh 76.
	@# -timeout 15m cho e2e: chạy 4 bài một lúc mất khoảng 500 giây, cả ở CI, quá sát hạn 10 phút.
	$(GO) test -race -count=1 -tags integration -timeout 10m -p $(TEST_P) $(filter-out %/internal/e2e,$(shell $(GO) list -tags integration ./...))
	$(GO) test -race -count=1 -tags integration -timeout 15m -parallel $(TEST_P) ./internal/e2e

.PHONY: cover
cover: ## Đo độ phủ test, mở báo cáo HTML
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -html=coverage.out

.PHONY: bench
bench: ## Chạy benchmark
	$(GO) test -run '^$$' -bench . -benchmem ./...

# NFR-21 (LLD 08 mục 8). Cần lab đang chạy và dữ liệu của scripts/bench-search-data.sh load (86,4 triệu dòng, khoảng
# 10 GiB). Bài tự dựng siem-go và loggen trỏ vào siem_bench, đặt trần của tài khoản tìm như kiểu một máy, rồi trả lại.
# Báo cáo ở tmp/bench-search.md (SIEM_BENCH_REPORT đổi chỗ); SIEM_BENCH_RUNS và SIEM_BENCH_EPS để thử nhanh. Không chạy
# cùng lúc với test integration: trần tài khoản ClickHouse dùng chung cả lab.
.PHONY: bench-search
bench-search: build lab-certs ## Đo NFR-21 trên 86,4 triệu sự kiện của siem_bench (cần lab); khoảng 30 phút
	$(GO) test -count=1 -tags benchsearch -timeout 90m -v -run '^TestBenchSearch$$' ./test/benchsearch/

# Đo G3B-12 (thời gian mở một trang dashboard): tạo database riêng trên ClickHouse của lab, sinh SIEM_BENCH_ROWS sự kiện
# (mặc định 10 triệu) trong 24 giờ qua, mở một trang tám ô ba lần rồi xoá database. In số ra log, không có ngưỡng đạt.
.PHONY: bench-dashboard
bench-dashboard: ## Đo thời gian mở trang dashboard trên dữ liệu sinh (cần lab)
	$(GO) test -count=1 -tags benchdashboard -timeout 60m -v -run '^TestBenchDashboard$$' ./test/benchdashboard/

.PHONY: vet
vet: ## Phân tích tĩnh bằng go vet
	$(GO) vet ./...

.PHONY: fmt
fmt: ## Định dạng code (gofmt)
	$(GOFMT) -w .

.PHONY: fmt-check
fmt-check: ## Báo tệp chưa gofmt
	@test -z "$$($(GOFMT) -l .)" || (echo "Chưa gofmt:"; $(GOFMT) -l .; exit 1)

.PHONY: lint
lint: lint-go lint-md lint-actions ## Mọi linter: Go, Markdown, workflow

.PHONY: lint-go
lint-go: ## golangci-lint theo .golangci.yml (F-01, F-02)
	$(GOTOOL) golangci-lint run ./...
	scripts/lint-proof.sh $(GOTOOL) golangci-lint

.PHONY: lint-md
lint-md: ## markdownlint theo .markdownlint-cli2.yaml (chỉ luật cấu trúc)
	docker run --rm -v "$(CURDIR):/workdir:ro" -w /workdir $(MARKDOWNLINT_IMAGE)

.PHONY: lint-actions
lint-actions: ## actionlint và zizmor cho .github/workflows (T-10)
	$(GOTOOL) actionlint
	docker run --rm -v "$(CURDIR):/repo:ro" $(ZIZMOR_IMAGE) --offline /repo

.PHONY: vuln
vuln: ## govulncheck: phụ thuộc có lỗ hổng đã biết (F-09)
	$(GOTOOL) govulncheck ./...

# Lịch sử: mọi ref trừ refs/t3/*, nơi T3 Code giữ ảnh chụp cây làm việc của máy này. Ảnh đó không
# bao giờ được push, và cây làm việc hiện tại đã quét ở bước trên.
#
# Ở git worktree, .git chỉ là một tệp trỏ sang kho git chung. Không gắn kho đó vào container, đúng đường dẫn cũ, thì
# gitleaks quét 0 commit mà vẫn báo xanh.
GIT_COMMON_DIR = $(shell git rev-parse --path-format=absolute --git-common-dir)

.PHONY: secrets
secrets: ## gitleaks: cây làm việc và toàn bộ lịch sử git (T-11)
	docker run --rm -v "$(CURDIR):/repo:ro" $(GITLEAKS_IMAGE) dir /repo --config /repo/.gitleaks.toml --redact --no-banner
	docker run --rm -v "$(CURDIR):/repo:ro" -v "$(GIT_COMMON_DIR):$(GIT_COMMON_DIR):ro" $(GITLEAKS_IMAGE) git /repo --config /repo/.gitleaks.toml --redact --no-banner --log-opts="--full-history --exclude=refs/t3/* --all"

.PHONY: docs-check
docs-check: ## Mọi sơ đồ Mermaid dựng được; bảng target và gói khớp mã (F-10)
	scripts/mermaid-check.sh $(MERMAID_IMAGE)
	scripts/kien-truc-check.sh

.PHONY: rules-check
rules-check: ## Mẫu của luật đi kèm qua parser thật, phá parser (F-21), rồi ba số của từng luật trên log giả của loggen
	$(GO) run ./cmd/siemctl rule test content/rules
	$(GO) test -count=1 -run '^TestRules_' ./internal/rulesample/
	$(GO) test -count=1 -v -run '^TestScenarios_Report$$' ./internal/rulesample/

# Kho luật Sigma đi kèm (LLD 13 mục 3.4). content-report đo việc dịch cả kho đã ghim; sigma-verify tải bộ mẫu thật của
# SigmaHQ (cần mạng, không chép vào repo) và đòi content/sigma/verified.yaml đúng; sigma-pin dựng lại rules.zip.
.PHONY: content-report
content-report: ## Dịch cả kho Sigma đã ghim: dịch được N trên M và từng lý do
	$(GO) run ./cmd/siemctl content report

.PHONY: sigma-verify
sigma-verify: ## Luật đã dịch chạy trên mẫu thật của SigmaHQ, so với content/sigma/verified.yaml (tải 13 MB)
	scripts/sigma-verify.sh

.PHONY: sigma-verify-update
sigma-verify-update: ## Như sigma-verify nhưng viết lại content/sigma/verified.yaml
	scripts/sigma-verify.sh -update

.PHONY: sigma-pin
sigma-pin: ## Dựng lại content/sigma/rules.zip từ bản SigmaHQ ghim trong pin.yaml (cần mạng)
	scripts/sigma-pin.sh

.PHONY: attack-trim
attack-trim: ## Dựng lại bảng ATT&CK rút gọn từ bản ghim trong scripts/attack-trim.sh (cần mạng)
	scripts/attack-trim.sh

.PHONY: toolchain-check
toolchain-check: ## Phiên bản Go đi cùng nhau và còn được hỗ trợ
	scripts/toolchain-check.sh

.PHONY: proto
proto: ## buf lint, buf breaking với main, gen/ khớp api/proto (F-08)
	scripts/proto-check.sh

.PHONY: proto-gen
proto-gen: ## Sinh lại mã Go từ api/proto vào gen/ (commit gen/ cùng .proto)
	$(GOTOOL) buf generate

# Các bước của check độc lập với nhau (không bước nào ghi vào cây mã) nên chạy song song. -k: một
# bước hỏng vẫn chạy hết các bước kia để thấy mọi lỗi trong một lượt, và lệnh vẫn thoát khác 0.
# --output-sync=target: đầu ra của mỗi bước in liền một khối khi bước đó xong.
CHECKS = fmt-check toolchain-check proto vet lint-go lint-md lint-actions vuln secrets docs-check single-config-check multi-config-check test
CHECK_JOBS ?= $(shell nproc 2>/dev/null || echo 4)

.PHONY: check
check: ## Đúng tập kiểm CI chạy; chạy trước mỗi commit
	@$(MAKE) --no-print-directory -k -j$(CHECK_JOBS) --output-sync=target $(CHECKS)

# Kiểu một máy (deploy/single, LLD 05 mục 3.8). SINGLE_DIR là thư mục cài do deploy/single/setup.sh sinh;
# không có mặc định, để không lệnh nào đụng nhầm bản cài khác: up.sh và compose.sh báo lỗi khi thiếu.
IMAGE ?= siem-go:local
SINGLE_DIR ?=

.PHONY: image
image: ## Dựng image siem-go từ Dockerfile, mang mã commit (tên: IMAGE=siem-go:local)
	docker build --build-arg VERSION="$$(git describe --tags --always --dirty)" -t $(IMAGE) .

# Bộ sinh log giả, chỉ cho bản thử (siemctl install -demo). Image riêng, không bao giờ nằm trong image của siem-go (T-88).
LOGGEN_IMAGE ?= siem-go-loggen:local

.PHONY: image-loggen
image-loggen: ## Dựng image loggen cho bản thử, mang mã commit (tên: LOGGEN_IMAGE=siem-go-loggen:local)
	docker build --target loggen --build-arg VERSION="$$(git describe --tags --always --dirty)" -t $(LOGGEN_IMAGE) .

# Cho lab, bài thử và kiểu một máy dựng tay. Bản cài hằng ngày đặt tên theo nội dung thư mục (scripts/single-upgrade.sh), để lên bản mới
# của siem-go không kéo theo một lần khởi động lại PostgreSQL.
.PHONY: image-postgres
image-postgres: ## Dựng image PostgreSQL có pgBackRest (LLD 05 mục 3.14)
	docker build -t siem-go-postgres:local deploy/postgres

.PHONY: image-vuln
image-vuln: image ## govulncheck trên hai binary nằm trong image (F-09, T-10)
	scripts/image-vuln.sh $(IMAGE) $(GOTOOL) govulncheck

.PHONY: single-up
single-up: image image-postgres ## Kiểu một máy: dựng image, áp lược đồ, chạy: make single-up SINGLE_DIR=/duong/dan/cai
	deploy/single/up.sh "$(SINGLE_DIR)"

.PHONY: single-down
single-down: ## Dừng kiểu một máy, giữ dữ liệu: make single-down SINGLE_DIR=/duong/dan/cai
	deploy/single/compose.sh "$(SINGLE_DIR)" down

# Bản cài hằng ngày trên chính máy này: journald thật qua Vector, một sự kiện giả mỗi giây (LLD 05 mục 3.8).
DAILY_DIR = $(or $(SINGLE_DIR),/etc/siem-go)

.PHONY: single-setup
single-setup: ## Sinh cấu hình bản cài hằng ngày vào /etc/siem-go (hay SINGLE_DIR=…), in lệnh sudo phải gõ
	deploy/single/setup.sh --hang-ngay "$(DAILY_DIR)"
	@printf '\nTiếp theo:\n  make single-upgrade%s\n  sudo systemctl enable --now %s/siem-go.service\n' \
		"$(if $(SINGLE_DIR), SINGLE_DIR=$(SINGLE_DIR))" "$(DAILY_DIR)"

.PHONY: single-upgrade
single-upgrade: ## Đưa bản cài hằng ngày lên đúng origin/main; migrate hỏng thì bản cũ vẫn chạy
	scripts/single-upgrade.sh "$(DAILY_DIR)"

.PHONY: single-daily-check
single-daily-check: ## Như single-check, thêm journald thật qua Vector, lên bản mới, migrate hỏng (khoảng 5 phút)
	scripts/single-daily-check.sh

.PHONY: vector-test
vector-test: ## Thử riêng phần Vector đổi journald thành dòng syslog; cần Docker
	scripts/vector-test.sh

.PHONY: single-config-check
single-config-check: ## Kiểm Compose, cổng, bước cài của kiểu một máy; không cần Docker daemon
	scripts/single-config-check.sh

.PHONY: alarm-drill
alarm-drill: ## Làm hỏng từng thứ trên lab cho tới khi mỗi báo động có một tin (20 tới 35 phút, cần make lab-up)
	scripts/alarm-drill.sh

.PHONY: single-check
single-check: ## Dựng kiểu một máy trong dự án riêng, gửi, tắt, dựng lại, sao lưu ra ngoài, khôi phục thử, rồi xoá (2 tới 4 phút)
	scripts/single-check.sh

LAB_COMPOSE = docker compose -f deploy/lab/compose.yaml

# Service cần dựng; bỏ trống là tất cả. CI chỉ dựng những hệ mà test integration và e2e cần. Phải gồm Kafka,
# ClickHouse, PostgreSQL và SeaweedFS, vì lab-up cài lên cả bốn.
LAB_SERVICES ?=

# lab-certs đứng trước: SeaweedFS cần chứng chỉ TLS mới bật được. Không gọi $(MAKE) trong đoạn lệnh này: dòng có
# $(MAKE) thì `make -n lab-up` vẫn chạy thật, tức là dựng lại lab trong lúc người gõ chỉ muốn xem trước.
.PHONY: lab-up
lab-up: ## Dựng lab (Kafka 3 broker, ClickHouse, PostgreSQL, SeaweedFS, Dex, Prometheus, Grafana), cài rồi kiểm
	@start=$$(date +%s); \
	scripts/lab-certs.sh --no-hint && \
	$(LAB_COMPOSE) up -d --wait --wait-timeout 300 $(LAB_SERVICES) && scripts/lab-s3.sh setup && \
	$(LAB_MIGRATE) && LAB_SERVICES="$(LAB_SERVICES)" scripts/lab-check.sh; rc=$$?; \
	echo "lab-up: $$(( $$(date +%s) - start )) giây"; exit $$rc

.PHONY: lab-check
lab-check: ## Kiểm lab đang chạy đúng thiết kế (cổng, phiên bản, cấu hình Kafka)
	scripts/lab-check.sh

.PHONY: lab-recreate-check
lab-recreate-check: ## Tạo lại ba broker Kafka, kiểm dữ liệu còn nguyên (lab đang chạy)
	scripts/lab-recreate-check.sh

.PHONY: kafka-snappy-check
kafka-snappy-check: ## Image Kafka đang ghim có chết vì snappy không; chạy trước khi đổi bản (ADR-0038)
	scripts/kafka-snappy-check.sh

.PHONY: lab-down
lab-down: ## Dừng lab và xoá volume dữ liệu của lab
	$(LAB_COMPOSE) down --volumes --remove-orphans

# Lab nhiều bản (LLD 15): 13 tiến trình siem-go sau một HAProxy, trong dự án Compose riêng, cạnh ba kho của lab. Chạy mã của
# cây đang đứng vì nó dựng image trước; đặt MULTI_IMAGE=<tên> để chạy một image có sẵn.
.PHONY: lab-multi-up
lab-multi-up: $(if $(MULTI_IMAGE),,image) ## Dựng lab nhiều bản cạnh lab đang chạy (cần `make lab-up`, 6 GB RAM trống)
	MULTI_IMAGE="$(or $(MULTI_IMAGE),$(IMAGE))" scripts/lab-multi.sh up

.PHONY: lab-multi-down
lab-multi-down: ## Xoá lab nhiều bản: container, mạng, topic, database của nó; lab thường còn nguyên
	scripts/lab-multi.sh down

.PHONY: multi-config-check
multi-config-check: ## Kiểm Compose, HAProxy và chứng chỉ của lab nhiều bản; không dựng gì, cần Docker
	scripts/multi-config-check.sh

# Các bài giết tiến trình, cắt Kafka, thu token trên lab nhiều bản đang chạy (tag multi). Bài nào cũng trả lab về đủ 13
# tiến trình. Lab chưa dựng thì in "KHÔNG CHẠY" và thoát lỗi, như `make e2e`. Chạy một bài: RUN=TestMulti_KillIngest.
RUN ?= ^Test(Multi|E2E)_

.PHONY: lab-multi-test
lab-multi-test: ## Bài thử trên lab nhiều bản (cần `make lab-multi-up`); khoảng 5 phút
	$(GO) test -race -count=1 -tags multi -timeout 20m -v -run '$(RUN)' ./test/multi/

# Lab dùng mật khẩu công khai (config/known-public-secrets.txt) cho mọi tài khoản dịch vụ. Địa chỉ,
# mã bản cài và tải thiết kế nằm ở deploy/lab/siem.yaml, tệp mà siem-go cũng đọc.
LAB_MIGRATE_ENV = \
	SIEM_CLICKHOUSE_ADDR=localhost:19001 \
	SIEM_CLICKHOUSE_ADMIN_USER=siem_lab SIEM_CLICKHOUSE_ADMIN_PASSWORD=lab-only-clickhouse \
	SIEM_POSTGRES_ADMIN_DSN='postgres://siem_lab:lab-only-postgres@localhost:5433/siem?sslmode=disable' \
	SIEM_PASSWORD_SIEM_WRITER=lab-only-clickhouse SIEM_PASSWORD_SIEM_READER=lab-only-clickhouse \
	SIEM_PASSWORD_SIEM_SEARCH=lab-only-clickhouse \
	SIEM_PASSWORD_SIEM_LOOKUP_SOURCE=lab-only-clickhouse SIEM_PASSWORD_SIEM_LOOKUP_WRITER=lab-only-clickhouse \
	SIEM_PASSWORD_SIEM_APP=lab-only-postgres SIEM_PASSWORD_SIEM_API=lab-only-postgres \
	SIEM_ARCHIVE_SECRET_KEY=lab-only-s3-jobs \
	SIEM_INSTALL_KEY=$(LAB_INSTALL_KEY)

# Khoá bản cài của lab, công khai có chủ ý (config/known-public-secrets.txt).
LAB_INSTALL_KEY = 1ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab0

LAB_MIGRATE = $(LAB_MIGRATE_ENV) $(GO) run ./cmd/siemctl migrate up -config deploy/lab/siem.yaml

.PHONY: migrate
migrate: ## Áp lược đồ ClickHouse, PostgreSQL và tạo topic Kafka lên lab (siemctl migrate up)
	$(LAB_MIGRATE)

# Mỗi biến của LAB_MIGRATE_ENV thành một dòng export có nháy đơn: DSN chứa "?" nên không để trần.
.PHONY: lab-env
lab-env: ## In biến môi trường lab cho siemctl; dùng: eval "$(make -s lab-env)"
	@for kv in $(LAB_MIGRATE_ENV); do echo "export $${kv%%=*}='$${kv#*=}'"; done

# Biến của `make run`. Mỗi biến chỉ là mặc định: đã export sẵn thì giá trị của shell thắng.
LAB_CONFIG ?= deploy/lab/siem.yaml
LAB_CERTS = deploy/lab/certs
LAB_RUN_ENV = \
	SIEM_SINK_CLICKHOUSE_PASSWORD="$${SIEM_SINK_CLICKHOUSE_PASSWORD:-lab-only-clickhouse}" \
	SIEM_JOBS_CLICKHOUSE_PASSWORD="$${SIEM_JOBS_CLICKHOUSE_PASSWORD:-lab-only-clickhouse}" \
	SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD="$${SIEM_JOBS_LOOKUP_CLICKHOUSE_PASSWORD:-lab-only-clickhouse}" \
	SIEM_JOBS_LOOKUP_SOURCE_PASSWORD="$${SIEM_JOBS_LOOKUP_SOURCE_PASSWORD:-lab-only-clickhouse}" \
	SIEM_API_CLICKHOUSE_PASSWORD="$${SIEM_API_CLICKHOUSE_PASSWORD:-lab-only-clickhouse}" \
	SIEM_POSTGRES_DSN="$${SIEM_POSTGRES_DSN:-postgres://siem_app:lab-only-postgres@localhost:5433/siem?sslmode=disable}" \
	SIEM_ARCHIVE_SECRET_KEY="$${SIEM_ARCHIVE_SECRET_KEY:-lab-only-s3-jobs}" \
	SIEM_INSTALL_KEY="$${SIEM_INSTALL_KEY:-$(LAB_INSTALL_KEY)}" \
	SIEM_API_POSTGRES_DSN="$${SIEM_API_POSTGRES_DSN:-postgres://siem_api:lab-only-postgres@localhost:5433/siem?sslmode=disable}" \
	SIEM_INGEST_TLS_CERT="$${SIEM_INGEST_TLS_CERT:-$(LAB_CERTS)/ingest.crt}" \
	SIEM_INGEST_TLS_KEY="$${SIEM_INGEST_TLS_KEY:-$(LAB_CERTS)/ingest.key}" \
	SIEM_INGEST_CLIENT_CA="$${SIEM_INGEST_CLIENT_CA:-$(LAB_CERTS)/ca.crt}"

.PHONY: run
run: build lab-certs ## Chạy siem-go -target=all với lab (cần `make lab-up` trước; HTTPS ở :8444); Ctrl-C để tắt
	$(LAB_RUN_ENV) bin/siem-go -target=all -config $(LAB_CONFIG)

# Bốn bài đi qua cửa người dùng gọi (tag e2e), trên lab đang chạy. Lab chưa dựng thì bài tự in
# "KHÔNG CHẠY" và thoát lỗi. E2E_DOWNTIME=10m dừng mỗi hệ 10 phút như lượt đêm (mặc định 1 phút).
.PHONY: e2e
e2e: ## Bốn bài qua HTTP và REST, bảng tra trên bản cài thật, dừng từng kho, bật lại ingest khi PostgreSQL chết, /metrics khi Kafka chết, và quét đầu ra tìm bí mật (cần `make lab-up`)
	$(GO) test -race -count=1 -tags integration,e2e -timeout 45m -run '^(TestE2E_(BruteForce|ClickHouseDown|PostgresDown|KafkaStartsLate|MetricsWhileKafkaDown|Lookup|RestartIngest)|TestOutputs_|TestScanner_)' ./internal/e2e/

# Bốn collector thật gửi qua đúng tệp mẫu ở deploy/collectors, Kafka của bản cài bị cắt 5 phút (bài thoát 8, ticket
# 59). Khoảng 8 phút, nên tách khỏi `make e2e` và có job CI riêng. E2E_COLLECTORS_DOWNTIME=30s cho vòng sửa mẫu.
.PHONY: collectors-test
collectors-test: ## Bốn collector thật, Kafka dừng 5 phút, không mất dòng nào (cần `make lab-up` và Docker)
	$(GO) test -race -count=1 -tags integration,e2e -timeout 30m -v -run '^TestE2E_Collectors' ./internal/e2e/

# Giết tiến trình ở POINTS điểm ngẫu nhiên, kịch bản theo SEED, bắt đầu từ điểm FROM (tag chaos). Hỏng
# thì bài in dòng chạy lại đúng điểm đó. Lượt đêm chạy 1.000 điểm chia 4 phần (.github/workflows/nightly.yml).
POINTS ?= 20
SEED ?= 1
FROM ?= 0

.PHONY: chaos
chaos: ## Giết tiến trình ở điểm ngẫu nhiên (cần `make lab-up`): make chaos POINTS=20 SEED=7
	CHAOS_POINTS=$(POINTS) CHAOS_SEED=$(SEED) CHAOS_FROM=$(FROM) $(GO) test -race -count=1 -tags integration,chaos -timeout 3h -v -run '^TestChaos_F15$$' ./internal/e2e/

# Sao lưu, phiếu và khôi phục trên container thật (tag recovery): mỗi bài một dự án Compose riêng với PostgreSQL và SeaweedFS của
# nó, nên không cần lab. RECOVERY_DOWNTIME=15m để kho đối tượng chết đúng 15 phút thay vì 20 giây.
.PHONY: recovery-test
recovery-test: image-postgres ## Sao lưu và khôi phục PostgreSQL trên container thật; khoảng 2 phút, không cần lab
	scripts/lab-certs.sh --no-hint
	$(GO) test -race -count=1 -tags recovery -timeout 40m ./internal/recovery/

# Cắt điện kiểu một máy trong máy ảo QEMU (tag powercut, LLD 05 mục 3.9). Cần /dev/kvm, 5 GB RAM trống cho mỗi máy
# ảo và 20 GB đĩa; lần đầu tải khoảng 1 GB vào ~/.cache/siem-go/powercut. Không chạy trong CI: bắt buộc trước mỗi tag.
ROUNDS ?= 20
VMS ?= 2

.PHONY: powercut
powercut: image image-postgres ## Cắt điện giữa lúc nhận log, so sổ với kho: make powercut ROUNDS=20 SEED=7 (VMS=2 máy ảo cùng lúc)
	POWERCUT_ROUNDS=$(ROUNDS) POWERCUT_SEED=$(SEED) POWERCUT_FROM=$(FROM) $(GO) test -race -count=1 -tags powercut -timeout 3h -v -parallel $(VMS) ./test/powercut/

.PHONY: migrate-check
migrate-check: ## Migration lên, chạy lại, xuống, lên trên database ngẫu nhiên của lab
	$(GO) test -race -count=1 -tags integration -run 'TestUp' ./internal/storage/chquery/chmigrate/ ./internal/platform/pgdb/pgmigrate/

.PHONY: lab-certs
lab-certs: ## Sinh CA lab và chứng chỉ mẫu cho mTLS vào deploy/lab/certs (gitignore)
	scripts/lab-certs.sh

.PHONY: loggen
loggen: ## Sinh log mẫu 10 giây ra màn hình
	$(GO) run ./cmd/loggen -rate 20 -duration 10s -scenario-every 3s

.PHONY: clean
clean: ## Xoá file build
	rm -rf bin/ coverage.out
