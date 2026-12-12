# Makefile gom các lệnh hay dùng. Gõ `make` (không tham số) để xem danh sách.
# Tương đương phần "scripts" trong package.json.

.DEFAULT_GOAL := help
GO ?= go
# gofmt của đúng toolchain mà go.mod chọn (GOTOOLCHAIN có thể tải bản mới hơn bản trên PATH),
# để định dạng ở máy dev và ở CI không lệch nhau.
GOFMT = $(shell $(GO) env GOROOT)/bin/gofmt

.PHONY: help
help: ## Liệt kê các lệnh
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Biên dịch mọi chương trình trong cmd/ vào bin/
	$(GO) build -o bin/ ./cmd/...

.PHONY: test
test: ## Chạy unit test kèm race detector
	$(GO) test -race -count=1 ./...

.PHONY: cover
cover: ## Đo độ phủ test, mở báo cáo HTML
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -html=coverage.out

.PHONY: bench
bench: ## Chạy benchmark
	$(GO) test -run '^$$' -bench . -benchmem ./...

.PHONY: vet
vet: ## Phân tích tĩnh bằng go vet
	$(GO) vet ./...

.PHONY: fmt
fmt: ## Định dạng code (gofmt)
	$(GOFMT) -w .

.PHONY: check
check: ## fmt + vet + test: chạy trước mỗi commit
	@test -z "$$($(GOFMT) -l .)" || (echo "Chưa gofmt:"; $(GOFMT) -l .; exit 1)
	$(GO) vet ./...
	$(GO) test -race -count=1 ./...

.PHONY: loggen
loggen: ## Sinh log mẫu 10 giây ra màn hình
	$(GO) run ./cmd/loggen -rate 20 -duration 10s -scenario-every 3s

.PHONY: clean
clean: ## Xoá file build
	rm -rf bin/ coverage.out
