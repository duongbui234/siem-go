# Image của siem-go: hai binary tĩnh, thư mục luật, chứng chỉ gốc, không gì khác (LLD 05 mục 3.8).
# Dựng: make image. Không shell, không trình quản lý gói, nên không có gì để quét hay lợi dụng ngoài mã
# Go; bù lại, muốn nhìn vào bên trong thì dùng `docker cp`, không `docker exec` được.
#
# Phiên bản Go phải bằng dòng toolchain của go.mod (scripts/toolchain-check.sh canh). Ghim digest như mọi
# image khác của repo (T-10).
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

# CGO_ENABLED=0: binary không cần libc, thứ mà scratch không có. GOTOOLCHAIN=local: không tự tải toolchain
# khác bản đã ghim.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src

# Tải thư viện ở một lớp riêng: sửa mã thì không phải tải lại.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# VERSION là `git describe` của cây đang build. Đi bằng -ldflags vì .git không vào đây (.dockerignore), nên
# Go không tự ghi mã commit được. Không cắt thông tin gỡ lỗi (-s -w): chỉ bớt được 10 MB mỗi binary, mà mất
# thứ trình gỡ lỗi cần khi phải mổ một lần sập.
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags "-X github.com/duongbui234/siem-go/internal/platform/buildinfo.linked=${VERSION}" \
      -o /out/ ./cmd/siem-go ./cmd/siemctl ./cmd/loggen

# Volume trống lấy chủ và quyền từ thư mục có sẵn trong image, nên thư mục này phải thuộc 65532 từ đây:
# scratch không có chown.
RUN install -d -m 0700 -o 65532 -g 65532 /out/state

# Image riêng cho bộ sinh log giả của bản cài hằng ngày (docker build --target loggen). Nó không nằm trong
# image của siem-go: một thứ sinh ra kịch bản tấn công không có việc gì trong bản cài thật.
FROM scratch AS loggen
ARG VERSION=dev
LABEL org.opencontainers.image.title="siem-go-loggen" org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /out/loggen /
USER 65532:65532
ENTRYPOINT ["/loggen"]

FROM scratch
ARG VERSION=dev
LABEL org.opencontainers.image.title="siem-go" org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT"

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/siem-go /out/siemctl /
COPY --from=build --chown=65532:65532 /out/state /var/lib/siem-go
# Hạt giống của bảng luật: siemctl migrate up đọc jobs.rules_dir, mặc định content/rules tính từ thư mục làm việc.
COPY content/rules /content/rules

# Số chứ không phải tên: scratch không có /etc/passwd.
USER 65532:65532
WORKDIR /
ENTRYPOINT ["/siem-go"]
