# PostgreSQL của kiểu một máy: đúng image của lab, thêm pgBackRest để sao lưu ra ngoài máy (LLD 05 mục 3.14).
# pgBackRest phải nằm cùng chỗ với PostgreSQL: archive_command chạy trong tiến trình của nó, và bản sao lưu đọc
# thẳng thư mục dữ liệu.
#
#   make image-postgres
#
# Bí mật không nằm trong image: bucket, khoá và khoá mã hoá đi vào /etc/pgbackrest/conf.d/secret.conf lúc chạy
# (deploy/single/compose.yaml).
FROM postgres:18.7-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58
# ~2.60: Alpine bỏ bản vá cũ khỏi kho khi có bản mới, nên ghim đúng tới bản vá thì vài tuần sau không dựng lại được.
RUN apk add --no-cache 'pgbackrest~2.60' \
  && install -d -o postgres -g postgres -m 0750 /etc/pgbackrest/conf.d /tmp/pgbackrest
COPY pgbackrest.conf /etc/pgbackrest/pgbackrest.conf
