# Container giữ không gian mạng của một "máy" trong lab nhiều bản (LLD 15 mục 3.1, 3.6). Chỉ cần sh và arp của busybox.
# Ticket 05 cài keepalived vào đây, nên tên image đã là siem-go-lab-keepalived. Nền ghim digest (T-10).
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY entry.sh /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/entry.sh"]
