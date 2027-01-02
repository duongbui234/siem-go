# Lab

Lab dựng bằng `make lab-up` từ [compose.yaml](compose.yaml). Cổng và lý do lệch khỏi mặc định: `docs/plan.md` mục 7.

## Lab nhiều bản

`make lab-multi-up` dựng thêm 13 tiến trình siem-go trong container, sau một HAProxy, cạnh ba kho của lab: ba `ingest`, hai bản của mỗi loại kia. Nó là một bản cài khác, với database `siem_multi` và topic `multi.*`, nên `make run` vẫn chạy như thường. Thiết kế: [LLD 15](../../docs/thiet-ke/15-nhieu-ban-va-can-bang-tai.md).

```sh
make lab-up           # ba kho phải đang chạy
make lab-multi-up     # dựng image từ cây mã này; cần 6 GB RAM trống
make lab-multi-test   # các bài giết tiến trình, cắt Kafka, thu token; hơn hai phút

token=$(cat deploy/lab/certs-multi/bastion.token)
for i in 1 2 3; do echo '<86>1 2027-01-02T10:00:00Z web01 sshd 1 - - thử'; done |
  curl --cacert deploy/lab/certs-multi/ca.crt -H "Authorization: Bearer $token" --data-binary @- https://172.31.86.11:8444/ingest
for i in 1 2 3; do curl -s http://172.31.86.2$i:9464/metrics | grep siem_ingest_http_requests_total; done

make lab-multi-down   # xoá hết của lab này, lab thường còn nguyên
```

Các địa chỉ 172.31.86.x chỉ gọi được từ chính máy này. Web mở bằng tên, vì `api` từ chối địa chỉ .11: thêm `172.31.86.11 siem.multi.lab` vào `/etc/hosts`, tạo người dùng bằng `scripts/lab-multi.sh ctl user create <tên> -role admin -password-stdin` (mật khẩu đi qua stdin), rồi mở `https://siem.multi.lab:8086`.

`scripts/lab-multi.sh` không tham số thì in các lệnh con: thay một bản, cắt Kafka của một máy, chạy `siemctl`. Chạy `make lab-multi-down` **trước** `make lab-down`: Docker không xoá được mạng của lab khi còn container nối vào.

## Đồng hồ giả cho "lần đầu thấy"

Lệnh `lookup first_seen_*` và ba luật `ten-mien-moi`, `ip-dich-moi`, `dang-nhap-ip-moi` chỉ nói "mới" khi lịch sử đã đủ 14 ngày (ADR-0061). Lab mới dựng thì mọi giá trị là "chưa biết" suốt hai tuần. Muốn thử ngay, đặt thêm một dòng mốc nói lịch sử của một loại bắt đầu từ 15 ngày trước:

```sh
docker compose -f deploy/lab/compose.yaml exec -T clickhouse \
  sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD"' <<'SQL'
INSERT INTO siem.first_seen VALUES ('_since', 'dst_ip', now64(3) - INTERVAL 15 DAY, now64(3));
SQL
```

Đổi `dst_ip` thành `domain`, `file_hash` hay `user_ip` cho loại khác. Việc `first-seen` của `jobs` phải đang chạy và đã gom bù xong (có dòng `_since/_ready`). Sau đó gửi một sự kiện mang địa chỉ công khai chưa từng gửi; luật chạy mỗi phút, sau khi việc gom đi qua sự kiện đó.

Chỉ dùng trên lab: ở bản cài thật, dòng này làm mọi giá trị chưa gom trông như mới. Câu lệnh trên chưa được chạy trên lab của một bản cài đang hoạt động; đường "lịch sử đủ 15 ngày thì luật kêu" được thử bằng `TestFirstSeen_Unknown14d`.
