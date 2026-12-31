# Lab

Lab dựng bằng `make lab-up` từ [compose.yaml](compose.yaml). Cổng và lý do lệch khỏi mặc định: `docs/plan.md` mục 7.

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
