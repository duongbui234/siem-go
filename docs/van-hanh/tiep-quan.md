# Tiếp quản bản cài bằng script, và nâng cấp

Áp dụng cho bản cài kiểu một máy. Thiết kế: [LLD 13](../thiet-ke/13-kho-noi-dung-va-van-hanh.md) mục 3.8.

- Bản cài **mới** thì dùng `siemctl install` ([LLD 11b](../thiet-ke/11b-cai-bang-mot-lenh.md)), không cần trang này.
- Bản cài do `deploy/single/setup.sh` dựng (ví dụ `/etc/siem-go`) thì **tiếp quản** một lần, sau đó nâng cấp bằng `siemctl upgrade`.

**Đã thử tới đâu (02/01/2027):** trên một bản cài script dựng riêng ở bản `d598136` và các bản chép của nó, trên một máy, với Docker thật: tiếp quản đạt; tiếp quản một image cố ý hỏng thì bản cũ chạy lại; nâng cấp đạt; nâng cấp một image hỏng thì tự về bản cũ; sao lưu, xuất bản lưu, khôi phục thử và nạp tay bản dump đều đạt. Ngày 01/01/2027, diễn tập theo mục 3 trên **bản chép của bản cài đang giữ log thật** (`d598136` lên `v0.1.0-289-g33238fe`) đạt: bản thật dừng 13 giây để chép khoảng 3 GB volume, tiếp quản mất khoảng 30 giây, số sự kiện không giảm, `doctor` không mục đỏ, 36 luật chạy không lỗi; bản chép không có tài khoản web nào, và `siemctl user first-admin` trên nó tạo được quản trị. Ngày 02/01/2027, **tiếp quản chính bản đang giữ log thật** lên cùng image đó đạt: cả lệnh mất 46 giây, `doctor` không mục đỏ, không nguồn nào ít sự kiện đi, số dòng journald của bốn phút quanh lúc đổi khớp từng phút với kho; các unit mới đã nạp bằng `sudo systemctl`, và `backup run` gõ tay đạt. **Chưa thử:** sao lưu và khôi phục thử do timer chạy dưới quyền root, tắt rồi bật lại máy, đăng nhập web, và `-stores`.

## 1. Trước khi làm

Cần image và binary `siemctl` **cùng một bản**:

```sh
git switch main && git pull
v=$(git describe --tags --always)
make image IMAGE=siem-go:$v
id=$(docker create siem-go:$v) && docker cp $id:/siemctl ./siemctl && docker rm $id
```

`git describe` phải ra một tên không có đuôi `-dirty`: thứ chạy mỗi ngày phải là thứ CI đã thấy. Máy mà `docker build` không phân giải được tên miền thì thay dòng `make image` bằng `docker build --network host --build-arg VERSION=$v -t siem-go:$v .`. Lệnh chỉ xem ở mục 3 in phiên bản của image trước khi đổi gì.

Bản cài có khai sao lưu ngoài máy (`pgbackrest.conf`) thì tiếp quản đòi một lần khôi phục thử đạt trong 48 giờ:

```sh
/etc/siem-go/siemctl restore verify
```

Nó tải lần lượt từng tệp bản lưu của mấy ngày gần nhất, nên lâu dần theo số tệp: 414 tệp mất 10 phút (02/01/2027). Đừng đặt giới hạn thời gian ngắn cho nó: bị cắt giữa chừng thì phải chạy lại từ đầu.

**Bucket Backblaze không có thẻ: mỗi ngày GMT chỉ chạy một lần.** Một lần thử tốn khoảng 1.250 trên 2.500 lượt đọc mỗi ngày ([số đo](../nghien-cuu/2026-12-26-gioi-han-backblaze-khong-the.md)), bộ đếm về 0 lúc 7 giờ sáng giờ Việt Nam. Tính cả lần timer chạy lúc 3 giờ sáng Chủ nhật: nó thuộc ngày GMT thứ Bảy, nên đừng tiếp quản vào thứ Bảy. Vượt thì Backblaze trả 403 và WAL, sao lưu, bản lưu đều đứng tới lúc đếm lại, rồi WAL tự chạy tiếp. Đã gặp ngày 02/01/2027, vì chạy hai lần.

Bản cài chưa khai sao lưu thì phải thêm `-without-backup`, tức là chấp nhận chỉ có bản dump nằm trên cùng đĩa.

## 2. Tiếp quản làm gì

| Giữ nguyên | Đổi |
|---|---|
| Dự án Compose (nên giữ mọi volume và dữ liệu), cổng, dải mạng | `secrets.env`, `tokens.env` thành `secrets/<TÊN>` (0600), giữ cả khoá lạ |
| CA, chứng chỉ, mã bản cài, `siem.yaml` | Tệp Compose ở `stack/`, do binary mang sẵn |
| `pgbackrest.conf`, `recovery.env` | Lệnh bọc `siemctl`, `bin/siemctl`, các unit systemd |
| `current/`, `releases/` (không đụng tới) | **`loggen` (log giả) dừng.** Dữ liệu giả đã có vẫn còn trong kho |
| Vector đọc journald | |

Trong lúc đổi (vài giây), bộ thu HTTP gửi lại, còn **syslog UDP gửi tới lúc đó thì mất**. Vector đọc tiếp journald từ chỗ đã dừng.

Sau tiếp quản, thay mọi `deploy/single/compose.sh /etc/siem-go …` bằng `/etc/siem-go/siemctl compose …`, và `deploy/single/siemctl.sh /etc/siem-go <lệnh>` bằng `/etc/siem-go/siemctl <lệnh>`. **Không dùng `make single-upgrade` nữa**: thư mục đã là của `siemctl`.

## 3. Diễn tập trên bản khôi phục

Làm trước khi đụng bản đang giữ log thật.

```sh
scripts/single-restore-copy.sh /etc/siem-go /var/tmp/siem-go-tap
```

Script này:

- chép thư mục cài và mọi volume sang dự án `siem-go-tap`, dải `10.91.93`, cổng cộng 1000 (đổi bằng `COPY_PROJECT`, `COPY_NET`, `COPY_PORT_SHIFT`);
- **gỡ mọi đường đi ra ngoài** của bản sao: kênh báo, chuông canh, sao lưu và bản lưu;
- dừng trước khi bật nếu trong bản sao còn một cổng, dải mạng, tên dự án hay đường dẫn của bản thật.

**Bản thật dừng trong lúc chép volume** (với vài ngày log là vài phút): syslog UDP gửi trong lúc đó mất. Cần chỗ trống ở ổ của Docker hơn cỡ dữ liệu; thiếu thì script từ chối trước khi dừng.

Rồi tiếp quản bản sao:

```sh
./siemctl install -dir /var/tmp/siem-go-tap -image siem-go:$v -without-backup          # chỉ xem, không đổi gì
./siemctl install -dir /var/tmp/siem-go-tap -image siem-go:$v -without-backup -adopt
```

Bản sao không còn sao lưu nên luôn cần `-without-backup`.

Kiểm bản sao:

- lệnh in "Đã tiếp quản", tức là một sự kiện thử đã đi từ cửa nhận tới cảnh báo;
- `/var/tmp/siem-go-tap/siemctl source list` ra đúng các nguồn;
- số sự kiện không giảm so với bản thật lúc chép:

```sh
/var/tmp/siem-go-tap/siemctl compose exec -T clickhouse sh -c \
  'clickhouse-client -u siem_admin --password "$(cat /run/secrets/password)" -q "SELECT source_id, count() FROM siem.events GROUP BY source_id ORDER BY 1"'
```

- đăng nhập web của bản sao: cổng web cộng 1000, HTTP thường (bản cài mặc định: `http://127.0.0.1:9087`). Dùng tài khoản đang dùng; chưa có tài khoản nào thì tạo trên bản sao như ở mục 4, thay `/etc/siem-go` bằng `/var/tmp/siem-go-tap`.

Xong thì gỡ:

```sh
/var/tmp/siem-go-tap/siemctl compose down --volumes
rm -rf /var/tmp/siem-go-tap
```

## 4. Tiếp quản bản thật

```sh
./siemctl install -dir /etc/siem-go -image siem-go:$v            # đọc kỹ việc nó sẽ làm
./siemctl install -dir /etc/siem-go -image siem-go:$v -adopt     # thêm -without-backup nếu chưa khai sao lưu
```

Người chạy phải là người đã cài (chủ của thư mục). Đạt thì gõ các lệnh `sudo systemctl …` mà lệnh in ra, để unit mới có hiệu lực và hai timer sao lưu được bật.

**Tiếp quản không tạo tài khoản web.** `siemctl install` chỉ tạo quản trị đầu tiên cho bản cài mới, còn bản cài bằng script có thể chưa từng có tài khoản nào. Kiểm rồi tạo:

```sh
/etc/siem-go/siemctl user list                 # chỉ có dòng tiêu đề là chưa có tài khoản nào
/etc/siem-go/siemctl user first-admin admin    # in mật khẩu đầu đúng một lần
```

Mật khẩu đầu phải đổi ở lần đăng nhập đầu, trong 72 giờ. Đã có quản trị đang dùng được thì lệnh không đổi gì. Chưa đổi mà đã mất mật khẩu đầu hay để quá hạn thì chạy lại, thêm `-reissue` ở cuối.

Sau vài ngày ổn thì xoá `/etc/siem-go/*.pre-adopt`: chúng còn giữ bí mật.

**Sự cố nhẹ sau khoảng mười phút.** Bản cài cũ có `loggen` thì nguồn `gia-lap` bị báo im, vì log giả đã dừng mà nguồn vẫn được canh. Thôi canh nó:

```sh
/etc/siem-go/siemctl source update gia-lap -silent-after ''
```

Hai sự cố `geoip-missing` thì bật GeoIP như dưới là tự đóng.

**Luật mới** của bản mới vào ở chế độ ghi: lần diễn tập có 36 luật, số luật cảnh báo vẫn là 3 như trước, nên kênh báo không nhận thêm tin. Ba luật "chưa từng thấy" chỉ nói "mới" khi lịch sử đủ 14 ngày; lịch sử được gom bù từ dữ liệu đang có.

**GeoIP** không tự bật: bản cài bằng script cũ không có mục `enrich` trong `siem.yaml`, tiếp quản giữ nguyên tệp, mà thiếu mục đó thì mặc định tắt. Muốn có thì thêm vào `/etc/siem-go/siem.yaml`:

```yaml
enrich:
  geoip:
    download: true
```

rồi `/etc/siem-go/siemctl compose restart siem-go`. siem-go tải cả tệp DB-IP Lite từ download.db-ip.com, không địa chỉ nào trong log rời máy; lần diễn tập tải và nạp xong trong khoảng 30 giây.

| Kết cục | Mã thoát | Làm gì |
|---|---|---|
| "Đã tiếp quản" | 0 | Xong |
| "nothing was changed" | 1 | Sửa đúng điều lỗi nói, chạy lại |
| "the previous version was restored" | 1 | Bản cũ đang chạy. Đọc `upgrades/<giờ>/upgrade.log` |
| "the rollback failed too" | 2 | Chạy bản cũ bằng tay: `/etc/siem-go/current/single/compose.sh /etc/siem-go up -d` |

Mất điện hay mất phiên SSH giữa chừng: **chạy lại đúng lệnh đó**. `upgrade.json` ghi đang ở bước nào; đã đổi container thì nó trả bản cũ về trước.

## 5. Nâng cấp

```sh
./siemctl upgrade -dir /etc/siem-go -image siem-go:$v     # siemctl và image của bản MỚI
```

Nó kiểm (bản đang chạy khoẻ, image đúng bản, đĩa đủ), dump PostgreSQL, tạo bảng mới trong khi bản cũ còn chạy, đổi container, chờ `/readyz` và gửi một sự kiện thử. Bản mới không qua hai phép cuối thì bản cũ chạy lại. Mã thoát như bảng ở mục 4.

- Quay lui chỉ đổi tiến trình siem-go (và Vector). Bảng mới thêm vẫn còn, và thứ bản mới đã ghi vào đó bản cũ không đọc.
- Bản mới đổi image Kafka, ClickHouse hay PostgreSQL thì lệnh dừng và đòi `-stores`. **Image của kho không tự quay lui**: sao lưu và khôi phục thử trước.
- `upgrades/` giữ ba lần gần nhất; mỗi thư mục có bản dump, tệp cũ và `upgrade.log`. Chúng nằm trên cùng đĩa với dữ liệu, **không thay** sao lưu ngoài máy.

## 6. Nạp lại bản dump bằng tay

`siemctl` không bao giờ tự làm việc này: mọi cảnh báo, người dùng và thay đổi ghi **sau** bản dump sẽ mất. Chỉ làm khi PostgreSQL thật sự hỏng vì lần nâng cấp.

```sh
cd /etc/siem-go
./siemctl compose stop siem-go vector
./siemctl compose exec -T postgres pg_restore --clean --if-exists --single-transaction -U siem_admin -d siem \
  < upgrades/<giờ>/postgres.dump
./siemctl compose up -d --wait siem-go vector
./siemctl smoke -no-notify
```

`--single-transaction`: nạp hỏng giữa chừng thì database y như trước.
