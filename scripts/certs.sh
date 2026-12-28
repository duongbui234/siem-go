#!/usr/bin/env bash
# Các hàm sinh CA và chứng chỉ bằng openssl, dùng chung cho lab (scripts/lab-certs.sh) và kiểu một máy
# (deploy/single/setup.sh, renew-ca.sh, missing-secrets.sh). Tệp này để `source`, không chạy thẳng. Người gọi đặt
# `umask 077` trước, vì khoá riêng chỉ chủ sở hữu được đọc.
#
# certs_ca và certs_issue làm lại được: còn dùng được thì giữ nguyên, thiếu gì sinh nấy. Mỗi tệp ghi ra tên tạm
# rồi đổi tên, nên bị ngắt giữa chừng không để lại khoá hay chứng chỉ cụt. Muốn gia hạn một chứng chỉ thì xoá tệp
# .crt rồi chạy lại: khoá cũ được dùng tiếp.
#
# Một "tên" ở dưới là tên máy (DNS) hay địa chỉ IP, không có cổng, không có dấu ngoặc.

# certs_key <tệp khoá>: tạo khoá P-256 nếu chưa có.
certs_key() {
  [ -f "$1" ] && return 0
  openssl ecparam -name prime256v1 -genkey -noout -out "$1.tmp"
  mv "$1.tmp" "$1"
}

# certs_is_ip <tên>: đúng khi tên có dạng địa chỉ IPv4 hay IPv6. Dùng để chọn loại DNS hay IP khi ghi tên vào
# chứng chỉ; địa chỉ viết sai thì openssl từ chối ở bước ghi.
certs_is_ip() { [[ $1 == *:* || $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }

# certs_check_name <tên>: trả 1 kèm lý do khi tên không phải tên máy hay địa chỉ IP viết đúng kiểu. Phải kiểm, vì
# tên được ghép thẳng vào cấu hình của openssl: một dấu phẩy trong tên là thêm được một giới hạn, tức nới quyền CA.
certs_check_name() {
  local label='[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?'
  if [[ $1 == *:* ]]; then
    [[ $1 =~ ^[0-9A-Fa-f:.]+$ ]] && return 0
  elif [[ ${#1} -le 253 && $1 =~ ^$label(\.$label)*$ ]]; then
    return 0
  fi
  echo "certs: '$1' không phải tên máy hay địa chỉ IP" >&2
  return 1
}

# certs_san <tên…>: in subjectAltName của một chứng chỉ máy chủ cho các tên đó, ví dụ "DNS:localhost,IP:127.0.0.1".
certs_san() {
  local name out=()
  for name; do
    certs_check_name "$name" || return 1
    if certs_is_ip "$name"; then out+=("IP:$name"); else out+=("DNS:$name"); fi
  done
  (IFS=,; echo "${out[*]}")
}

# certs_constraints <tên…>: in giá trị nameConstraints của CA: CA đó chỉ ký được cho các tên này (và tên miền con
# của chúng) và đúng các địa chỉ này. Đòi ít nhất một tên và một địa chỉ: chỉ giới hạn DNS thì mọi IP vẫn ký được,
# và ngược lại (T-64). critical để bên kiểm không hiểu giới hạn thì từ chối, chứ không bỏ qua.
certs_constraints() {
  local name mask out=(critical) dns='' ip=''
  for name; do
    certs_check_name "$name" || return 1
    if certs_is_ip "$name"; then
      mask=255.255.255.255
      if [[ $name == *:* ]]; then mask=ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff; fi
      out+=("permitted;IP:$name/$mask")
      ip=1
    else
      out+=("permitted;DNS:$name")
      dns=1
    fi
  done
  if [ -z "$dns" ] || [ -z "$ip" ]; then
    echo "certs: CA cần ít nhất một tên máy và một địa chỉ IP để giới hạn; thấy: $*" >&2
    return 1
  fi
  (IFS=,; echo "${out[*]}")
}

# certs_flag <--name|--ip> <giá trị>: kiểm một cờ tên của setup.sh và renew-ca.sh. Trả 1 kèm lý do khi giá trị không
# phải tên hay địa chỉ, hay khi nó đi nhầm cờ: nhầm ở đây thì người gõ tưởng đã mở cho một thứ khác.
certs_flag() {
  certs_check_name "$2" || return 1
  if certs_is_ip "$2"; then
    [ "$1" = --ip ] || { echo "certs: $1 $2: đó là một địa chỉ, dùng --ip" >&2; return 1; }
  else
    [ "$1" = --name ] || { echo "certs: $1 $2: đó là một tên, dùng --name" >&2; return 1; }
  fi
}

# certs_names <tệp names> [tên thêm…]: in các tên mà CA của một bản cài được ký, mỗi dòng một tên, không trùng. Có tệp
# thì lấy các tên trong đó, chưa có thì localhost, 127.0.0.1, ::1 và tên máy này; rồi thêm các tên được hỏi. Tên máy
# không hợp lệ cho chứng chỉ (có dấu gạch dưới chẳng hạn) thì bỏ qua và nói ra, không dừng việc cài.
certs_names() {
  local file=$1 names=() machine
  shift
  if [ -r "$file" ]; then
    mapfile -t names <"$file"
  else
    names=(localhost 127.0.0.1 ::1)
    machine=$(uname -n)
    if certs_check_name "$machine" 2>/dev/null; then
      names+=("$machine")
    else
      echo "certs: tên máy '$machine' không hợp lệ cho chứng chỉ, bỏ qua; dùng --name" >&2
    fi
  fi
  printf '%s\n' "${names[@]}" "$@" | awk 'NF && !seen[tolower($0)]++'
}

# certs_web_block <cổng>: in các dòng của mục api: trong siem.yaml khi web và REST mở cho máy khác: nghe mọi địa chỉ,
# TLS bằng đúng chứng chỉ của cửa nhận (LLD 10 mục 3.3). Đường dẫn là đường trong container.
certs_web_block() {
  cat <<BLOCK
  # Web và REST mở cho máy khác, qua TLS bằng chứng chỉ của bản cài (LLD 10 mục 3.3).
  listen_addr: ":$1"
  tls_cert: /etc/siem-go/certs/ingest.crt
  tls_key: /run/secrets/ingest.key
BLOCK
}

# certs_ca <thư mục> <tổ chức> <tên…>: tạo ca.key và ca.crt trong thư mục nếu chưa có ca.crt; CA mới chỉ ký được
# cho các tên đó. Có ca.crt mà không có ca.key thì để yên: cất khoá CA đi chỗ khác là việc nên làm, còn khoá mới thì
# không khớp với ca.crt đang có. Có ca.crt thì các tên cũng bị bỏ qua: đổi tên được phép là phải làm CA mới
# (deploy/single/renew-ca.sh).
#
# Tên của CA mang tám ký tự ngẫu nhiên: lúc thay CA, tệp tin cậy giữ cả CA cũ lẫn CA mới, và openssl (Vector, curl)
# chọn CA theo tên trước khi thử chữ ký. Hai CA trùng tên thì nó có thể chọn nhầm rồi bỏ cuộc. Người dùng điện thoại
# cũng phân biệt được hai CA trong kho chứng chỉ.
certs_ca() {
  local dir=$1 org=$2 constraints id
  shift 2
  [ -f "$dir/ca.crt" ] && return 0
  constraints=$(certs_constraints "$@") || return 1
  certs_key "$dir/ca.key"
  id=$(openssl rand -hex 4)
  openssl req -x509 -new -key "$dir/ca.key" -sha256 -days 825 \
    -subj "/O=$org/CN=$org CA $id" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=$constraints" \
    -out "$dir/ca.crt.tmp"
  mv "$dir/ca.crt.tmp" "$dir/ca.crt"
  echo "đã tạo CA: $dir/ca.crt"
}

# certs_publish <thư mục certs> <tên tệp…>: đưa các chứng chỉ vào <thư mục>/public, thư mục mà container gắn vào.
# Gắn cả thư mục thì tệp mới đổi tên vào là container thấy; gắn từng tệp thì container giữ mãi bản cũ. Trong public
# chỉ có chứng chỉ, không bao giờ có khoá, và ai cũng đọc được vì container chạy uid 65532.
#
# Ở chỗ cũ để lại liên kết tượng trưng, nên lệnh và cấu hình đang trỏ <thư mục>/ca.crt vẫn chạy, kể cả compose.yaml
# của bản triển khai cũ khi quay về. Tệp thường ở chỗ cũ (bản cài cũ, hay chứng chỉ vừa cấp lại) thì được chuyển
# vào, đè bản trong public bằng một lần đổi tên. Chạy lại được.
certs_publish() {
  local dir=$1 name
  shift
  mkdir -p "$dir/public"
  chmod 0755 "$dir/public"
  for name; do
    if [ -f "$dir/$name" ] && [ ! -L "$dir/$name" ]; then
      chmod 0644 "$dir/$name"
      mv "$dir/$name" "$dir/public/$name"
    fi
    if [ -e "$dir/public/$name" ]; then ln -sfn "public/$name" "$dir/$name"; fi
  done
}

# certs_days <tệp ca.crt>: in số ngày cho một chứng chỉ do CA đó ký: 397, hay số ngày trọn CA còn lại nếu ít hơn.
# Chứng chỉ sống lâu hơn CA của nó là một cái bẫy: siem-go canh hạn của chứng chỉ máy chủ, nên tới ngày CA hết hạn mọi
# nguồn bị từ chối mà không gì báo trước. Trả 1 kèm lý do khi CA còn chưa đầy một ngày. Cần date của GNU.
certs_days() {
  local end left
  end=$(openssl x509 -in "$1" -noout -enddate) || return 1
  # Trừ một phút cho quãng từ đây tới lúc openssl ký: openssl tính hạn từ lúc ký, không từ lúc này.
  left=$((($(date -d "${end#notAfter=}" +%s) - $(date +%s) - 60) / 86400))
  if [ "$left" -lt 1 ]; then
    echo "certs: CA $1 đã hết hạn hay còn chưa đầy một ngày; làm CA mới bằng deploy/single/renew-ca.sh" >&2
    return 1
  fi
  echo $((left < 397 ? left : 397))
}

# certs_issue <thư mục CA> <đích, không đuôi> <subject> <extendedKeyUsage> [subjectAltName]: cấp một chứng
# chỉ do CA ký, hạn 397 ngày nhưng không quá hạn của CA, nếu chưa đủ cả khoá lẫn chứng chỉ. Mất khoá thì chứng chỉ
# cũ vô dụng nên cũng cấp lại. Trả 1 kèm lý do khi thiếu khoá CA, CA hết hạn hay openssl không ký được.
certs_issue() {
  local ca=$1 base=$2 subj=$3 eku=$4 san=${5:-} err days
  [ -f "$base.key" ] && [ -f "$base.crt" ] && return 0
  if [ ! -f "$ca/ca.key" ]; then
    echo "certs: phải cấp $base.crt mà không có $ca/ca.key; đặt lại khoá CA vào đó rồi chạy lại" >&2
    return 1
  fi
  days=$(certs_days "$ca/ca.crt") || return 1 # trước khi xoá chứng chỉ cũ: không ký được thì đừng làm mất nó
  rm -f "$base.crt" # trước khi có khoá mới: bị ngắt ở giữa thì lượt sau vẫn thấy là chưa cấp
  certs_key "$base.key"
  openssl req -new -key "$base.key" -subj "$subj" -out "$base.csr"
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=$eku"
    if [ -n "$san" ]; then echo "subjectAltName=$san"; fi
  } >"$base.ext"
  # openssl nói cả lúc thành công, nên chỉ in lời của nó khi hỏng.
  err=$(openssl x509 -req -in "$base.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" -CAcreateserial \
    -sha256 -days "$days" -extfile "$base.ext" -out "$base.crt.tmp" 2>&1) || { echo "certs: $err" >&2; return 1; }
  mv "$base.crt.tmp" "$base.crt"
  rm -f "$base.csr" "$base.ext"
  echo "đã cấp: $base.crt"
}
