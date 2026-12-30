#!/usr/bin/env bash
# Dựng lại content/attack/enterprise.yaml, bảng kỹ thuật MITRE ATT&CK Enterprise rút gọn cho trang độ phủ (LLD 13 mục 3.6),
# từ bản attack-stix-data đã ghim ở dưới. Bảng chỉ giữ tên chiến thuật theo thứ tự ma trận, và id, tên, chiến thuật của
# mỗi kỹ thuật còn hiệu lực; bỏ kỹ thuật đã thu hồi hay ngừng dùng. Đầu tệp chép nguyên giấy phép và dòng bản quyền của
# MITRE, vì giấy phép đòi mọi bản sao mang cả hai (ADR-0032).
#
# Tệp tải về là dữ liệu của người khác: tải vào một thư mục tạm riêng, chỉ đọc bằng jq, không chạy gì từ đó.
#
# Lên bản ATT&CK mới: sửa version và hai mã SHA-256 bên dưới, chạy `make attack-trim`, rồi chạy test: kỹ thuật mà luật đi
# kèm nêu phải còn trong bảng (TestAttack_CoversShippedRules).
#
# Dùng: scripts/attack-trim.sh
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
version=20.2
data_sha=3c1241303e9bac247574e1754c37cb0c21358b322fa95e6475c454c279b0a577
license_sha=738144f7fb054722a4ef9d3367c51710341dc12fc574c6ac3a41daaaecd8bf5e
base=https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master
source="$base/enterprise-attack/enterprise-attack-$version.json"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# fetch tải $1 vào $2 và đòi đúng SHA-256 $3.
fetch() {
  curl -fsSL --retry 3 --max-time 600 -o "$2" "$1"
  local got
  got="$(sha256sum "$2" | awk '{ print $1 }')"
  if [ "$got" != "$3" ]; then
    echo "attack-trim: SHA-256 của $1 là $got, script ghim $3" >&2
    exit 1
  fi
}

fetch "$source" "$tmp/attack.json" "$data_sha"
fetch "$base/LICENSE.txt" "$tmp/license.txt" "$license_sha"

# Dòng bản quyền là dòng duy nhất mở đầu bằng "© trong giấy phép; bỏ hai dấu ngoặc kép bọc nó.
copyright="$(grep '^"©' "$tmp/license.txt" | sed -e 's/^"//' -e 's/"[[:space:]]*$//' | tr -d '\r')"
if [ -z "$copyright" ]; then
  echo "attack-trim: không thấy dòng bản quyền trong LICENSE.txt" >&2
  exit 1
fi

out="$tmp/enterprise.yaml"
{
  echo "# MITRE ATT&CK Enterprise rút gọn cho trang độ phủ. Sinh bằng scripts/attack-trim.sh, không sửa tay."
  echo "license: LicenseRef-MITRE-ATTACK"
  echo "version: \"$version\""
  echo "source: $source"
  echo "sha256: $data_sha"
  printf 'copyright: %s\n' "$(printf '%s' "$copyright" | jq -Rs .)"
  echo "license_text: |"
  tr -d '\r' <"$tmp/license.txt" | sed -e 's/^./  &/'
  # Chuỗi JSON cũng là chuỗi YAML, nên mỗi mục in bằng jq không cần thoát gì thêm.
  echo "tactics:"
  jq -r '
    (.objects | map(select(.type == "x-mitre-matrix")) | .[0].tactic_refs) as $order
    | (.objects | map(select(.type == "x-mitre-tactic")) | map({key: .id, value: .}) | from_entries) as $tactics
    | $order[] | $tactics[.]
    | "  - {id: \(.external_references[] | select(.source_name == "mitre-attack") | .external_id | @json), shortname: \(.x_mitre_shortname | @json), name: \(.name | @json)}"
  ' "$tmp/attack.json"
  echo "techniques:"
  jq -r '
    [.objects[] | select(.type == "attack-pattern" and (.revoked != true) and (.x_mitre_deprecated != true))
     | {id: (.external_references[] | select(.source_name == "mitre-attack") | .external_id), name,
        tactics: [.kill_chain_phases[]? | select(.kill_chain_name == "mitre-attack") | .phase_name]}]
    | sort_by(.id)[]
    | "  - {id: \(.id | @json), name: \(.name | @json), tactics: \(.tactics | tojson)}"
  ' "$tmp/attack.json"
} >"$out"

mkdir -p "$root/content/attack"
cp "$out" "$root/content/attack/enterprise.yaml"
echo "attack-trim: ATT&CK $version, $(grep -c '^  - {id: "T1' "$out") kỹ thuật, $(stat -c %s "$out") byte"
