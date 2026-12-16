#!/bin/bash
set -euo pipefail
family=$1
arch=$2
case "$family" in
  80) version=8.0.30; base=6f1ded5a5e08fc7f31efc5416cc0b877d75f94f576ed0d44bbb8d78319da3eed ;;
  81) version=8.1.34; base=afda4abcf8755a50879d77643533d1af624236711c6cdf4e40653b09cbfc0830 ;;
  *) exit 2 ;;
esac
case "$arch:$(uname -m)" in amd64:x86_64|arm64:aarch64) ;; *) exit 2 ;; esac
repo=ghcr.io/yunzhanlin/yunzhan-apps-php$family
image="$repo:$version-compat3-$arch"
docker build --network=none --build-arg "BASE=$repo:$version-compat2@sha256:$base" -t "$image" images/php-compat3
test "$(docker image inspect --format '{{.Architecture}}' "$image")" = "$arch"
args=(--rm --network=none --read-only --pids-limit=96 --memory=256m --tmpfs /tmp --tmpfs /var/run --security-opt no-new-privileges)
docker run "${args[@]}" --user 1000:1000 --entrypoint php "$image" -r '
if (PHP_VERSION!==$argv[1] || !extension_loaded("mysqli") || !extension_loaded("pdo_mysql") ||
 !extension_loaded("Zend OPcache") || cal_days_in_month(CAL_GREGORIAN,2,2024)!==29 || gettext("app")!=="app") exit(1);
echo PHP_VERSION," calendar gettext verified",PHP_EOL;
' "$version"
docker run "${args[@]}" --entrypoint sh "$image" -ec '
 mkdir /tmp/cloudstack-ini
 cp /usr/local/etc/php/conf.d/*.ini /tmp/cloudstack-ini/
 export PHP_INI_SCAN_DIR=/tmp/cloudstack-ini
 php -m | grep -qx calendar
 php -m | grep -qx gettext
 php-fpm -t
 php-fpm -F & pid=$!
 trap "kill -TERM $pid;wait $pid" EXIT
 for i in $(seq 1 15);do if php -r "exit(@fsockopen(\"127.0.0.1\",9000)?0:1);";then echo "FPM ready";exit 0;fi;sleep 1;done
 exit 1'
docker save "$image" | gzip -1 > "php$family-$arch.tar.gz"
sha256sum "php$family-$arch.tar.gz" > "php$family-$arch.sha256"
