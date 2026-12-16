ARG BASE
FROM ${BASE} AS build
USER root
WORKDIR /tmp/php-compat
RUN --network=none set -eu; \
    mkdir /tmp/modules; \
    for module in calendar gettext; do \
      tar -xJf /usr/src/php.tar.xz --strip-components=2 --wildcards "*/ext/$module/*"; \
      (cd "$module"; phpize; ./configure --enable-"$module" --with-"$module"; make -j2; cp "modules/$module.so" /tmp/modules/); \
    done
FROM ${BASE}
LABEL org.opencontainers.image.source="https://github.com/yunzhanlin/yunzhan-apps"
COPY --from=build /tmp/modules/ /usr/local/lib/yz-extra/
RUN --network=none set -eu; \
    printf '%s\n' 'extension=/usr/local/lib/yz-extra/calendar.so' 'extension=/usr/local/lib/yz-extra/gettext.so' > /usr/local/etc/php/conf.d/yz-extra.ini; \
    php -r 'exit(extension_loaded("calendar") && extension_loaded("gettext") ? 0 : 1);'
