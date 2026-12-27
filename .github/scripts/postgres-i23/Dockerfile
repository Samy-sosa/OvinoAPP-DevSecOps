FROM docker.io/library/postgres@sha256:f8268a942c5954345f4fdd8b424c2006f17a950e6c8124ece804ba525d06e54f

# Mount verified materials for one offline build step; do not retain them in layers.
RUN --mount=type=bind,source=apks,target=/materials/apks,readonly \
    --mount=type=bind,source=gosu,target=/materials/gosu,readonly \
    set -eu; \
    test "$PG_MAJOR" = 18; \
    test "$(id -u postgres):$(id -g postgres)" = 70:70; \
    postgres_bin="$(command -v postgres)"; \
    sha256sum "$postgres_bin" /usr/local/bin/docker-entrypoint.sh /etc/passwd /etc/group > /tmp/i23-unchanged; \
    apk info -v | sort > /tmp/i23-before; \
    apk verify /materials/apks/*.apk; \
    apk add --no-network --no-cache /materials/apks/busybox-1.37.0-r35.apk /materials/apks/busybox-binsh-1.37.0-r35.apk /materials/apks/ssl_client-1.37.0-r35.apk; \
    apk info -v | sort > /tmp/i23-after; \
    sed -E 's/^(busybox|busybox-binsh|ssl_client)-1\.37\.0-r31$/\1-1.37.0-r35/' /tmp/i23-before | sort > /tmp/i23-expected; \
    cmp /tmp/i23-expected /tmp/i23-after; \
    for package in busybox busybox-binsh ssl_client; do grep -Fx "$package-1.37.0-r35" /tmp/i23-after; done; \
    grep -Fx libcrypto3-3.5.10-r0 /tmp/i23-after; \
    grep -Fx libssl3-3.5.10-r0 /tmp/i23-after; \
    grep -Fx libxml2-2.13.9-r5 /tmp/i23-after; \
    cp /materials/gosu /usr/local/bin/gosu; \
    chown 0:0 /usr/local/bin/gosu; chmod 0755 /usr/local/bin/gosu; \
    cat /tmp/i23-unchanged; sha256sum -c /tmp/i23-unchanged; \
    test "$(stat -c '%u:%g:%a' /usr/local/bin/gosu)" = 0:0:755; \
    test "$(id -u postgres):$(id -g postgres)" = 70:70; \
    rm /tmp/i23-unchanged /tmp/i23-before /tmp/i23-after /tmp/i23-expected
