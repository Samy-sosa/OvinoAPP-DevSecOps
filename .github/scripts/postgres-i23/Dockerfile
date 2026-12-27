FROM docker.io/library/postgres@sha256:f8268a942c5954345f4fdd8b424c2006f17a950e6c8124ece804ba525d06e54f

# Mount verified materials for one offline build step; do not retain them in layers.
# The pinned BusyBox hook adds klogd. Verify its exact delta and restore the base accounts.
RUN --mount=type=bind,source=apks,target=/materials/apks,readonly \
    --mount=type=bind,source=gosu,target=/materials/gosu,readonly \
    set -eu; \
    account_files='passwd group shadow passwd- group- shadow-'; \
    account_fail() { printf 'Account integrity guard: %s\n' "$1" >&2; exit 1; }; \
    account_regular() { \
        test -f "$1" && test ! -L "$1" || account_fail "unexpected file type: $(basename "$1")"; \
    }; \
    account_same_metadata() { \
        local before_meta after_meta; \
        before_meta="$(stat -c '%u:%g:%a' "$1")" || account_fail "cannot read metadata: $(basename "$1")"; \
        after_meta="$(stat -c '%u:%g:%a' "$2")" || account_fail "cannot read metadata: $(basename "$2")"; \
        test "$before_meta" = "$after_meta" || account_fail "metadata differs: $(basename "$2")"; \
    }; \
    account_absent() { \
        local etc_dir="$1" name; \
        for name in gshadow gshadow- passwd+ group+ shadow+ gshadow+; do \
            test ! -e "$etc_dir/$name" && test ! -L "$etc_dir/$name" || account_fail "unexpected path: $name"; \
        done; \
    }; \
    account_equal() { \
        local etc_dir="$1" snapshot="$2" name; \
        account_absent "$etc_dir"; \
        for name in $account_files; do \
            account_regular "$etc_dir/$name"; \
            cmp -s "$snapshot/$name" "$etc_dir/$name" || account_fail "content differs: $name"; \
            account_same_metadata "$snapshot/$name" "$etc_dir/$name"; \
        done; \
    }; \
    account_snapshot() { \
        local etc_dir="$1" snapshot="$2" name; \
        account_absent "$etc_dir"; \
        for name in $account_files; do \
            account_regular "$etc_dir/$name"; \
            cp -p "$etc_dir/$name" "$snapshot/$name"; \
        done; \
        account_equal "$etc_dir" "$snapshot"; \
    }; \
    account_restore() { \
        local etc_dir="$1" snapshot="$2" day_before="$3" day_after="$4" name expected="$2/expected"; \
        test "$day_after" -ge "$day_before" && test "$((day_after - day_before))" -le 1 || account_fail 'unexpected upgrade date'; \
        account_absent "$etc_dir"; \
        mkdir -m 0700 "$expected"; \
        for name in $account_files; do \
            account_regular "$etc_dir/$name"; \
            account_same_metadata "$snapshot/$name" "$etc_dir/$name"; \
        done; \
        { cat "$snapshot/passwd"; printf '%s\n' 'klogd:x:100:101:klogd:/dev/null:/sbin/nologin'; } > "$expected/passwd"; \
        { cat "$snapshot/group"; printf '%s\n' 'klogd:x:101:klogd'; } > "$expected/group"; \
        { cat "$snapshot/shadow"; printf 'klogd:!:%s:0:99999:7:::\n' "$day_before"; } > "$expected/shadow"; \
        if ! cmp -s "$expected/shadow" "$etc_dir/shadow" && test "$day_after" -ne "$day_before"; then \
            { cat "$snapshot/shadow"; printf 'klogd:!:%s:0:99999:7:::\n' "$day_after"; } > "$expected/shadow"; \
        fi; \
        cat "$snapshot/passwd" > "$expected/passwd-"; \
        { cat "$snapshot/group"; printf '%s\n' 'klogd:x:101:'; } > "$expected/group-"; \
        cat "$snapshot/shadow" > "$expected/shadow-"; \
        for name in $account_files; do \
            cmp -s "$expected/$name" "$etc_dir/$name" || account_fail "unexpected BusyBox delta: $name"; \
        done; \
        for name in $account_files; do cp -p "$snapshot/$name" "$etc_dir/$name"; done; \
        account_equal "$etc_dir" "$snapshot"; \
        printf '%s\n' 'Verified klogd-only package delta; restored original account files and metadata.'; \
    }; \
    test "$PG_MAJOR" = 18; \
    test "$(id -u postgres):$(id -g postgres)" = 70:70; \
    postgres_bin="$(command -v postgres)"; \
    sha256sum "$postgres_bin" /usr/local/bin/docker-entrypoint.sh /etc/passwd /etc/group > /tmp/i23-unchanged; \
    snapshot="$(mktemp -d /tmp/i23-accounts.XXXXXX)"; \
    chmod 0700 "$snapshot"; \
    account_snapshot /etc "$snapshot"; \
    apk info -v | sort > /tmp/i23-before; \
    apk verify /materials/apks/*.apk; \
    day_before="$(($(date +%s) / 86400))"; \
    apk add --no-network --no-cache /materials/apks/busybox-1.37.0-r35.apk /materials/apks/busybox-binsh-1.37.0-r35.apk /materials/apks/ssl_client-1.37.0-r35.apk; \
    day_after="$(($(date +%s) / 86400))"; \
    account_restore /etc "$snapshot" "$day_before" "$day_after"; \
    apk info -v | sort > /tmp/i23-after; \
    sed -E 's/^(busybox|busybox-binsh|ssl_client)-1\.37\.0-r31$/\1-1.37.0-r35/' /tmp/i23-before | sort > /tmp/i23-expected; \
    cmp /tmp/i23-expected /tmp/i23-after; \
    for package in busybox busybox-binsh ssl_client; do grep -Fx "$package-1.37.0-r35" /tmp/i23-after; done; \
    grep -Fx libcrypto3-3.5.10-r0 /tmp/i23-after; \
    grep -Fx libssl3-3.5.10-r0 /tmp/i23-after; \
    grep -Fx libxml2-2.13.9-r5 /tmp/i23-after; \
    cp /materials/gosu /usr/local/bin/gosu; \
    chown 0:0 /usr/local/bin/gosu; chmod 0755 /usr/local/bin/gosu; \
    account_equal /etc "$snapshot"; \
    cat /tmp/i23-unchanged; sha256sum -c /tmp/i23-unchanged; \
    test "$(stat -c '%u:%g:%a' /usr/local/bin/gosu)" = 0:0:755; \
    test "$(id -u postgres):$(id -g postgres)" = 70:70; \
    rm -r "$snapshot"; \
    rm /tmp/i23-unchanged /tmp/i23-before /tmp/i23-after /tmp/i23-expected
