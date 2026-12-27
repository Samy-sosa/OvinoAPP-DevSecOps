#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

image=ghcr.io/samy-sosa/ovinoapp-devsecops-postgres@sha256:d8e2aab6dc9d5c460381449931d54acaf88224ad10093bd1b83d809e47c5f7e1
config=sha256:dc590b0202620ae6565fc1e70da72c9d02c5c988d76d0814b761fd7021af7ab7
evidence="$RUNNER_TEMP/postgres-i24-evidence"
work=$(mktemp -d "$RUNNER_TEMP/postgres-i24.XXXXXX")
network="i24-${GITHUB_RUN_ID:?}"
volume="i24-${GITHUB_RUN_ID:?}"
container="i24-${GITHUB_RUN_ID:?}"
mkdir -m 700 -p "$evidence" "$work/tls" "$work/maven/src/main/java/check" "$work/maven/migrations"
stage=preflight
cleanup() {
  rc=$?
  docker rm -f "$container" >/dev/null 2>&1 || true
  docker logout ghcr.io >/dev/null 2>&1 || true
  [[ -z "${DOCKER_CONFIG:-}" ]] || rm -rf "$DOCKER_CONFIG"
  docker volume rm "$volume" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  printf 'stage=%s\nexit=%s\n' "$stage" "$rc" > "$evidence/status.txt"
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 124' TERM
printf 'stage=%s\n' "$stage" > "$evidence/status.txt"
[[ "$(docker info --format '{{.OSType}}/{{.Architecture}}')" == linux/x86_64 ]]

stage=image
docker pull --platform linux/amd64 "$image" >/dev/null
inspect=$(docker image inspect "$image")
jq -e --arg c "$config" '.[0].Id==($c|sub("^sha256:";"sha256:")) and .[0].Os=="linux" and .[0].Architecture=="amd64" and .[0].Config.User=="" and (.[0].Config.Env|any(.=="PG_VERSION=18.7"))' <<<"$inspect" >/dev/null
jq -e --arg r "ghcr.io/samy-sosa/ovinoapp-devsecops-postgres@sha256:d8e2aab6dc9d5c460381449931d54acaf88224ad10093bd1b83d809e47c5f7e1" '.[0].RepoDigests|index($r)!=null' <<<"$inspect" >/dev/null
printf '{"criterion":"02a","digest":"sha256:d8e2aab6dc9d5c460381449931d54acaf88224ad10093bd1b83d809e47c5f7e1","config":"sha256:dc590b0202620ae6565fc1e70da72c9d02c5c988d76d0814b761fd7021af7ab7","platform":"linux/amd64","result":"pass"}\n' > "$evidence/identity.json"

stage=accounts-and-gosu
probe="$work/root-only"
printf 'synthetic-root-only\n' > "$probe"
chmod 600 "$probe"
actual=$(docker run --rm --network none --entrypoint sh -v "$probe:/probe/root-only:ro" "$image" -ec '
  test "$(id -u postgres):$(id -g postgres)" = 70:70
  test "$(gosu --version)" = "1.20"
  test "$(stat -c %u:%g:%a /usr/local/bin/gosu)" = 0:0:755
  test "$(gosu postgres id -u):$(gosu postgres id -g)" = 70:70
  ! grep -q "^klogd:" /etc/passwd
  ! grep -q "^klogd:" /etc/group
  ! gosu postgres cat /probe/root-only >/dev/null 2>&1
  ! gosu postgres sh -c "echo denied > /probe/root-only" 2>/dev/null
  for row in \
    "7e4d76a6252d1b22b4db845d151663801e84e05e3f57f80c1b54664a2d630ea8 0:0:644 /etc/passwd" \
    "96e5294cea7cfbbb31f2f93f23d4828afbd8d00a6a5fc85dfd1276d7fee3a3a0 0:0:644 /etc/group" \
    "aa0c757f0a0ad9921d74eb0e6230603bc5527effd2f55ee0f0add668cf24232a 0:42:640 /etc/shadow" \
    "31a94f06f17bc3b9085fccab1d0fa6ee9e79c4a1e4d91f617fa5de95863be015 0:0:644 /etc/passwd-" \
    "058d86096707225baaa813222571b4f62869c1c0cda0d8d30cdbe5195ab746ca 0:0:644 /etc/group-" \
    "d5992a27f05f380fc5faeb82a3359e2f230fd1d6ea6517b45892b771a2194ddb 0:42:640 /etc/shadow-"; do
    set -- $row; test "$(sha256sum "$3" | cut -d" " -f1)" = "$1"; test "$(stat -c %u:%g:%a "$3")" = "$2"
  done
  printf "uid=70 gid=70 gosu=1.20 files=6 klogd=absent root-only-denied\n"')
[[ "$actual" == 'uid=70 gid=70 gosu=1.20 files=6 klogd=absent root-only-denied' ]]
printf '{"criterion":"02b","postgres_uid_gid":"70:70","gosu":"1.20","gosu_owner_mode":"0:0:0755","account_files":6,"klogd":"absent","root_only_access":"denied","result":"pass"}\n' > "$evidence/accounts.json"

stage=postgres-tls-and-persistence
openssl req -x509 -newkey rsa:3072 -nodes -days 1 -keyout "$work/tls/ca.key" -out "$work/tls/ca.crt" -subj '/CN=I24 Synthetic CA' >/dev/null 2>&1
openssl req -newkey rsa:3072 -nodes -keyout "$work/tls/server.key" -out "$work/tls/server.csr" -subj '/CN=localhost' >/dev/null 2>&1
cat > "$work/tls/ext.cnf" <<'EOF'
subjectAltName=DNS:localhost,DNS:pg-i24,IP:127.0.0.1
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
openssl x509 -req -in "$work/tls/server.csr" -CA "$work/tls/ca.crt" -CAkey "$work/tls/ca.key" -CAcreateserial -out "$work/tls/server.crt" -days 1 -sha256 -extfile "$work/tls/ext.cnf" >/dev/null 2>&1
chmod 600 "$work/tls/server.key"; chmod 644 "$work/tls/server.crt" "$work/tls/ca.crt"
sudo chown 70:70 "$work/tls/server.key" "$work/tls/server.crt"
docker network create --internal "$network" >/dev/null
docker volume create "$volume" >/dev/null
subnet=$(docker network inspect "$network" | jq -er '.[0].IPAM.Config[0].Subnet')
cat > "$work/tls/pg_hba.conf" <<EOF
local all postgres peer
local all all reject
hostnossl all all 0.0.0.0/0 reject
hostnossl all all ::/0 reject
hostssl app_db app_migrator $subnet scram-sha-256
hostssl app_db app_runtime $subnet scram-sha-256
hostssl identity_db identity_runtime $subnet scram-sha-256
hostssl identity_db app_runtime $subnet scram-sha-256
hostssl app_db identity_runtime $subnet scram-sha-256
hostssl app_db app_migrator 127.0.0.1/32 scram-sha-256
hostssl app_db app_runtime 127.0.0.1/32 scram-sha-256
hostssl identity_db app_runtime 127.0.0.1/32 scram-sha-256
hostssl app_db identity_runtime 127.0.0.1/32 scram-sha-256
host all all 0.0.0.0/0 reject
host all all ::/0 reject
EOF
chmod 644 "$work/tls/pg_hba.conf"
openssl rand -hex 24 > "$work/admin.pass"; openssl rand -hex 24 > "$work/migrator.pass"; openssl rand -hex 24 > "$work/runtime.pass"; openssl rand -hex 24 > "$work/identity.pass"
admin=$(<"$work/admin.pass"); migrator=$(<"$work/migrator.pass"); runtime=$(<"$work/runtime.pass"); identity=$(<"$work/identity.pass")
docker run -d --name "$container" --network "$network" --network-alias pg-i24 -p 127.0.0.1::5432 \
  -v "$volume:/var/lib/postgresql" -v "$work/tls:/tls:ro" -v "$work/admin.pass:/run/secrets/admin:ro" \
  -e POSTGRES_PASSWORD_FILE=/run/secrets/admin "$image" postgres -c ssl=on -c ssl_min_protocol_version=TLSv1.2 \
  -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key -c hba_file=/tls/pg_hba.conf >/dev/null
port=$(docker port "$container" 5432/tcp | sed -n 's#127\.0\.0\.1:\([0-9]*\)#\1#p')
[[ "$port" =~ ^[0-9]+$ ]]
ready=0
for _ in $(seq 1 90); do if docker exec "$container" pg_isready -U postgres >/dev/null 2>&1; then ready=1; break; fi; sleep 1; done
[[ "$ready" == 1 ]]
[[ "$(docker exec "$container" sh -c 'stat -c %u:%g:%a "$PGDATA"')" == 70:70:700 ]]
[[ "$(docker exec "$container" sh -c 'cat "$PGDATA/PG_VERSION"')" == 18 ]]
[[ "$(docker exec "$container" sh -c 'tr "\000" " " </proc/1/cmdline | cut -d" " -f1')" == postgres ]]
[[ "$(docker exec "$container" awk '/^Uid:/ {print $2}' /proc/1/status)" == 70 ]]
[[ "$(docker exec --user postgres "$container" psql -X -At -U postgres -d postgres -c "show server_version_num")" == 180007 ]]
docker exec -i --user postgres "$container" psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres \
  -v m="$migrator" -v r="$runtime" -v i="$identity" <<'SQL' >/dev/null
SELECT format('CREATE ROLE app_migrator LOGIN PASSWORD %L', :'m') \gexec
SELECT format('CREATE ROLE app_runtime LOGIN PASSWORD %L', :'r') \gexec
SELECT format('CREATE ROLE identity_runtime LOGIN PASSWORD %L', :'i') \gexec
ALTER ROLE app_migrator NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER ROLE app_runtime NOSUPERUSER NOCREATEDB NOCREATEROLE;
ALTER ROLE identity_runtime NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE app_db OWNER app_migrator;
CREATE DATABASE identity_db OWNER app_migrator;
REVOKE CONNECT, TEMPORARY ON DATABASE app_db FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE identity_db FROM PUBLIC;
GRANT CONNECT ON DATABASE app_db TO app_migrator, app_runtime;
GRANT CONNECT ON DATABASE identity_db TO app_migrator, identity_runtime;
SQL
roles_ok=$(docker exec --user postgres "$container" psql -X -At -U postgres -d postgres -c "SELECT count(*) FROM pg_roles WHERE rolname IN ('app_migrator','app_runtime','identity_runtime') AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole")
[[ "$roles_ok" == 3 ]]
public_acl=$(docker exec --user postgres "$container" psql -X -At -U postgres -d postgres -c "SELECT count(*) FROM pg_database d CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl,acldefault('d',d.datdba))) a WHERE d.datname IN ('app_db','identity_db') AND a.grantee=0 AND a.privilege_type IN ('CONNECT','TEMPORARY')")
[[ "$public_acl" == 0 ]]
# The exact runtime user and synthetic roles are the only principals used below.
pgjdbc_url="jdbc:postgresql://127.0.0.1:$port/app_db?sslmode=verify-full&sslrootcert=$work/tls/ca.crt"
cat > "$work/maven/pom.xml" <<'EOF'
<project xmlns="http://maven.apache.org/POM/4.0.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion><groupId>dev.ovineapp.i24</groupId><artifactId>pg-compatibility-fixture</artifactId><version>1.0.0</version>
  <properties><maven.compiler.release>21</maven.compiler.release><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>
  <dependencies>
    <dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.7.14</version></dependency>
    <dependency><groupId>org.flywaydb</groupId><artifactId>flyway-core</artifactId><version>11.14.1</version></dependency>
    <dependency><groupId>org.flywaydb</groupId><artifactId>flyway-database-postgresql</artifactId><version>11.14.1</version></dependency>
  </dependencies>
  <build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-compiler-plugin</artifactId><version>3.14.1</version></plugin><plugin><groupId>org.codehaus.mojo</groupId><artifactId>exec-maven-plugin</artifactId><version>3.5.1</version></plugin></plugins></build>
</project>
EOF
cat > "$work/maven/migrations/V1__synthetic.sql" <<'EOF'
CREATE TABLE i24_probe (id integer PRIMARY KEY, marker text NOT NULL);
INSERT INTO i24_probe VALUES (1, 'synthetic-i24');
GRANT SELECT, INSERT, UPDATE, DELETE ON i24_probe TO app_runtime;
EOF
cat > "$work/maven/src/main/java/check/CompatibilityCheck.java" <<'EOF'
package check;
import java.sql.*;
import org.flywaydb.core.Flyway;
public final class CompatibilityCheck {
  public static void main(String[] args) throws Exception {
    String url=System.getenv("I24_JDBC_URL"), user=System.getenv("I24_MIGRATOR"), pass=System.getenv("I24_MIGRATOR_PASSWORD");
    Flyway f=Flyway.configure().dataSource(url,user,pass).locations("filesystem:"+System.getenv("I24_MIGRATIONS")).load();
    if(f.migrate().migrationsExecuted!=1 || f.migrate().migrationsExecuted!=0) throw new IllegalStateException("Flyway repeat gate");
    try(Connection c=DriverManager.getConnection(url,System.getenv("I24_RUNTIME"),System.getenv("I24_RUNTIME_PASSWORD")); Statement s=c.createStatement()) {
      try(ResultSet r=s.executeQuery("select ssl,version from pg_stat_ssl where pid=pg_backend_pid()")){if(!r.next()||!r.getBoolean(1)||!r.getString(2).matches("TLSv1\\.[23]"))throw new IllegalStateException("TLS version invalid");}
      s.executeUpdate("insert into i24_probe values (2,'runtime-write')");
      try { s.execute("create table denied_ddl (id integer)"); throw new IllegalStateException("runtime DDL unexpectedly allowed"); }
      catch(SQLException expected) { if(!"42501".equals(expected.getSQLState())) throw expected; }
    }
    System.out.println("jdbc=42.7.14 tls=verify-full flyway=11.14.1 migrate=1 repeat=0 runtime-dml=allowed runtime-ddl=42501");
  }
}
EOF
cat > "$work/maven/src/main/java/check/RejectCheck.java" <<'EOF'
package check;
import java.sql.*;
public final class RejectCheck {
 public static void main(String[] a) throws Exception {
   try { DriverManager.getConnection(System.getenv("I24_JDBC_URL"),System.getenv("I24_RUNTIME"),System.getenv("I24_RUNTIME_PASSWORD")); throw new IllegalStateException("bad CA unexpectedly accepted"); }
   catch(SQLException expected) { if(expected.getSQLState()==null) throw expected; System.out.println("wrong-ca=denied"); }
 }
}
EOF
mvn -B -ntp -f "$work/maven/pom.xml" -DskipTests compile >/dev/null
I24_JDBC_URL="$pgjdbc_url" I24_MIGRATIONS="$work/maven/migrations" I24_MIGRATOR=app_migrator I24_MIGRATOR_PASSWORD="$migrator" I24_RUNTIME=app_runtime I24_RUNTIME_PASSWORD="$runtime" \
  mvn -B -ntp -f "$work/maven/pom.xml" -Dexec.mainClass=check.CompatibilityCheck exec:java | tee "$evidence/jdbc-flyway.txt"
# Wrong CA, cross-database, identity-role and plaintext requests are expected to fail.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout "$work/tls/wrong-ca.key" -out "$work/tls/wrong-ca.crt" -subj '/CN=I24 Wrong CA' >/dev/null 2>&1
I24_JDBC_URL="${pgjdbc_url/ca.crt/wrong-ca.crt}" I24_RUNTIME=app_runtime I24_RUNTIME_PASSWORD="$runtime" mvn -B -ntp -f "$work/maven/pom.xml" -Dexec.mainClass=check.RejectCheck exec:java | tee "$evidence/tls-negative.txt"
expect_denied() {
  role="$1" password="$2" db="$3" mode="$4" state="$5"
  set +e
  output=$(docker exec -e PGPASSWORD="$password" --user postgres "$container" psql -X -v VERBOSITY=sqlstate "host=localhost dbname=$db user=$role sslmode=$mode sslrootcert=/tls/ca.crt" -c 'select 1' 2>&1)
  rc=$?
  set -e
  [[ "$rc" -ne 0 && "$output" == *"$state"* ]]
}
expect_denied app_runtime "$runtime" identity_db verify-full 42501
expect_denied identity_runtime "$identity" app_db verify-full 42501
expect_denied app_runtime "$runtime" app_db disable 28000
# Restart on the same volume; the synthetic marker must survive and initdb must not rerun.
docker stop "$container" >/dev/null; docker rm "$container" >/dev/null
docker run -d --name "$container" --network "$network" --network-alias pg-i24 -p 127.0.0.1::5432 \
  -v "$volume:/var/lib/postgresql" -v "$work/tls:/tls:ro" -v "$work/admin.pass:/run/secrets/admin:ro" \
  -e POSTGRES_PASSWORD_FILE=/run/secrets/admin "$image" postgres -c ssl=on -c ssl_min_protocol_version=TLSv1.2 \
  -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key -c hba_file=/tls/pg_hba.conf >/dev/null
for _ in $(seq 1 90); do if docker exec "$container" pg_isready -U postgres >/dev/null 2>&1; then break; fi; sleep 1; done
docker exec --user postgres "$container" psql -X -At -U postgres -d app_db -c "select count(*)||':'||bool_and(marker in ('synthetic-i24','runtime-write')) from i24_probe" | grep -Fx '2:true'
# Dump, restore and compare synthetic state without writing dumps into the repository.
docker exec --user postgres "$container" pg_dump -Fc -U postgres app_db > "$work/app.dump"
docker exec --user postgres "$container" createdb -U postgres restore_db
cat "$work/app.dump" | docker exec -i --user postgres "$container" pg_restore --exit-on-error -U postgres -d restore_db
docker exec --user postgres "$container" psql -X -At -U postgres -d restore_db -c 'select count(*) from i24_probe' | grep -Fx 2
printf '{"criterion":"02c-05","entrypoint":"original","postgres_uid_gid":"70:70","pg_version":"18.7","tls_min":"TLSv1.2","jdbc":"42.7.14 verify-full","flyway":"11.14.1 migrate=1 repeat=0","persistence":"same-volume and dump-restore","negative":"wrong-ca, cross-db, no-TLS and DDL denied","result":"pass"}\n' > "$evidence/operational.json"
stage=complete