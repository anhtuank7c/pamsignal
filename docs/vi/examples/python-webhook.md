# PAMSignal Python Webhook Receiver

> [English](../../../examples/python-webhook/README.md) · **Tiếng Việt**

Đây là ví dụ sẵn dùng về một Custom Webhook receiver được xây dựng bằng **Python** và **Flask**. Receiver nhận các ECS JSON alert có cấu trúc từ PAMSignal, lưu chúng vào SQLite và dựng thành timeline theo từng user. Webhook endpoint, env var, hành vi mTLS, database schema và các route `/api/` giống [ví dụ Node.js](nodejs-webhook.md), nên một client viết cho receiver này dùng được với cả hai. CLI `timeline.py` chỉ có ở ví dụ này.

Ví dụ này bao gồm:
- **Flask** cho HTTP layer
- **Authentication** bằng Bearer token bí mật (không lộ secret qua URL)
- Tùy chọn **HTTPS / mutual TLS** khi kết hợp với `webhook_client_cert` / `webhook_client_key` trong `pamsignal.conf`
- **Kho sự kiện SQLite** (dùng `sqlite3` có sẵn của Python, không thêm dependency) nối mỗi lần login với các session `sudo`, `su` và lần logout của nó, để bạn theo dõi một người trên toàn bộ server (xem [Timeline theo từng user](#timeline-theo-từng-user))
- **[uv](https://docs.astral.sh/uv/)** để quản lý dependency và virtualenv

## Bắt đầu

### 1. Cài đặt uv

Nếu bạn chưa có:

```bash
# macOS / Linux
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Xem [tài liệu cài đặt uv](https://docs.astral.sh/uv/getting-started/installation/) để biết các phương pháp khác.

### 2. Cài đặt Dependencies

Từ thư mục này:

```bash
uv sync
```

`uv sync` tạo `.venv/` và cài đặt mọi thứ từ `pyproject.toml` (bao gồm cả các dev tool như `pytest`).

### 3. Cấu hình Environment

Sao chép file environment mẫu và đặt một secret token mạnh:

```bash
cp .env.example .env
```

Chỉnh sửa `.env` và đặt `WEBHOOK_SECRET` thành một chuỗi ngẫu nhiên (ví dụ: `openssl rand -hex 32`).

Hai thiết lập tùy chọn điều khiển timeline:

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `DB_PATH` | `./pamsignal-events.db` | File SQLite nhận mọi sự kiện. Được tạo ở sự kiện đầu tiên, chỉ owner đọc được (`0600`). Symlink bị từ chối |
| `API_TOKEN` | không đặt | Bật [API chỉ đọc](#api-chỉ-đọc) của timeline. Dùng giá trị khác với `WEBHOOK_SECRET` |

### 4. Chạy Server

```bash
uv run python src/server.py
```

Server sẽ bắt đầu lắng nghe tại `http://localhost:3000/webhook/pamsignal` và in ra nơi lưu sự kiện:

```text
PAMSignal Webhook Receiver listening on http://localhost:3000/webhook/pamsignal
Storing events in /opt/pamsignal-python-webhook/pamsignal-events.db
```

## Tích hợp với PAMSignal

Flask app này bắt buộc sử dụng `Authorization: Bearer <token>` để tránh lộ secret qua access log của URL. PAMSignal hỗ trợ điều này trực tiếp thông qua config key `webhook_auth_header`, không cần reverse proxy.

PAMSignal chỉ gửi qua HTTPS: `webhook_url` phải bắt đầu bằng `https://` (nếu không, config bị từ chối) và curl chạy với `--proto =https`. Chế độ plain HTTP ở trên chỉ dùng để thử bằng curl và Bruno. Với alert thật, hãy chạy receiver với TLS (xem [Mutual TLS](#mutual-tls-nâng-cao)) hoặc đặt sau một TLS reverse proxy.

### Cấu hình trực tiếp (khuyến nghị)

Chỉnh sửa `/etc/pamsignal/pamsignal.conf`:

```ini
webhook_url = https://your-receiver.example.com/webhook/pamsignal
webhook_auth_header = Authorization: Bearer your_super_secret_token_here
```

Reload PAMSignal để áp dụng các thay đổi:

```bash
sudo systemctl reload pamsignal
```

Sau đó kiểm tra kênh từ đầu đến cuối. `--test-alert` gửi một payload `test_alert` tới mọi kênh đã cấu hình và báo `ok` hoặc `FAILED` cho từng kênh; receiver sẽ ghi một dòng `[TEST_ALERT]`:

```bash
sudo -u pamsignal pamsignal --test-alert
```

Giá trị header được truyền cho curl qua một memfd-backed config file, vì vậy token không bao giờ xuất hiện trong `/proc/<pid>/cmdline`. Đặt quyền `0640 root:pamsignal` trên `pamsignal.conf` để giữ giá trị không đọc được từ disk với các user không phải daemon.

### Reverse proxy (thay thế)

Nếu bạn đã đặt receiver phía sau Nginx/Caddy/Traefik (TLS termination, rate-limit, v.v.), bạn có thể để proxy inject header thay thế:

- Proxy: `proxy_set_header Authorization "Bearer your_super_secret_token_here";`
- pamsignal.conf: `webhook_url = https://your-secure-proxy.local/webhook/pamsignal` (bỏ qua `webhook_auth_header`)

### Mutual TLS (nâng cao)

Nếu bạn đã vận hành một internal PKI, ví dụ này có thể chạy như một HTTPS receiver thực thi mTLS, kết hợp với config `webhook_client_cert` / `webhook_client_key` của pamsignal. Server tự động chọn HTTPS thay vì plain HTTP khi các TLS env var được thiết lập.

#### Demo end-to-end cục bộ

```bash
# 1. Generate a CA + server cert + client cert in the shared dir.
#    The `./certs/` path here is a symlink to ../shared-certs/, so the
#    Node example and the Bruno collection pick up the same files.
(cd ../shared-certs && ./gen-test-certs.sh)

# 2. Configure this example to listen on HTTPS and require a client cert.
cat >> .env <<'EOF'
TLS_KEY_PATH=./certs/server.key
TLS_CERT_PATH=./certs/server.crt
TLS_CLIENT_CA_PATH=./certs/ca.crt
TLS_REQUIRE_CLIENT_CERT=true
EOF

# 3. Start the receiver.
uv run python src/server.py
```

Bạn sẽ thấy `PAMSignal Webhook Receiver listening on https://localhost:3000/webhook/pamsignal (mTLS, client cert required)`.

#### Cấu hình pamsignal

Trong `/etc/pamsignal/pamsignal.conf`:

```ini
webhook_url = https://localhost:3000/webhook/pamsignal
webhook_auth_header = Authorization: Bearer your_super_secret_token_here
webhook_client_cert = /etc/pamsignal/webhook-client.crt
webhook_client_key  = /etc/pamsignal/webhook-client.key
# Required because the demo CA isn't in the system trust store.
webhook_ca_bundle   = /etc/pamsignal/webhook-ca.crt
```

PAMSignal sẽ không dùng trực tiếp các file trong `./certs/`: nó mở từng đường dẫn với `O_NOFOLLOW` (symlink bị từ chối), mỗi file phải thuộc sở hữu của `root` hoặc user của daemon, key không được để group hoặc world đọc, và `ProtectHome=yes` của unit ẩn `/home`. Hãy sao chép chúng vào đúng chỗ, với key thuộc sở hữu của `pamsignal` vì curl chạy dưới user đó:

```bash
sudo install -m 0644 -o root -g root certs/client.crt /etc/pamsignal/webhook-client.crt
sudo install -m 0644 -o root -g root certs/ca.crt     /etc/pamsignal/webhook-ca.crt
sudo install -m 0600 -o pamsignal -g pamsignal certs/client.key /etc/pamsignal/webhook-client.key
sudo -u pamsignal pamsignal --check-config
```

Reload pamsignal (`sudo systemctl reload pamsignal`) rồi chạy `sudo -u pamsignal pamsignal --test-alert`; receiver sẽ ghi một dòng `[TEST_ALERT]`. Một request từ bất kỳ client nào không có cert hợp lệ (ví dụ: `curl https://localhost:3000/webhook/pamsignal`) sẽ bị từ chối ngay tại TLS handshake, trước khi đến được Flask.

#### Cấu hình cho môi trường production

Cho các deployment trên môi trường production, hãy thay các file demo bằng file được quản lý bởi cert pipeline của bạn (cert-manager, certbot, `systemd-creds`, internal CA + ACME, v.v.). Bốn env var và các config key `webhook_*` không thay đổi. `gen-test-certs.sh` chỉ dùng cho kiểm thử local/CI, không đưa output của nó lên production.

mTLS kết hợp cộng thêm với `webhook_auth_header` nếu receiver muốn cả hai (mTLS để xác minh danh tính service ở transport layer, Bearer để ủy quyền từng request). Flask middleware trong ví dụ này kiểm tra Bearer token bất kể transport, vì vậy một deployment chỉ dùng mTLS có thể đơn giản để `WEBHOOK_SECRET` trống (hoặc đặt cả hai để tăng cường bảo mật theo chiều sâu).

## PAMSignal gửi những gì

PAMSignal gửi một object ECS JSON cho mỗi alert. Receiver chỉ kiểm tra có `event` và `pamsignal`, sau đó ghi một dòng log theo `event.action`:

| `event.action` | Khi nào | Các trường dòng log sử dụng |
|---|---|---|
| `login_success` | Đăng nhập thành công | `user.name`, `source.ip`, `host.hostname`, `process.pid` |
| `login_failure` | Đăng nhập thất bại (lỗi `sudo`/`su` không được gửi từng lần; chúng chỉ được đếm cho brute force) | `user.name`, `source.ip`, `host.hostname` |
| `session_opened`, `session_closed` | Mở và đóng phiên | `user.name`, `host.hostname` |
| `brute_force_detected` | `fail_threshold` lần thất bại trong `fail_window_sec` | `pamsignal.attempts`, `source.ip`, `pamsignal.window_sec` |
| `login_after_failures` | Đăng nhập thành công ngay sau một chuỗi thất bại từ cùng IP | `user.name`, `source.ip`, `pamsignal.failures`, `host.hostname` |
| `test_alert` | `pamsignal --test-alert` | `host.hostname` |
| `heartbeat` | Mỗi `webhook_heartbeat_sec` khi dùng `webhook_delivery = journal` hoặc `webhook_heartbeat_post = 1` | `host.hostname`, `pamsignal.last_sequence` |
| `delivery_gap` | Journal forwarder thấy các entry chưa gửi đã biến mất khỏi journal | `host.hostname`, `pamsignal.after`, `pamsignal.until`, `pamsignal.reason` |

Action khác được ghi là `[UNKNOWN_EVENT]`. Có hai dạng payload cần lưu ý nếu bạn mở rộng handler:

- Sự kiện phiên không có object `source`. Khi phiên được mở từ một tài khoản khác (ví dụ một phiên `sudo` do `alice` khởi chạy), `pamsignal.actor` chứa tài khoản đó và `user.name` vẫn là user của phiên.
- Brute force `sudo`/`su` cục bộ không có object `source`: `user.name` là tài khoản đang gõ mật khẩu và `user.target.name` là tài khoản nó muốn chuyển sang. Dòng log demo in `source.ip`, nên sẽ hiện `None` trong trường hợp này.

Ví dụ payload đầy đủ và bảng tham chiếu trường nằm ở [docs/alerts.md](../alerts.md#custom-webhook-ecs-json).

## Timeline theo từng user

Kênh chat hiển thị alert từng cái một, lẫn lộn giữa các server và các người dùng, nên rất khó thấy rằng alice đã login, hai phút sau lên root, chuyển sang `deploy`, rồi một tiếng sau mới logout. Receiver này giữ mọi alert trong SQLite và nối các alert thuộc về nhau, để bạn có thể điều tra theo từng người.

### Cách các sự kiện được nối với nhau

| Cái gì | Cách làm |
|---|---|
| Ai chịu trách nhiệm | `pamsignal.actor` khi PAMSignal gửi (account có login session đã chạy `sudo` hoặc `su`), nếu không thì `user.name`. Một lần `sudo` lên root của alice thuộc về alice |
| Bắt đầu và kết thúc session | `session_opened` và `session_closed` có cùng host, PAM service, `process.pid` và user. Sự kiện đóng lấy người chịu trách nhiệm từ session của nó, vì PAMSignal chỉ gửi actor ở sự kiện mở |
| Login đến từ đâu | `login_success` có cùng host, service, pid và user, cách thời điểm mở session không quá 2 phút: cho session biết source IP, port và auth method |
| `sudo`/`su` bên trong một login | Session ssh hoặc console mới nhất của actor trên cùng host đang mở tại thời điểm đó. Nếu cùng một account có hai login đồng thời, nó chọn cái mới hơn |

Mỗi alert được gửi bởi một tiến trình curl riêng, nên một lệnh `sudo` ngắn có thể giao sự kiện đóng trước sự kiện mở. Mọi liên kết được tạo bởi sự kiện đến sau, nên thứ tự không quan trọng. Thời gian lấy từ `@timestamp` của payload; chỉ khi thiếu trường này mới dùng thời điểm nhận.

### Điều tra bằng `timeline.py`

`src/timeline.py` đọc cùng file SQLite (`DB_PATH`, hoặc `--db`) và không thay đổi nó, trừ lệnh `prune`. Thời gian hiển thị theo múi giờ local của máy chạy lệnh; thêm `--utc` để xem theo UTC.

```bash
uv run python src/timeline.py users                              # who used which server, last 7 days
uv run python src/timeline.py sessions --user alice              # her logins with sudo/su nested
uv run python src/timeline.py events --user alice --since today  # every event, oldest first
uv run python src/timeline.py sessions --user root               # every way into root, by whom
uv run python src/timeline.py hosts                              # which servers report in
uv run python src/timeline.py streams                            # events missing per daemon start
```

Mọi lệnh truy vấn đều nhận `--host`, `--since` và `--until`. Thời gian có thể là `today`, `yesterday`, một khoảng lùi (`90m`, `12h`, `7d`, `2w`) hoặc một ngày (`2026-11-24`, `"2026-11-24 09:00"`, `2026-11-24T09:00+07:00`); ngày không kèm offset được hiểu là giờ local. Cửa sổ mặc định là 7 ngày gần nhất.

`--user` khớp account ở ba vai trò: người chịu trách nhiệm, account được dùng, và account mà ai đó cố trở thành. Vì vậy `--user alice` cho thấy alice đã làm gì, còn `--user root` cho thấy mọi lần `sudo` và `su` lên root kèm tên người đã chạy.

Ví dụ output:

```text
$ uv run python src/timeline.py users
USER             LAST SEEN            LOGINS  SUDO   SU FAILED ALERTS  HOSTS
alice            2026-12-11 10:12:00       1     1    1      0      0  web-01
bob              2026-12-11 09:08:40       1     1    0      0      0  web-01

$ uv run python src/timeline.py sessions --user alice
Sessions for alice, 2026-12-04 10:15:00 .. now (UTC+0700)

web-01
  2026-12-11 09:00:00 -> 10:12:00   1h12m  ssh login as alice from 203.0.113.7:51234 (publickey)
  2026-12-11 09:01:00 -> 09:03:10   2m10s    + sudo: alice -> root
  2026-12-11 09:05:00 -> 09:06:40   1m40s    + su: alice -> bob

$ uv run python src/timeline.py events --user alice
Events for alice, 2026-12-04 10:15:00 .. now (UTC+0700)
  2026-12-11 09:00:00  web-01  logged in as alice over ssh from 203.0.113.7:51234 (publickey)
  2026-12-11 09:00:00  web-01  ssh session as alice opened
  2026-12-11 09:01:00  web-01  sudo alice -> root started
  2026-12-11 09:03:10  web-01  sudo alice -> root ended after 2m10s
  2026-12-11 09:05:00  web-01  su alice -> bob started
  2026-12-11 09:06:40  web-01  su alice -> bob ended after 1m40s
  2026-12-11 10:12:00  web-01  ssh session as alice closed after 1h12m
```

`users` chỉ liệt kê các account đã vào được server (một lần login thành công hoặc một session). Những tên chỉ xuất hiện trong login thất bại, như `admin` và `oracle` mà các scanner trên internet hay thử, được ẩn đi; `users --all` sẽ hiện cả chúng. Trong `events`, dòng bắt đầu bằng `!` là một alert (`brute_force_detected`, `login_after_failures`).

### API chỉ đọc

Đặt `API_TOKEN` để phục vụ dữ liệu đã lưu dưới dạng JSON. Đây là phiên bản 1 của API, giống hệt API của ví dụ Node.js. Mọi route đều cần `Authorization: Bearer <API_TOKEN>`. Phần lớn route nhận `host`, `since` và `until`; thời gian có thể là `now`, `today`, `yesterday`, một khoảng lùi (`90m`, `12h`, `7d`, `2w`) hoặc một ngày (`2026-11-24`, `2026-11-24 09:00`, `2026-11-24T09:00+07:00`), và ngày không kèm offset được hiểu là giờ local của receiver. Response dùng timestamp UTC.

| Route | Trả về |
|---|---|
| `GET /api/health` | `api_version` (1), `backend` (`python`), số sự kiện đã lưu, cùng thời điểm của sự kiện mới nhất và của lần nhận gần nhất |
| `GET /api/hosts` | Mọi server đã gửi ít nhất một sự kiện, kèm sự kiện đầu và cuối, lần nhận gần nhất và số session đang mở |
| `GET /api/users` | Mỗi người một mục: số lần login, `sudo`, `su`, thất bại và alert, sự kiện đầu và cuối, các host. Cửa sổ mặc định 7 ngày; `all=1` thêm cả những tên chỉ thấy trong login thất bại |
| `GET /api/timeline?user=alice` | `sessions` (có `parent_id` để lồng nhau) và `events` (cũ nhất trước, `limit` tối đa 5000, mặc định 1000). `user` khớp người chịu trách nhiệm, account được dùng và account mà ai đó cố trở thành |
| `GET /api/events` | Sự kiện trên toàn bộ server, mới nhất trước. Bộ lọc: `user`, `action` và `service` (mỗi tham số phân tách bằng dấu phẩy, tối đa 20 giá trị), `kind`, `ip`. `limit` tối đa 1000 (mặc định 200); truyền `next_cursor` nhận được vào `cursor` để lấy trang tiếp theo |
| `GET /api/events/<id>` | Một sự kiện kèm payload gốc, đã parse, trong `raw` |
| `GET /api/sessions` | Các session, session bắt đầu gần nhất đứng trước (`user`, `service` là danh sách phân tách bằng dấu phẩy, tối đa 20 giá trị, `limit` tối đa 1000). `open=1` liệt kê mọi session chưa đóng, bất kể cửa sổ thời gian |
| `GET /api/stats` | Tổng số, chuỗi thời gian (`bucket=hour` hoặc `day`) và các source IP thất bại nhiều nhất. Cửa sổ mặc định 24 giờ |
| `GET /api/streams` | Mỗi host và mỗi lần daemon khởi động (`pamsignal.stream`) một mục: số sequence đã nhận (`received`) và bị thiếu (`missing`), `min_sequence`, `max_sequence`, `announced_sequence` (giá trị `pamsignal.last_sequence` cao nhất mà heartbeat gửi), thời điểm của sự kiện và của lần nhận đầu và cuối, heartbeat gần nhất và `heartbeat_sec`, `current` (stream mà host gửi tới gần nhất) và `heartbeat_overdue` (`null` khi stream không phải stream hiện tại hoặc không có heartbeat). Bộ lọc: `host` |
| `GET /api/gaps` | Các đoạn sequence bị thiếu theo host và stream: `first_sequence`, `last_sequence`, `missing`, `kind` (`hole` khi nằm giữa hai sự kiện đã lưu, `tail` khi heartbeat báo các số vượt quá số cao nhất đã lưu), và `after`, `before` là thời điểm của các sự kiện hai bên đoạn đó. Bộ lọc `host` và `stream`, `limit` tối đa 5000 (mặc định 500) |
| `GET /api/sources` | Các source IP kèm số login, thất bại và alert, các tên account đã thử từ mỗi IP, và các host |

```bash
curl -s -H "Authorization: Bearer $API_TOKEN" \
     "http://localhost:3000/api/timeline?user=alice&since=2026-12-01"
```

Lỗi được trả về dạng JSON: `400` với `{"error": "Bad Request: <reason>"}` khi tham số không hợp lệ, `401` khi thiếu hoặc sai token, và `404` khi route hoặc sự kiện không tồn tại. Mỗi query parameter chỉ truyền một lần.

API có token riêng là có chủ đích: `WEBHOOK_SECRET` nằm trong `pamsignal.conf` trên mọi server được giám sát, và một bản sao lấy từ một server không được phép đọc những gì đã xảy ra trên tất cả các server khác. Mỗi token chỉ mở được các route của nó. Không có `API_TOKEN` thì mọi đường dẫn `/api/` đều trả về 404.

### Sự kiện trùng lặp và bị thiếu

PAMSignal có thể gửi cùng một sự kiện hai lần: với `webhook_delivery = journal` việc gửi là at-least-once, còn với `direct` curl sẽ gửi lại một request bị mất response. Mọi payload trừ test alert đều có `event.id`, nên receiver chỉ lưu mỗi cặp `(host.hostname, event.id)` một lần. Bản lặp được ghi log là `[DUPLICATE]`, được trả `200` với `{"status": "success", "message": "Duplicate ignored"}`, và không thay đổi gì khác, kể cả session. Payload không có `event.id` thì luôn được lưu.

Với `webhook_delivery = journal`, mỗi sự kiện còn mang `event.sequence`, số thứ tự của nó trong `pamsignal.stream` (một lần daemon khởi động), và mỗi heartbeat cho biết qua `pamsignal.last_sequence` số nào đã được cấp gần nhất. Receiver dùng chúng để tìm những sự kiện chưa bao giờ nhận được:

- Khi một sự kiện nhảy số (`41` rồi `44`), hoặc một heartbeat báo các số vượt quá số cao nhất đã lưu, receiver ghi log `[GAP] 2 event(s) missing from web-01, stream <id>: sequence 42 to 43`.
- Các số bị thiếu được tính lại từ các dòng đã lưu mỗi lần bạn hỏi, nên một bản sao tới muộn sẽ tự lấp chỗ trống của nó.
- Một `pamsignal.stream` mới nghĩa là daemon đã khởi động lại và đếm lại từ `1`. Các số nhỏ hơn số thấp nhất đã lưu không bị tính là thiếu: chúng có từ trước khi có receiver này hoặc đã bị prune.
- Chỉ stream mà host gửi tới gần nhất mới có thể bị trễ heartbeat, vì stream cũ hơn đã kết thúc khi daemon khởi động lại. Không có heartbeat trong hơn hai khoảng `pamsignal.heartbeat_sec` nghĩa là daemon, forwarder, host hoặc đường mạng đang có vấn đề.

Với `webhook_delivery = direct` sự kiện không có sequence, nên không có gì bị tính là thiếu; heartbeat (`webhook_heartbeat_post = 1`) vẫn cho biết host còn gửi tới hay không. Khi đó hãy đối chiếu với journal của server, như [Gửi tin cậy](../alerts.md#gửi-tin-cậy-chế-độ-journal) giải thích. Sự kiện `delivery_gap`, do forwarder gửi khi chính journal đã mất entry trong một lần gián đoạn dài, được lưu như mọi sự kiện khác; liệt kê chúng bằng `GET /api/events?action=delivery_gap`.

`timeline.py streams` hiển thị mỗi lần daemon khởi động một dòng, sau đó là các số bị thiếu:

```text
$ uv run python src/timeline.py streams
HOST                     STREAM     RECEIVED MISSING  SEQUENCES      LAST HEARTBEAT
db-01                    c3a1f0e2d4       12       0  1-12           2026-12-11 09:42:00  OVERDUE
web-01                   0b4c2f1e9a       38       4  1-40           2026-12-11 10:07:00  (ended)
web-01                   7d1e5a0c3b        5       0  1-5            2026-12-11 10:37:00

Missing sequence numbers:
  web-01 0b4c2f1e9a  17-18  (2 missing, after 2026-12-11 09:38:00, before 2026-12-11 09:41:00)
  web-01 0b4c2f1e9a  41-42  (2 missing, after 2026-12-11 10:02:00, announced by a heartbeat at 2026-12-11 10:07:00)
```

`(ended)` đánh dấu stream mà daemon đã rời đi khi khởi động lại; `OVERDUE` là stream hiện tại đã ngừng gửi heartbeat.

Các sự kiện đã lưu mang những giá trị mới này dưới tên `event_id`, `stream`, `sequence`, `last_sequence` và `heartbeat_sec` trong mọi route trả về sự kiện.

Các cột này có từ schema phiên bản 2 (`PRAGMA user_version = 2`). Một database do phiên bản cũ hơn của ví dụ này hoặc của ví dụ Node.js tạo ra sẽ được nâng cấp tại chỗ ngay lần đầu receiver mở nó: thêm năm cột và hai index, không dòng nào bị ghi lại. `timeline.py` mở file ở chế độ chỉ đọc, nên với file phiên bản 1 nó sẽ yêu cầu bạn khởi động receiver một lần trước.

### Những gì timeline không thể hiện

- **Các lệnh chạy bằng `sudo`.** PAMSignal đọc message của PAM, vốn chỉ nói rằng alice đã mở một session `sudo` với quyền root, chứ không nói cô ấy chạy gì. Dòng log của chính sudo (`COMMAND=`) và auditd có thông tin này; [`who-did-what`](who-did-what.md) hiển thị cả hai, ngay trên server đó.
- **Từng lần gõ sai mật khẩu `sudo`/`su`.** PAMSignal không gửi chúng thành alert, chỉ gửi alert brute-force khi vượt `fail_threshold`.
- **Sự kiện bị lọc bởi `enable_notification_type`.** Thiết lập này cũng áp dụng cho webhook. Hãy để mặc định (`all`), hoặc giữ ít nhất `session_open`, `session_close` và `login_success`, nếu không các session sẽ bị thiếu.
- **Mọi thứ được gửi trong lúc receiver ngừng chạy, khi dùng `webhook_delivery = direct`.** Chế độ gửi trực tiếp chỉ thử lại một request trong khoảng tối đa một phút rồi bỏ qua. Một session bị lỡ sự kiện mở sẽ hiển thị với thời điểm bắt đầu không rõ. Journal của server (`journalctl -t pamsignal`) vẫn giữ mọi sự kiện. Với `webhook_delivery = journal`, forwarder gửi bù phần tồn đọng khi receiver chạy lại, và [sự kiện bị thiếu](#sự-kiện-trùng-lặp-và-bị-thiếu) cho thấy những gì vẫn chưa tới.

### Thời hạn lưu trữ

Database lớn dần theo mỗi alert. Xóa các sự kiện cũ bằng `prune`; những session vẫn đang mở được giữ lại:

```bash
uv run python src/timeline.py prune --older-than 90d
```

Chạy lệnh này từ một cron job hằng ngày hoặc systemd timer. Giữ khoảng thời gian ít nhất bằng khoảng mà một cuộc điều tra có thể cần nhìn lại.

## Triển khai như Systemd Daemon

Để chạy trên production, bạn nên chạy webhook receiver này như một background service để nó tự động khởi động khi boot và khởi động lại nếu bị crash. Server tích hợp sẵn của Werkzeug phù hợp cho webhook khối lượng thấp, nhưng với tải cao hơn bạn có thể muốn đặt một WSGI server thực (gunicorn, uWSGI) phía trước, rồi điều chỉnh `ExecStart` cho phù hợp.

1. Cài đặt dependencies vào `.venv/` của project:
   ```bash
   uv sync --no-dev
   ```

2. Tạo một systemd service file. Mở `/etc/systemd/system/pamsignal-webhook.service`:
   ```bash
   sudo nano /etc/systemd/system/pamsignal-webhook.service
   ```

3. Dán cấu hình sau đây. Hãy chắc chắn cập nhật `WorkingDirectory` thành đường dẫn thực tế của project và `User` thành user non-root thực tế của bạn:

   ```ini
   [Unit]
   Description=PAMSignal Python Webhook Receiver
   After=network.target

   [Service]
   Type=simple
   # Update this to the user you want to run the Python process as
   User=www-data
   # Update this to the absolute path of this example directory
   WorkingDirectory=/opt/pamsignal-python-webhook
   # Run the server using the venv's Python interpreter
   ExecStart=/opt/pamsignal-python-webhook/.venv/bin/python src/server.py
   Restart=on-failure
   RestartSec=5

   # Load the environment variables from the .env file
   EnvironmentFile=/opt/pamsignal-python-webhook/.env

   # Event store. ProtectSystem=strict makes the code directory read-only,
   # so the database lives in /var/lib/pamsignal-webhook instead.
   StateDirectory=pamsignal-webhook
   StateDirectoryMode=0700
   Environment=DB_PATH=/var/lib/pamsignal-webhook/events.db
   UMask=0077

   # Security Hardening
   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes

   [Install]
   WantedBy=multi-user.target
   ```

4. Bật và khởi động service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now pamsignal-webhook
   sudo systemctl status pamsignal-webhook
   ```

5. Xem log theo thời gian thực:
   ```bash
   journalctl -u pamsignal-webhook -f
   ```

6. Truy vấn timeline. Thư mục state chỉ service user đọc được, nên hãy chạy CLI bằng root (hoặc bằng chính user đó) và trỏ nó tới database:
   ```bash
   cd /opt/pamsignal-python-webhook
   sudo .venv/bin/python src/timeline.py --db /var/lib/pamsignal-webhook/events.db users
   ```

## Kiểm thử thủ công

### Dùng Curl

Bạn có thể mô phỏng một PAMSignal brute-force alert bằng `curl` để kiểm thử Flask server. Receiver chỉ kiểm tra có `event` và `pamsignal`, nên một payload rút gọn là đủ:

```bash
# Testing with Bearer Token header
curl -X POST http://localhost:3000/webhook/pamsignal \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer your_super_secret_token_here" \
     -d '{
       "event": { "action": "brute_force_detected" },
       "source": { "ip": "203.0.113.50" },
       "pamsignal": { "attempts": 12, "window_sec": 300 }
     }'
```

Receiver ghi `[BRUTE_FORCE] 12 failed attempts detected from IP 203.0.113.50 in 300s!` ra console (hoặc `journalctl -u pamsignal-webhook` khi chạy như service).

### Dùng Bruno API Client

Một **Bruno** collection dùng chung nằm tại [`../../../examples/bruno-collection/`](../../../examples/bruno-collection/) và hoạt động với bất kỳ receiver nào triển khai PAMSignal webhook contract. Ví dụ Python này và ví dụ Node.js đều đủ điều kiện. Collection đi kèm hai environment:

- **Local**: plain HTTP, chỉ dùng Bearer token
- **Local-mTLS**: HTTPS với client cert (kết hợp với `TLS_REQUIRE_CLIENT_CERT=true` ở đây)

Xem [`bruno-collection.md`](bruno-collection.md) để biết cách thiết lập cert symlink. Bắt đầu nhanh:

1. Tải [Bruno](https://www.usebruno.com/).
2. Click **Open Collection** (không phải *Import Collection*, vốn dùng cho Postman/OpenAPI JSON) và chọn thư mục `examples/bruno-collection`.
3. Chọn environment từ dropdown (góc trên bên phải): `Local` hoặc `Local-mTLS`.
4. Cập nhật `WEBHOOK_SECRET` của environment đã chọn để khớp với `.env` của bạn và click **Send**.

## Unit Tests

Project này bao gồm một bộ `pytest` test kiểm tra xác thực (Bearer token), payload validation, đường dẫn mTLS handshake, kho sự kiện (nối session, giao không theo thứ tự, pid bị dùng lại, giá trị độc hại), timeline API và CLI `timeline.py`.

Để chạy tests:

```bash
uv run pytest
```

Các mTLS test yêu cầu `openssl` phải có trong `PATH` (dùng để generate cert tạm thời trong một thư mục tạm); chúng sẽ tự động bị bỏ qua nếu không tìm thấy.
