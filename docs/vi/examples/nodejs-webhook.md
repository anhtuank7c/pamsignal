# PAMSignal Node.js Webhook Receiver

> [English](../../../examples/nodejs-webhook/README.md) · **Tiếng Việt**

Đây là ví dụ sẵn dùng về một Custom Webhook receiver được xây dựng bằng **TypeScript**, Node.js và Express. Receiver nhận các ECS JSON alert có cấu trúc từ PAMSignal, lưu chúng vào SQLite và cung cấp lại qua một JSON API chỉ đọc. Nó theo cùng contract với [ví dụ Python](python-webhook.md): cùng webhook endpoint, env var và hành vi mTLS, cùng database schema (receiver này đọc được file do receiver kia ghi) và cùng các route `/api/` với cùng JSON, nên một client viết cho receiver này dùng được với cả hai backend.

Ví dụ này áp dụng các best practice của Express, bao gồm:
- **TypeScript** để đảm bảo type safety nghiêm ngặt và cú pháp hiện đại
- **Security Headers** sử dụng `helmet`
- **Request Logging** sử dụng `morgan`
- **Authentication** bằng Bearer token bí mật
- **Kho sự kiện SQLite** (dùng module `node:sqlite` có sẵn của Node.js, không thêm dependency) nối mỗi lần login với các session `sudo`, `su` và lần logout của nó, phục vụ qua một API chỉ đọc (xem [Kho sự kiện và API chỉ đọc](#kho-sự-kiện-và-api-chỉ-đọc))

## Bắt đầu

### 1. Cài đặt Dependencies

Đảm bảo bạn đã cài Node.js 22.13 trở lên (kho sự kiện dùng module `node:sqlite` có sẵn) và [pnpm](https://pnpm.io/installation), sau đó chạy:

```bash
pnpm install
```

Hãy dùng pnpm thay vì npm: lockfile là `pnpm-lock.yaml`, và các security override cho dependency gián tiếp có lỗ hổng nằm trong `pnpm-workspace.yaml`, thứ mà npm bỏ qua.

Một số phiên bản Node.js vẫn đánh dấu `node:sqlite` là experimental và in `ExperimentalWarning: SQLite is an experimental feature and might change at any time` một lần khi khởi động. Cảnh báo này vô hại.

### 2. Cấu hình Environment

Sao chép file environment mẫu và đặt một secret token mạnh:

```bash
cp .env.example .env
```

Chỉnh sửa `.env` và đặt `WEBHOOK_SECRET` thành một chuỗi ngẫu nhiên (ví dụ: `openssl rand -hex 32`).

Hai thiết lập tùy chọn điều khiển kho sự kiện và API:

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `DB_PATH` | `./pamsignal-events.db` | File SQLite nhận mọi sự kiện. Được tạo ở sự kiện đầu tiên, chỉ owner đọc được (`0600`). Symlink bị từ chối |
| `API_TOKEN` | không đặt | Bật [API chỉ đọc](#api-chỉ-đọc). Dùng giá trị khác với `WEBHOOK_SECRET` |

### 3. Build & Chạy Server

```bash
# Compile TypeScript sang JavaScript (xuất ra thư mục dist/)
pnpm run build

# Chạy code đã compile cho môi trường production
pnpm start

# Để phát triển (tự khởi động lại khi file thay đổi, không cần build)
pnpm run dev
```

Server sẽ bắt đầu lắng nghe tại `http://localhost:3000/webhook/pamsignal` và in ra nơi lưu sự kiện:

```text
PAMSignal Webhook Receiver listening on http://localhost:3000/webhook/pamsignal
Storing events in /opt/pamsignal-nodejs-webhook/pamsignal-events.db
```

Khi đặt `API_TOKEN`, server in thêm `Timeline API enabled on http://localhost:3000/api/`.

## Tích hợp với PAMSignal

Express app này bắt buộc sử dụng `Authorization: Bearer <token>` để tránh lộ secret qua access log của URL. PAMSignal hỗ trợ điều này trực tiếp thông qua config key `webhook_auth_header`, không cần reverse proxy.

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
#    Python example and the Bruno collection pick up the same files.
(cd ../shared-certs && ./gen-test-certs.sh)

# 2. Configure this example to listen on HTTPS and require a client cert.
cat >> .env <<'EOF'
TLS_KEY_PATH=./certs/server.key
TLS_CERT_PATH=./certs/server.crt
TLS_CLIENT_CA_PATH=./certs/ca.crt
TLS_REQUIRE_CLIENT_CERT=true
EOF

# 3. Start the receiver.
pnpm run dev   # or: pnpm run build && pnpm start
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

Reload pamsignal (`sudo systemctl reload pamsignal`) rồi chạy `sudo -u pamsignal pamsignal --test-alert`; receiver sẽ ghi một dòng `[TEST_ALERT]`. Một request từ bất kỳ client nào không có cert hợp lệ (ví dụ: `curl https://localhost:3000/webhook/pamsignal`) sẽ bị từ chối ngay tại TLS handshake, trước khi đến được Express.

#### Cấu hình cho môi trường production

Cho các deployment trên môi trường production, hãy thay các file demo bằng file được quản lý bởi cert pipeline của bạn (cert-manager, certbot, `systemd-creds`, internal CA + ACME, v.v.). Bốn env var và các config key `webhook_*` không thay đổi. `gen-test-certs.sh` chỉ dùng cho kiểm thử local/CI, không đưa output của nó lên production.

mTLS kết hợp cộng thêm với `webhook_auth_header` nếu receiver muốn cả hai (mTLS để xác minh danh tính service ở transport layer, Bearer để ủy quyền từng request). Express middleware trong ví dụ này kiểm tra Bearer token bất kể transport, vì vậy một deployment chỉ dùng mTLS có thể đơn giản để `WEBHOOK_SECRET` trống (hoặc đặt cả hai để tăng cường bảo mật theo chiều sâu).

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
- Brute force `sudo`/`su` cục bộ không có object `source`: `user.name` là tài khoản đang gõ mật khẩu và `user.target.name` là tài khoản nó muốn chuyển sang. Dòng log demo in `source.ip`, nên sẽ hiện `undefined` trong trường hợp này.

Ví dụ payload đầy đủ và bảng tham chiếu trường nằm ở [docs/alerts.md](../alerts.md#custom-webhook-ecs-json).

## Kho sự kiện và API chỉ đọc

Kênh chat hiển thị alert từng cái một, lẫn lộn giữa các server và các người dùng, nên rất khó thấy rằng alice đã login, hai phút sau lên root, chuyển sang `deploy`, rồi một tiếng sau mới logout. Receiver này giữ mọi alert trong SQLite và nối các alert thuộc về nhau, để bạn có thể điều tra theo từng người hoặc nhìn toàn bộ các server.

Mọi payload được chấp nhận đều được lưu trước khi dòng log của nó được ghi ra console. Nếu ghi thất bại, receiver trả về `500` với `{"error": "Internal Server Error: event not stored"}`, để `pamsignal --test-alert` báo kênh là `FAILED` thay vì âm thầm làm mất sự kiện.

Kho sự kiện là bản port của `store.py` trong ví dụ Python: cùng bảng, cột, index và `PRAGMA user_version = 2`, chế độ WAL, và cùng quy tắc nối sự kiện. Bạn có thể trỏ cả hai receiver, hoặc CLI `timeline.py` của Python, vào cùng một file.

### Cách các sự kiện được nối với nhau

| Cái gì | Cách làm |
|---|---|
| Ai chịu trách nhiệm | `pamsignal.actor` khi PAMSignal gửi (account có login session đã chạy `sudo` hoặc `su`), nếu không thì `user.name`. Một lần `sudo` lên root của alice thuộc về alice |
| Bắt đầu và kết thúc session | `session_opened` và `session_closed` có cùng host, PAM service, `process.pid` và user. Sự kiện đóng lấy người chịu trách nhiệm từ session của nó, vì PAMSignal chỉ gửi actor ở sự kiện mở |
| Login đến từ đâu | `login_success` có cùng host, service, pid và user, cách thời điểm mở session không quá 2 phút: cho session biết source IP, port và auth method |
| `sudo`/`su` bên trong một login | Session ssh hoặc console mới nhất của actor trên cùng host đang mở tại thời điểm đó. Nếu cùng một account có hai login đồng thời, nó chọn cái mới hơn |

Mỗi alert được gửi bởi một tiến trình curl riêng, nên một lệnh `sudo` ngắn có thể giao sự kiện đóng trước sự kiện mở. Mọi liên kết được tạo bởi sự kiện đến sau, nên thứ tự không quan trọng. Thời gian lấy từ `@timestamp` của payload và được lưu theo UTC (`2026-12-11T02:00:01Z`); chỉ khi `@timestamp` thiếu hoặc không hợp lệ mới dùng thời điểm nhận.

### API chỉ đọc

Đặt `API_TOKEN` để phục vụ dữ liệu đã lưu dưới dạng JSON. Đây là phiên bản 1 của API, giống hệt API của ví dụ Python. Mọi route đều cần `Authorization: Bearer <API_TOKEN>`. Phần lớn route nhận `host`, `since` và `until`; thời gian có thể là `now`, `today`, `yesterday`, một khoảng lùi (`90m`, `12h`, `7d`, `2w`) hoặc một ngày (`2026-11-24`, `2026-11-24 09:00`, `2026-11-24T09:00+07:00`), và ngày không kèm offset được hiểu là giờ local của receiver. Response dùng timestamp UTC.

| Route | Trả về |
|---|---|
| `GET /api/health` | `api_version` (1), `backend` (`node`), số sự kiện đã lưu, cùng thời điểm của sự kiện mới nhất và của lần nhận gần nhất |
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

Lỗi được trả về dạng JSON: `400` với `{"error": "Bad Request: <reason>"}` khi tham số không hợp lệ, `401` khi thiếu hoặc sai token, `404` khi route hoặc sự kiện không tồn tại, và `405` cho mọi method khác `GET`. Mỗi query parameter chỉ truyền một lần, dưới dạng text thường: tham số lặp lại (`user=a&user=b`) hoặc dạng ngoặc vuông (`user[]=a`) bị từ chối với `400` và không bao giờ đi tới câu truy vấn.

API có token riêng là có chủ đích: `WEBHOOK_SECRET` nằm trong `pamsignal.conf` trên mọi server được giám sát, và một bản sao lấy từ một server không được phép đọc những gì đã xảy ra trên tất cả các server khác. Mỗi token chỉ mở được các route của nó. Không có `API_TOKEN` thì mọi đường dẫn `/api/` đều trả về 404.

### Sự kiện trùng lặp và bị thiếu

PAMSignal có thể gửi cùng một sự kiện hai lần: với `webhook_delivery = journal` việc gửi là at-least-once, còn với `direct` curl sẽ gửi lại một request bị mất response. Mọi payload trừ test alert đều có `event.id`, nên receiver chỉ lưu mỗi cặp `(host.hostname, event.id)` một lần. Bản lặp được ghi log là `[DUPLICATE]`, được trả `200` với `{"status": "success", "message": "Duplicate ignored"}`, và không thay đổi gì khác, kể cả session. Payload không có `event.id` thì luôn được lưu.

Với `webhook_delivery = journal`, mỗi sự kiện còn mang `event.sequence`, số thứ tự của nó trong `pamsignal.stream` (một lần daemon khởi động), và mỗi heartbeat cho biết qua `pamsignal.last_sequence` số nào đã được cấp gần nhất. Receiver dùng chúng để tìm những sự kiện chưa bao giờ nhận được:

- Khi một sự kiện nhảy số (`41` rồi `44`), hoặc một heartbeat báo các số vượt quá số cao nhất đã lưu, receiver ghi log `[GAP] 2 event(s) missing from web-01, stream <id>: sequence 42 to 43`.
- Các số bị thiếu được tính lại từ các dòng đã lưu mỗi lần bạn hỏi, nên một bản sao tới muộn sẽ tự lấp chỗ trống của nó.
- Một `pamsignal.stream` mới nghĩa là daemon đã khởi động lại và đếm lại từ `1`. Các số nhỏ hơn số thấp nhất đã lưu không bị tính là thiếu: chúng có từ trước khi có receiver này hoặc đã bị prune.
- Chỉ stream mà host gửi tới gần nhất mới có thể bị trễ heartbeat, vì stream cũ hơn đã kết thúc khi daemon khởi động lại. Không có heartbeat trong hơn hai khoảng `pamsignal.heartbeat_sec` nghĩa là daemon, forwarder, host hoặc đường mạng đang có vấn đề.

Với `webhook_delivery = direct` sự kiện không có sequence, nên không có gì bị tính là thiếu; heartbeat (`webhook_heartbeat_post = 1`) vẫn cho biết host còn gửi tới hay không. Khi đó hãy đối chiếu với journal của server, như [Gửi tin cậy](../alerts.md#gửi-tin-cậy-chế-độ-journal) giải thích. Sự kiện `delivery_gap`, do forwarder gửi khi chính journal đã mất entry trong một lần gián đoạn dài, được lưu như mọi sự kiện khác; liệt kê chúng bằng `GET /api/events?action=delivery_gap`.

Lệnh `timeline.py streams` của ví dụ Python in cùng góc nhìn này từ file của receiver này.

Các sự kiện đã lưu mang những giá trị mới này dưới tên `event_id`, `stream`, `sequence`, `last_sequence` và `heartbeat_sec` trong mọi route trả về sự kiện.

Các cột này có từ schema phiên bản 2 (`PRAGMA user_version = 2`). Một database do phiên bản cũ hơn của ví dụ này hoặc của ví dụ Python tạo ra sẽ được nâng cấp tại chỗ ngay lần đầu receiver mở nó: thêm năm cột và hai index, không dòng nào bị ghi lại.

### Những gì kho sự kiện không thể hiện

- **Các lệnh chạy bằng `sudo`.** PAMSignal đọc message của PAM, vốn chỉ nói rằng alice đã mở một session `sudo` với quyền root, chứ không nói cô ấy chạy gì. Dòng log của chính sudo (`COMMAND=`) và auditd có thông tin này; [`who-did-what`](who-did-what.md) hiển thị cả hai, ngay trên server đó.
- **Từng lần gõ sai mật khẩu `sudo`/`su`.** PAMSignal không gửi chúng thành alert, chỉ gửi alert brute-force khi vượt `fail_threshold`.
- **Sự kiện bị lọc bởi `enable_notification_type`.** Thiết lập này cũng áp dụng cho webhook. Hãy để mặc định (`all`), hoặc giữ ít nhất `session_open`, `session_close` và `login_success`, nếu không các session sẽ bị thiếu.
- **Mọi thứ được gửi trong lúc receiver ngừng chạy, khi dùng `webhook_delivery = direct`.** Chế độ gửi trực tiếp chỉ thử lại một request trong khoảng tối đa một phút rồi bỏ qua. Một session bị lỡ sự kiện mở sẽ hiển thị với thời điểm bắt đầu không rõ. Journal của server (`journalctl -t pamsignal`) vẫn giữ mọi sự kiện. Với `webhook_delivery = journal`, forwarder gửi bù phần tồn đọng khi receiver chạy lại, và [sự kiện bị thiếu](#sự-kiện-trùng-lặp-và-bị-thiếu) cho thấy những gì vẫn chưa tới.

### Thời hạn lưu trữ

Database lớn dần theo mỗi alert. Ví dụ này không có CLI riêng, nên hãy xóa các sự kiện cũ bằng SQL, giữ lại những session vẫn đang mở (cùng quy tắc với lệnh `prune` của CLI Python):

```bash
sqlite3 /var/lib/pamsignal-webhook/events.db <<'SQL'
.timeout 5000
BEGIN IMMEDIATE;
DELETE FROM events WHERE ts < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-90 days');
DELETE FROM sessions WHERE closed_at IS NOT NULL
  AND closed_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-90 days');
COMMIT;
SQL
```

Vì định dạng file là chung, CLI của ví dụ Python cũng dùng được, chạy từ `examples/python-webhook/`:

```bash
uv run python src/timeline.py --db /var/lib/pamsignal-webhook/events.db prune --older-than 90d
```

Chạy một trong hai cách từ một cron job hằng ngày hoặc systemd timer, dưới quyền root hoặc user của service, vì state directory chỉ owner đọc được. Giữ khoảng thời gian ít nhất bằng khoảng mà một cuộc điều tra có thể cần nhìn lại. Xem [ví dụ Python](python-webhook.md#timeline-theo-từng-user) để biết những gì khác mà `timeline.py` có thể hiển thị từ cùng file này.

## Triển khai như Systemd Daemon

Để chạy trên production, bạn nên chạy webhook receiver này như một background service để nó tự động khởi động khi boot và khởi động lại nếu bị crash.

1. Đảm bảo bạn đã compile code:
   ```bash
   pnpm run build
   ```

2. Tạo một systemd service file. Mở `/etc/systemd/system/pamsignal-webhook.service`:
   ```bash
   sudo nano /etc/systemd/system/pamsignal-webhook.service
   ```

3. Dán cấu hình sau đây. Hãy chắc chắn cập nhật `WorkingDirectory` thành đường dẫn thực tế của project và `User` thành user non-root thực tế của bạn:

   ```ini
   [Unit]
   Description=PAMSignal Node.js Webhook Receiver
   After=network.target

   [Service]
   Type=simple
   # Update this to the user you want to run the Node.js process as
   User=www-data
   # Update this to the absolute path of this example directory
   WorkingDirectory=/opt/pamsignal-nodejs-webhook
   # Path to your Node.js executable (find it with `which node`)
   ExecStart=/usr/bin/node dist/server.js
   Restart=on-failure
   RestartSec=5
   
   # Load the environment variables from the .env file
   EnvironmentFile=/opt/pamsignal-nodejs-webhook/.env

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

## Kiểm thử thủ công

### Dùng Bruno API Client

Một **Bruno** collection dùng chung nằm tại [`../../../examples/bruno-collection/`](../../../examples/bruno-collection/) và hoạt động với bất kỳ receiver nào triển khai PAMSignal webhook contract. Ví dụ Node.js này và ví dụ Python Flask đều đủ điều kiện. Collection đi kèm hai environment:

- **Local**: plain HTTP, chỉ dùng Bearer token
- **Local-mTLS**: HTTPS với client cert (kết hợp với `TLS_REQUIRE_CLIENT_CERT=true` ở đây)

Xem [`bruno-collection.md`](bruno-collection.md) để biết cách thiết lập cert symlink. Bắt đầu nhanh:

1. Tải [Bruno](https://www.usebruno.com/).
2. Click **Open Collection** (không phải *Import Collection*, vốn dùng cho Postman/OpenAPI JSON) và chọn thư mục `examples/bruno-collection`.
3. Chọn environment từ dropdown (góc trên bên phải): `Local` hoặc `Local-mTLS`.
4. Cập nhật `WEBHOOK_SECRET` của environment đã chọn để khớp với `.env` của bạn và click **Send**.

### Dùng Curl

Bạn cũng có thể mô phỏng một PAMSignal brute-force alert bằng `curl` để kiểm thử Express server. Receiver chỉ kiểm tra có `event` và `pamsignal`, nên một payload rút gọn là đủ:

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

## Unit Tests

Project này bao gồm một bộ Jest test kiểm tra xác thực (Bearer token), payload validation, một vòng request HTTP thật, đường dẫn mTLS handshake, kho sự kiện (nối session, sự kiện đến không theo thứ tự, pid bị tái sử dụng, giá trị độc hại) và API chỉ đọc. Mỗi test có một database tạm riêng qua `DB_PATH`.

Để chạy tests:

```bash
pnpm test
```
