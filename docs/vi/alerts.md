# Alerts

> [English](../alerts.md) · **Tiếng Việt**

PAMSignal gửi cảnh báo best-effort đến các nền tảng nhắn tin khi phát hiện sự kiện đăng nhập hoặc pattern brute-force. Cảnh báo được gửi qua `fork()+exec(curl)`, một tiến trình con tồn tại trong thời gian ngắn, không thể ảnh hưởng đến quá trình giám sát cốt lõi.

Nếu một cảnh báo thất bại (mạng bị ngắt, lỗi API, timeout), daemon vẫn chạy tiếp mà không hề biết: nó không bao giờ chờ tiến trình con curl hay đọc kết quả của nó. pamsignal chỉ ghi warning vào journal khi không thể dựng hoặc khởi chạy cảnh báo (tin nhắn quá dài, `memfd_create()` hoặc `fork()` thất bại). Hãy chạy `pamsignal --test-alert` để kiểm tra từng kênh từ đầu đến cuối. Sự kiện luôn được ghi vào journal trước tiên.

## Các kênh hỗ trợ

| Kênh | Các config key cần có |
|---------|-------------------|
| Telegram | `telegram_bot_token`, `telegram_chat_id` |
| Slack | `slack_webhook_url` |
| Microsoft Teams | `teams_webhook_url` |
| WhatsApp | `whatsapp_access_token`, `whatsapp_phone_number_id`, `whatsapp_recipient` |
| Discord | `discord_webhook_url` |
| Custom webhook | `webhook_url` |

Chỉ cấu hình những kênh bạn sử dụng. PAMSignal gửi đến tất cả các kênh đã có thông tin xác thực. Xem [Configuration](./configuration.md) để biết tham chiếu config đầy đủ.

## Định dạng tin nhắn

Kể từ v0.2.0, các payload cảnh báo tuân theo quy ước [Elastic Common Schema (ECS)]:

- **Các kênh chat** (Telegram / Slack / Teams / WhatsApp / Discord) nhận tin nhắn văn bản một dòng, có tiền tố severity dạng `key=value` (`message_style = compact`, mặc định) hoặc tin nhắn nhiều dòng (`message_style = pretty`, xem [Định dạng pretty](#định-dạng-pretty)).
- **Custom webhook** nhận một JSON document với các object ECS lồng nhau (`event.*`, `host.*`, `user.*`, `source.*`, `service.*`, `process.*`) cộng với namespace `pamsignal.*` cho các trường riêng của vendor.

Điều này có nghĩa là output của webhook có thể đưa thẳng vào Elastic SIEM và Wazuh mà không cần remapping, và chỉ cần một config Vector / Logstash để kết nối với bất kỳ SIEM hiện đại nào khác.

[Elastic Common Schema (ECS)]: https://www.elastic.co/guide/en/ecs/current/index.html

### Định dạng văn bản chat

Dấu ngoặc severity có độ rộng cố định (8 ký tự) để các cột thẳng hàng khi hiển thị monospace. Thứ tự trường là severity → action → identity → location → metadata → `pid` → `ts`. Trường `pid=` là tiến trình đang chạy cho các sự kiện `session_opened` và `login_success` (bạn có thể `kill <pid>` để ngắt kết nối người dùng) và là auth child đã kết thúc cho các trường hợp thất bại (đã được thu hồi, nên chỉ hữu ích như thông tin forensics). Với `session_opened`, `actor=` là tài khoản đã đăng nhập vào phiên mà từ đó `sudo`/`su` được chạy (phần `by <name>(uid=N)` trong log của pam_unix). Thường đó chính là người đã chạy lệnh, nhưng nếu alice chạy `su - bob` rồi bob mới chạy `sudo`, actor vẫn là `alice`; log của chính sudo mới ghi tài khoản đã gõ `sudo`. `actor=` bị bỏ qua khi nó chỉ lặp lại `user=` (một lần đăng nhập SSH được ghi là `alice(uid=1001) by alice(uid=0)`), với đăng nhập console (`by LOGIN(uid=0)`, trong đó `LOGIN` chỉ là chuỗi giữ chỗ) và khi pam_unix không ghi tên (`by (uid=0)`, sudo chạy ngoài phiên đăng nhập, ví dụ từ cron).

```
[INFO]   auth.session_opened user=root actor=alice host=web-01 service=sudo pid=12345 ts=2026-03-29T14:23:01+0000 provider=aws service_name=web-api
[INFO]   auth.session_closed user=root host=web-01 service=sshd pid=12346 ts=2026-03-29T14:25:10+0000 provider=aws service_name=web-api
[NOTICE] auth.login_success user=admin src=192.168.1.100:52341 host=web-01 service=sshd auth=password pid=12345 ts=2026-03-29T14:23:01+0000
[NOTICE] auth.login_success user=deploy src=198.51.100.7:50122 host=web-01 service=sshd auth=publickey key=SHA256:Xh2V3x7Q8m0cJ9pQnTq3o4mY0c1x6l8aZr5KQyB2wGk key_type=ED25519 pid=12349 ts=2026-03-29T14:23:05+0000
[WARN]   auth.login_failure user=root src=203.0.113.50:39182 host=web-01 service=sshd auth=password pid=12347 ts=2026-03-29T14:23:01+0000
[ALERT]  auth.brute_force_detected src=203.0.113.50 attempts=12 window=300s user=root host=web-01 pid=12347 ts=2026-03-29T14:23:01+0000
[ALERT]  auth.brute_force_detected actor=alice target=root attempts=5 window=300s service=sudo host=web-01 pid=12348 ts=2026-03-29T14:23:01+0000
[CRIT]   auth.login_after_failures user=root src=203.0.113.50:40112 failures=7 window=300s host=web-01 service=sshd auth=password pid=12360 ts=2026-03-29T14:24:10+0000
[ALERT]  auth.sudo_denied actor=bob target=root reason=not_in_sudoers program=/bin/bash host=web-01 pid=12371 ts=2026-03-29T14:25:02+0000
[WARN]   auth.secret_on_command_line actor=alice target=root program=/usr/bin/mysql rules=secret_option host=web-01 pid=12375 ts=2026-03-29T14:25:40+0000
[ALERT]  auth.sudo_log_forged actor=alice host=web-01 pid=12380 ts=2026-03-29T14:26:13+0000
[CRIT]   auth.login_from_banned_ip user=deploy src=203.0.113.50:40150 jail=sshd banned=2026-03-29T14:20:02+0000 ban_end=active host=web-01 service=sshd auth=password pid=12390 ts=2026-03-29T14:27:30+0000
```

Với đăng nhập bằng public key, `key=` là fingerprint của key mà sshd đã chấp nhận và `key_type=` là loại key (`ED25519`, `RSA`, `ECDSA-SK`, `ED25519-CERT` với certificate, ...). Khi nhiều người dùng chung một tài khoản (`deploy`, `ubuntu`), mỗi người đăng nhập bằng key riêng của mình, nên fingerprint cho biết đó là ai: `ssh-keygen -lf key.pub` in ra fingerprint của một public key để đối chiếu. Với certificate, đây là fingerprint của chính key trong certificate. Hai trường này bị bỏ qua khi dòng log của sshd không nêu key.

Dòng brute-force có `actor=` / `target=` được phát ra khi một user nội bộ (`alice`) liên tục thất bại khi xác thực qua `sudo`/`su` trên host. Không có `src=` vì thao tác không có remote endpoint; ECS `user.name` mang tên actor và `user.target.name` là mục tiêu leo thang quyền. Cảnh báo `auth.login_failure` theo từng sự kiện **không** được phát cho sudo/su. Chỉ có cảnh báo brute-force tổng hợp mới được gửi, để một lần gõ sai mật khẩu không làm phiền operator. Tuy nhiên, bản ghi journal từ `pamsignal` vẫn được ghi cho mỗi lần thất bại riêng lẻ.

Dòng `[CRIT]` là cảnh báo login-after-failures: một lần đăng nhập đã **thành công** từ một IP vừa thất bại `failures` lần, đúng với hình ảnh của một mật khẩu bị đoán trúng. Cảnh báo này được gửi thêm bên cạnh dòng `auth.login_success` thông thường, và vẫn bắn kể cả với `trusted_sources`; các lần lặp lại cho cùng một IP được giãn cách theo `alert_cooldown_sec`. Xem [Configuration → Phát hiện đăng nhập thành công sau nhiều lần thất bại](./configuration.md#phát-hiện-đăng-nhập-thành-công-sau-nhiều-lần-thất-bại).

Các dòng `auth.sudo_*` và `auth.secret_on_command_line` đến từ chính dòng log của sudo, không phải từ PAM (xem [Configuration → Lệnh sudo](./configuration.md#lệnh-sudo)). `actor=` là tài khoản đã gõ `sudo`, `target=` là tài khoản lệnh chạy dưới quyền, và `program=` chỉ là tên chương trình: chat text không bao giờ mang tham số, thư mục làm việc hay biến, bất kể `sudo_command_detail` đặt gì. `reason=` là `not_in_sudoers`, `command_not_allowed` hoặc `not_allowed_on_host`. `rules=` nêu tên các quy tắc bí mật đã khớp, không bao giờ nêu giá trị. `sudo_log_forged` chỉ mang actor, vì không còn gì khác trên dòng đó đáng tin. Một lệnh sudo đã chạy (`sudo_command`) chỉ đi vào journal và webhook.

Dòng cuối là một lần đăng nhập từ IP mà [Fail2Ban](./configuration.md#fail2ban) đã ban. `jail=` là jail đã ban IP đó, `banned=` là lúc lần ban bắt đầu (`unknown` khi PAMSignal chỉ thấy lúc nó kết thúc) và `ban_end=` là `active` khi lần ban vẫn còn hiệu lực, nếu không thì là lúc nó kết thúc. Giống login-after-failures, cảnh báo này được gửi thêm bên cạnh `auth.login_success`, vẫn bắn với cả `trusted_sources`, và các lần lặp lại cho một IP được giãn cách theo `alert_cooldown_sec`. Bản thân các lần ban và unban (`ip_banned`, `ip_unbanned`) không bao giờ lên chat.

*(Lưu ý: Các tag context tùy chỉnh như `provider=aws service_name=web-api` sẽ tự động được thêm vào nếu được cấu hình trong `pamsignal.conf`)*

### Định dạng pretty

Đặt `message_style = pretty` để thay dòng đơn ở trên bằng một tin nhắn nhiều dòng: một dòng tiêu đề, rồi mỗi trường một dòng với nhãn in đậm và giá trị dạng monospace. Dòng tiêu đề thay cho nhãn severity và tên action, còn các dòng của từng sự kiện được liệt kê trong bảng bên dưới. Những gì từng nền tảng nhận được:

```text
Telegram (HTML parse mode)
🚨 <b>Brute force detected</b>
<b>Host:</b> <code>web-01</code>
<b>Source:</b> <code>203.0.113.50</code>
<b>User:</b> <code>root</code>
<b>Attempts:</b> <code>12 in 300s</code>
<b>Time:</b> <code>2026-03-29 14:23:01 +0000</code>

Slack / WhatsApp
🚨 *Brute force detected*
*Host:* `web-01`
*Source:* `203.0.113.50`

Discord
🚨 **Brute force detected**
**Host:** `web-01`
**Source:** `203.0.113.50`
```

| Tiêu đề | Sự kiện | Các dòng |
|---|---|---|
| ✅ Login success / ❌ Login failed | `login_success`, `login_failure` | Host, User, Source (chỉ với đăng nhập từ xa), Auth, Key (đăng nhập bằng public key), PID, Time |
| 🔓 Session opened / 🔒 Session closed | `session_opened`, `session_closed` (sshd và các service khác) | Host, User, Actor (nếu có), Service, PID, Time |
| 🔓 Console login / 🔒 Console logout | `session_opened`, `session_closed` (`login`) | Host, User, Service, PID, Time |
| 🔑 Sudo to root (hoặc Sudo used) / 🔒 Sudo ended | `session_opened`, `session_closed` (`sudo`) | Host, By (nếu có), Run as, PID, Time |
| 🔁 Switched to root (hoặc User switched) / 🔒 User switch ended | `session_opened`, `session_closed` (`su`) | Host, From (nếu có), Switched to, PID, Time |
| 🚨 Brute force detected | `brute_force_detected` (từ xa) | Host, Source, User, Attempts, Time |
| 🚨 Brute force detected (local) | `brute_force_detected` (sudo/su) | Host, Actor, Target, Service, Attempts, Time |
| 🔥 Login after failed attempts | `login_after_failures` | Host, User, Source, Failures, Auth, PID, Time |
| 🚫 Sudo denied | `sudo_denied` | Host, By, Run as, Program, Reason, PID, Time |
| 🔐 Secret on the command line | `secret_on_command_line` | Host, By, Run as, Program, Rules, PID, Time |
| ⚠ Forged sudo log line | `sudo_log_forged` | Host, By, PID, Time |
| 🚨 Login from a banned IP | `login_from_banned_ip` | Host, User, Source, Ban, Auth, Key (đăng nhập bằng public key), PID, Time |
| 🔔 PAMSignal test alert | `pamsignal --test-alert` | Host, Time |

Một session `sudo` hoặc `su` không phải là một lần đăng nhập: đó là một người đã ở trên máy đang hành động dưới danh nghĩa một tài khoản khác, nên tiêu đề nói đúng điều đó thay vì "Session opened". "Sudo to root" và "Switched to root" được dùng khi tài khoản đích là `root`, "Sudo used" và "User switched" cho mọi tài khoản khác. **By** / **From** là actor (xem phần giải thích `actor=` phía trên), còn **Run as** / **Switched to** là user của session. Alert đóng của một lệnh `sudo <lệnh>` thông thường đến ngay sau khi lệnh chạy xong; với `su -`, `sudo -i` hoặc `sudo su` nó đánh dấu thời điểm người dùng rời khỏi shell root. Chỉ kiểu pretty thay đổi: dòng compact, tên sự kiện và JSON của webhook giữ nguyên cho mọi service.

Các dòng `Provider` và `Service name` được thêm vào khi các tag đó được cấu hình. Teams nhận đúng các dòng đó trong một Adaptive Card: tiêu đề và nhãn in đậm, giá trị dạng monospace (xem [Microsoft Teams](#microsoft-teams)).

### Cách vô hiệu hoá văn bản không đáng tin

Tên user và tên host đến từ journal, và tên user do chính người đang cố đăng nhập chọn. Không có gì bắt nguồn từ chúng được gửi đi như văn bản tin nhắn thông thường, ở cả hai kiểu:

- **Pretty:** mọi giá trị là nội dung của một code span.
- **Compact:** cả dòng được gửi như một code span duy nhất (`<code>…</code>` trên Telegram, backtick ở các nền tảng khác), nên nó cũng hiển thị dạng monospace, đúng với cách bố cục độ rộng cố định của nó được thiết kế.
- **Teams:** markdown của Adaptive Card không có code span, nên mọi đoạn văn bản là một `TextRun` bên trong một `RichTextBlock`, thứ mà Teams không bao giờ phân tích như markdown. Các dòng về ký tự điều khiển và Unicode trong bảng dưới vẫn áp dụng; dòng về backtick và `&` `<` `>` thì không, vì ở đó các ký tự này vô hại.

Bên trong một code span, không nền tảng nào phân tích markup, resolve mention hay biến văn bản thành link. Trước khi văn bản được đưa vào:

| Đầu vào | Trở thành | Lý do |
|---|---|---|
| Dấu backtick | `'` | Đây là ký tự duy nhất có thể đóng một code span |
| `&` `<` `>` | `&amp;` `&lt;` `&gt;` trên Telegram, Slack | Ở đó chúng là cú pháp (HTML tag, `<!channel>`, `<url\|text>`) |
| Ký tự điều khiển, gồm cả CR / LF / TAB | `?` | Một dấu xuống dòng sẽ mở ra một dòng giả mạo |
| Ký tự phân tách dòng và đoạn của Unicode (U+2028, U+2029), C1 control | `?` | Tương tự, với các client coi chúng là dấu xuống dòng |
| Bidirectional override và isolate (U+202A–202E, U+2066–2069), ký tự zero-width và các ký tự định dạng vô hình khác | `?` | Chúng đảo thứ tự hoặc che giấu văn bản hiển thị |
| Byte không phải UTF-8 hợp lệ | `?` | Nếu không, API chat sẽ từ chối cả request, khiến cảnh báo bị chặn |

Vì vậy một lần thử đăng nhập với tên `[reset-password](https://evil.example)`, `https://evil.example`, `@everyone`, `<!channel>` hay `/start` sẽ đến nơi đúng như chuỗi văn bản đó và không gì hơn. Cảnh báo gửi tới Discord còn kèm `"allowed_mentions":{"parse":[]}`. Một tin nhắn vượt quá 2000 byte sẽ được gửi ở dạng compact, và nếu vẫn không vừa thì cảnh báo bị bỏ kèm một dòng warning trong journal thay vì bị cắt giữa chừng markup.

Kiểm tra UTF-8 này cũng áp dụng cho JSON của custom webhook: một byte không hợp lệ trong một trường sẽ thành `?` để body luôn parse được.

### Telegram

Gửi qua [Bot API `sendMessage`](https://core.telegram.org/bots/api#sendmessage) với `parse_mode` là `HTML` ở cả hai kiểu: dòng compact được bọc trong `<code>`, tin nhắn pretty dùng `<b>` và `<code>`.

**Cài đặt:**
1. Tạo bot với [@BotFather](https://t.me/BotFather) và sao chép token
2. Thêm bot vào group/channel của bạn
3. Lấy chat ID (gửi một tin nhắn, sau đó kiểm tra `https://api.telegram.org/bot<token>/getUpdates`)
4. Đặt `telegram_bot_token` và `telegram_chat_id` trong `pamsignal.conf`. Token phải có dạng `<chữ số>:<ít nhất 20 ký tự A-Z a-z 0-9 _ ->`; chat ID là một số (âm với group) hoặc `@channelusername`. Cả hai đều được kiểm tra khi load config.

### Slack

Gửi trong trường `text` qua [incoming webhook](https://api.slack.com/messaging/webhooks): dòng compact bọc trong backtick, hoặc tin nhắn pretty theo Slack mrkdwn.

**Cài đặt:**
1. Vào [Slack App Directory](https://api.slack.com/apps) và tạo một app
2. Bật **Incoming Webhooks** và tạo webhook cho channel của bạn
3. Đặt `slack_webhook_url` trong `pamsignal.conf`

### Microsoft Teams

Gửi dưới dạng một [Adaptive Card](https://adaptivecards.io/) tới webhook **Workflows** của Teams. Microsoft đã ngừng hỗ trợ các webhook Office 365 connector (`https://<tenant>.webhook.office.com/...`), nên URL connector không còn gửi được gì; hãy tạo một webhook Workflows thay thế.

> **Chưa được kiểm thử trên một Teams tenant thật.** Định dạng card đã có unit test, nhưng chưa có alert nào được gửi tới một webhook Workflows thật. Nếu bạn chạy thử, hãy báo kết quả (chạy được, hoặc lỗi mà Teams trả về) trong một issue.

Với `message_style = pretty`, card chứa tin nhắn pretty (tiêu đề và nhãn in đậm, giá trị dạng monospace); nếu không, card chứa dòng compact bằng font monospace. Request body cho một alert compact:

```json
{
  "type": "message",
  "attachments": [{
    "contentType": "application/vnd.microsoft.card.adaptive",
    "contentUrl": null,
    "content": {
      "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
      "type": "AdaptiveCard",
      "version": "1.2",
      "body": [
        {"type": "RichTextBlock", "inlines": [
          {"type": "TextRun", "text": "[WARN]   auth.login_failure user=bob src=192.0.2.1:22 ...", "fontType": "Monospace"}
        ]}
      ]
    }
  }]
}
```

**Cài đặt:**
1. Trong Teams, mở menu **...** cạnh channel và chọn **Workflows**
2. Chọn template **Send webhook alerts to a channel**, đặt tên cho workflow, rồi xác nhận team và channel
3. Sao chép webhook URL được hiển thị và đặt nó làm `teams_webhook_url` trong `pamsignal.conf`
4. Chạy `sudo -u pamsignal pamsignal --test-alert`

Card được đăng bởi tài khoản đã tạo workflow (hiển thị là "<name> via Workflows"). Hãy giữ bí mật URL này: ai có nó đều có thể đăng vào channel. URL dài tối đa 511 ký tự.

### WhatsApp

Gửi dưới dạng tin nhắn `text` qua [Meta WhatsApp Cloud API](https://developers.facebook.com/docs/whatsapp/cloud-api) (`POST https://graph.facebook.com/v21.0/<phone_number_id>/messages`, token được gửi dưới dạng Bearer header).

**Cài đặt:**
1. Tạo [Meta Business app](https://developers.facebook.com/apps/) và thêm WhatsApp
2. Lấy **Phone Number ID** và tạo **permanent access token**
3. Đặt `whatsapp_access_token`, `whatsapp_phone_number_id` và `whatsapp_recipient` trong `pamsignal.conf`. Phone number ID và recipient chỉ được chứa chữ số (định dạng quốc tế, không có `+`).

> **Lưu ý:** WhatsApp Cloud API yêu cầu tài khoản Meta Business đã xác minh cho mục đích sử dụng thực tế (production).

### Discord

Gửi trong trường `content` qua [Discord webhook](https://support.discord.com/hc/en-us/articles/228383668-Intro-to-Webhooks), kèm `allowed_mentions` để không mention nào được resolve.

**Cài đặt:**
1. Trong Discord channel của bạn, vào **Settings > Integrations > Webhooks > New Webhook**
2. Đặt `discord_webhook_url` trong `pamsignal.conf`

### Custom webhook (ECS JSON)

Gửi dưới dạng request `POST` với `Content-Type: application/json`. Tuân theo ECS nên có thể đưa vào Elastic Stack, Wazuh, hoặc bất kỳ pipeline nào hỗ trợ ECS mà không cần remapping trường.

> **Muốn xây dựng receiver của riêng bạn?** Xem các receiver sẵn sàng triển khai bằng **[Node.js](examples/nodejs-webhook.md)** và **[Python](examples/python-webhook.md)**. Chúng minh họa cách xác thực, phân tích cú pháp ECS JSON payload, và định tuyến các sự kiện PAMSignal. Cả hai còn lưu mọi sự kiện vào SQLite và cung cấp lại qua cùng một API chỉ đọc, nên một dashboard hay script có thể dựng timeline theo từng user gồm login, `sudo` và `su` trên tất cả server của bạn.

**Sự kiện đăng nhập:**

```json
{
  "@timestamp": "2026-03-29T14:23:01+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f3b",
    "action": "login_failure",
    "category": ["authentication"],
    "kind": "event",
    "outcome": "failure",
    "severity": 5,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "root"},
  "service": {"name": "sshd"},
  "source": {"ip": "203.0.113.50", "port": 39182},
  "process": {"pid": 12347, "user": {"id": "0"}},
  "pamsignal": {
    "event_type": "LOGIN_FAILED",
    "auth_method": "password"
  },
  "labels": {
    "provider": "aws",
    "service_name": "database"
  }
}
```

*(Lưu ý: Object `labels` chỉ được đưa vào nếu bạn đã định nghĩa `provider` hoặc `service_name` trong `pamsignal.conf`)*

`event.id` định danh sự kiện. Nếu cùng một sự kiện bị gửi hai lần, ví dụ khi một lần restart đọc lại entry journal cũ, cả hai bản đều có cùng `event.id`, nên receiver lưu trường này với ràng buộc unique có thể bỏ qua bản lặp. ID là duy nhất trong journal của một host; receiver nhận từ nhiều host nên đặt ràng buộc là `(host.hostname, event.id)`, vì các máy chủ clone từ một image đã có sẵn file journal sẽ tiếp tục cùng một chuỗi sequence của journal. ID được tạo từ vị trí của sự kiện trong journal và không chứa thông tin gì về bản thân sự kiện ([kiến trúc](architecture.md#các-trường-journal-có-cấu-trúc)).

Với đăng nhập bằng public key (`pamsignal.auth_method` là `publickey`), `pamsignal.ssh_key` cho biết key mà sshd đã chấp nhận, nhờ đó có thể phân biệt các lần đăng nhập vào một tài khoản dùng chung như `deploy` theo từng key:

```json
"pamsignal": {
  "event_type": "LOGIN_SUCCESS",
  "auth_method": "publickey",
  "ssh_key": {"type": "ED25519", "fingerprint": "SHA256:Xh2V3x7Q8m0cJ9pQnTq3o4mY0c1x6l8aZr5KQyB2wGk"}
}
```

**Sự kiện session** (không có `source.*` vì đây không phải sự kiện mạng). `pamsignal.actor` chỉ có mặt ở `session_opened` khi biết được actor (xem [Định dạng văn bản chat](#định-dạng-văn-bản-chat)):

```json
{
  "@timestamp": "2026-03-29T14:23:01+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f40",
    "action": "session_opened",
    "category": ["authentication", "session"],
    "kind": "event",
    "outcome": "success",
    "severity": 3,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "root"},
  "service": {"name": "sudo"},
  "process": {"pid": 12345, "user": {"id": "0"}},
  "pamsignal": {"event_type": "SESSION_OPEN", "actor": "alice"}
}
```

**Phát hiện brute-force, từ xa (sshd, hoặc sudo/su có `rhost=`)**: được đánh key theo source IP, `event.kind=alert`, severity 8:

```json
{
  "@timestamp": "2026-03-29T14:23:01+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f47-bf",
    "action": "brute_force_detected",
    "category": ["authentication", "intrusion_detection"],
    "kind": "alert",
    "outcome": "unknown",
    "severity": 8,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "root"},
  "source": {"ip": "203.0.113.50"},
  "process": {"pid": 12347},
  "pamsignal": {
    "event_type": "BRUTE_FORCE_DETECTED",
    "attempts": 12,
    "window_sec": 300
  }
}
```

**Phát hiện brute-force, nội bộ (sudo/su không có remote endpoint)**: được đánh key theo actor (`ruser=`), không có `source.*`. `user.name` là actor; `user.target.name` là mục tiêu leo thang quyền:

```json
{
  "@timestamp": "2026-03-29T14:23:01+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f4c-bf",
    "action": "brute_force_detected",
    "category": ["authentication", "intrusion_detection"],
    "kind": "alert",
    "outcome": "unknown",
    "severity": 8,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "alice", "target": {"name": "root"}},
  "service": {"name": "sudo"},
  "process": {"pid": 12348},
  "pamsignal": {
    "event_type": "BRUTE_FORCE_DETECTED",
    "attempts": 5,
    "window_sec": 300
  }
}
```

**Lệnh sudo** (`sudo_command`, ở đây với `sudo_command_detail = redacted`): `user.name` là tài khoản đã gõ `sudo`, `user.target.name` là tài khoản lệnh chạy dưới quyền, `process.pid` và `process.user.id` là tiến trình sudo và user của nó. Ở mức mặc định `program` sẽ không có `process.command_line`, `process.working_directory` và `pamsignal.sudo.env`, chỉ `process.executable` nêu tên lệnh. `pamsignal.secret_rules` liệt kê các quy tắc đã khớp, kể cả ở mức `program`:

```json
{
  "@timestamp": "2026-03-29T14:25:40+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f60",
    "action": "sudo_command",
    "category": ["process"],
    "kind": "event",
    "outcome": "success",
    "severity": 3,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "alice", "target": {"name": "root"}},
  "service": {"name": "sudo"},
  "process": {
    "pid": 12375,
    "user": {"id": "1001"},
    "executable": "/usr/bin/mysql",
    "command_line": "/usr/bin/mysql -u root -p[REDACTED] shop",
    "working_directory": "/home/alice"
  },
  "pamsignal": {
    "event_type": "SUDO_COMMAND",
    "sudo": {"detail": "redacted", "tty": "pts/0"},
    "secret_rules": ["secret_option"]
  }
}
```

Cùng dòng đó còn sinh ra một sự kiện `secret_on_command_line` (`event.kind=alert`, severity 5, `event.id` kết thúc bằng `-sec`) với cùng các trường. `sudo_denied` thêm `pamsignal.reason` và có `event.outcome=failure`, severity 8. `sudo_log_forged` chỉ có `user.name`, `process.pid`, `process.user.id` và `pamsignal.sudo.detail`. Khi một trường dài hơn mức PAMSignal giữ lại (1024 byte tham số, 256 byte thư mục hoặc biến) hoặc dòng dài hơn 16 KB, `pamsignal.sudo.truncated` là `true`.

**Đăng nhập sau nhiều lần thất bại**: một lần đăng nhập từ xa thành công ngay sau một chuỗi thất bại, `event.kind=alert`, `event.outcome=success`, severity 9. Không có `process.user.id`:

```json
{
  "@timestamp": "2026-03-29T14:24:10+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f52-laf",
    "action": "login_after_failures",
    "category": ["authentication", "intrusion_detection"],
    "kind": "alert",
    "outcome": "success",
    "severity": 9,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "root"},
  "service": {"name": "sshd"},
  "source": {"ip": "203.0.113.50", "port": 40112},
  "process": {"pid": 12360},
  "pamsignal": {
    "event_type": "LOGIN_AFTER_FAILURES",
    "auth_method": "password",
    "failures": 7,
    "window_sec": 300
  }
}
```

**Lần ban của Fail2Ban**: một IP bị ban bởi một jail có [action pamsignal](./configuration.md#fail2ban), `event.kind=event`, `event.outcome=unknown`, severity 3. Chỉ gửi webhook, không bao giờ lên chat. `failures` và `bantime_sec` bị bỏ qua khi Fail2Ban không báo chúng; `bantime_sec` là `-1` với lần ban vĩnh viễn, và `restored` là `true` khi Fail2Ban ban lại IP lúc nó khởi động. Với `webhook_delivery = direct`, mỗi phút chỉ gửi tối đa 30 lần ban và unban; phần còn lại vẫn nằm trong journal (xem [Cấu hình → Fail2Ban](./configuration.md#fail2ban)). Một lần unban (`ip_unbanned`, `IP_UNBANNED`) có cùng cấu trúc, với `pamsignal.fail2ban` chỉ có `jail`:

```json
{
  "@timestamp": "2026-03-29T14:20:02+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001f80",
    "action": "ip_banned",
    "category": ["network", "intrusion_detection"],
    "kind": "event",
    "outcome": "unknown",
    "severity": 3,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "source": {"ip": "203.0.113.50"},
  "pamsignal": {
    "event_type": "IP_BANNED",
    "fail2ban": {"jail": "sshd", "failures": 5, "bantime_sec": 600, "restored": false}
  }
}
```

**Đăng nhập từ IP đã bị ban**: một lần đăng nhập từ xa thành công từ một IP mà Fail2Ban vẫn đang ban, hoặc đã ban không quá `banned_ip_window_sec` trước đó, `event.kind=alert`, `event.outcome=success`, severity 9. `pamsignal.fail2ban.banned_at` bị bỏ qua khi PAMSignal chỉ thấy lúc lần ban kết thúc, còn `ended_at` bị bỏ qua khi lần ban vẫn còn hiệu lực. `pamsignal.ssh_key` được thêm vào với đăng nhập bằng public key:

```json
{
  "@timestamp": "2026-03-29T14:27:30+0000",
  "event": {
    "id": "0102030405060708090a0b0c0d0e0f10-0000000000001fa4-ban",
    "action": "login_from_banned_ip",
    "category": ["authentication", "intrusion_detection"],
    "kind": "alert",
    "outcome": "success",
    "severity": 9,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "user": {"name": "deploy"},
  "service": {"name": "sshd"},
  "source": {"ip": "203.0.113.50", "port": 40150},
  "process": {"pid": 12390},
  "pamsignal": {
    "event_type": "LOGIN_FROM_BANNED_IP",
    "auth_method": "password",
    "fail2ban": {
      "jail": "sshd",
      "banned_at": "2026-03-29T14:20:02+0000",
      "still_banned": true,
      "window_sec": 86400
    }
  }
}
```

**Test alert** (chỉ với `pamsignal --test-alert`; không phải một phát hiện):

```json
{
  "@timestamp": "2026-03-29T14:30:00+0000",
  "event": {
    "action": "test_alert",
    "category": ["configuration"],
    "kind": "event",
    "outcome": "success",
    "severity": 3,
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "pamsignal": {"event_type": "TEST_ALERT"}
}
```

**Heartbeat** (khi `webhook_delivery = journal`, hoặc khi `webhook_heartbeat_post = 1`; không phải sự kiện xác thực):

```json
{
  "@timestamp": "2026-03-29T14:35:00+0000",
  "event": {
    "id": "5f0c3e2a9b8d4c1e8f7a6b5c4d3e9a21-hb-000000000000001a",
    "action": "heartbeat",
    "category": ["process"],
    "kind": "state",
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "pamsignal": {
    "event_type": "HEARTBEAT",
    "version": "0.11.0",
    "stream": "5f0c3e2a9b8d4c1e8f7a6b5c4d3e9a21",
    "last_sequence": 42,
    "heartbeat_sec": 300
  }
}
```

Mọi payload đều có cùng object `labels` khi `provider` hoặc `service_name` được đặt.

**Chi tiết HTTP:**

| Thuộc tính | Giá trị |
|----------|-------|
| Method | `POST` |
| Content-Type | `application/json` |
| Scheme | Chỉ HTTPS: `webhook_url` phải bắt đầu bằng `https://`, và curl chạy với `--proto =https --proto-redir =https` |
| Timeout | 10 giây (`--max-time 10`) |
| Thử lại | `webhook_delivery = direct`: tối đa 3 lần (`--retry 3 --retry-connrefused --retry-max-time 60`) sau timeout, kết nối bị từ chối hoặc HTTP 408, 429, 500, 502, 503, 504, không bao giờ sau status khác như 401. Sau 60 giây không bắt đầu lần thử mới, và tiến trình con curl bị dừng sau 80 giây. Các kênh chat được thử lại theo cùng cách. Khi câu trả lời 2xx bị mất trên đường về, receiver nhận payload hai lần: hãy lọc trùng theo `event.id` |
| Response | `webhook_delivery = direct`: không được kiểm tra. Việc gửi là fire-and-forget nên status non-2xx không được ghi log. `pamsignal --test-alert` thì có kiểm tra (curl `-f`) và báo từng kênh là `ok` hoặc `FAILED`. `webhook_delivery = journal`: forwarder đọc status và gửi lại; xem [Gửi tin cậy](#gửi-tin-cậy-chế-độ-journal) |

**Xác thực (tùy chọn):**

Đặt `webhook_auth_header` trong `pamsignal.conf` để gửi một HTTP header tùy ý kèm theo mỗi POST:

```ini
webhook_url = https://siem.example.com/ingest/pamsignal
webhook_auth_header = Authorization: Bearer s3cr3t-token-here
```

Các pattern phổ biến:

| Receiver | Header |
|----------|--------|
| Bearer / OAuth | `Authorization: Bearer <token>` |
| Generic API key | `X-API-Key: <key>` |
| Splunk HEC | `Authorization: Splunk <token>` |
| Datadog Logs | `DD-API-KEY: <key>` |
| Wazuh API | `Authorization: Bearer <jwt>` |

Giá trị header được truyền cho curl qua một curl `-K` config file backed bởi memfd, nên secret không bao giờ xuất hiện trong `argv`, `/proc/<pid>/cmdline`, hay bất kỳ danh sách tiến trình nào. Chỉ hỗ trợ một header. Header phải có dạng `Name: value` và cần có `webhook_url`; giá trị chứa ký tự điều khiển (kể cả `\r` và `\n`), `"` hoặc `\` đều bị từ chối khi load config.

**Mutual TLS (tùy chọn, nâng cao):**

Đối với các môi trường đã có PKI (internal CA, cert-manager, SPIFFE, service-mesh issuance), pamsignal có thể xác thực với receiver bằng client certificate. Mạnh hơn xác thực bằng shared-secret: private key không bao giờ truyền qua mạng, và việc xoay vòng thông tin xác thực được giao cho pipeline cert-management.

```ini
webhook_url = https://siem.internal.example.com/ingest
webhook_client_cert = /etc/pamsignal/webhook-client.crt
webhook_client_key  = /etc/pamsignal/webhook-client.key
# Optional: only if the receiver's CA isn't in the system trust store
webhook_ca_bundle   = /etc/pamsignal/webhook-ca.pem
```

mTLS kết hợp cộng thêm với `webhook_auth_header`. Các operator có receiver như Wazuh API hay SIEM gateway doanh nghiệp thường yêu cầu cả hai (mTLS cho xác thực danh tính service ở tầng transport, Bearer cho rate-limit / multi-tenancy ở tầng ứng dụng).

**Yêu cầu vận hành:**

- `webhook_client_cert` và `webhook_client_key` phải được đặt cùng nhau; đặt một cái mà không có cái kia là lỗi load config.
- Cả ba key đều cần có `webhook_url`.
- `webhook_client_key` không được phép đọc bởi group hoặc other (bất kỳ bit đọc nào của group hoặc other đều là lỗi load config), và curl chạy dưới daemon user, nên key phải thuộc sở hữu của user đó: dùng `0600 pamsignal:pamsignal` (hoặc `0400`). Key `0640 root:pamsignal` sẽ bị từ chối.
- Cả ba đường dẫn đều được mở với `O_NOFOLLOW` (symlink bị từ chối) khi load config và phải tồn tại dưới dạng file thường thuộc sở hữu của `root` hoặc daemon user.
- Các giá trị đường dẫn chứa `\r`, `\n`, `"` hoặc `\` đều bị từ chối khi load config.
- Khóa mã hóa (protected bằng passphrase) không được hỗ trợ. Hãy dùng quyền filesystem, `systemd-creds`, hoặc mô hình secret injection của cert manager.
- Đường dẫn cert/key được đưa qua cùng curl config backed bởi memfd như auth header, nên chúng cũng không xuất hiện trong `argv`, giúp process listing của alert child ở mức tối thiểu.

### Các loại sự kiện

| `event.action` (ECS) | `pamsignal.event_type` | Khi nào | Severity | Token `enable_notification_type` |
|---|---|---|---|---|
| `session_opened` | `SESSION_OPEN` | PAM session mở ra (sshd / sudo / su / login) | 3 (info) | `session_open` |
| `session_closed` | `SESSION_CLOSE` | PAM session đóng lại | 3 (info) | `session_close` |
| `login_success` | `LOGIN_SUCCESS` | Xác thực SSH thành công (mật khẩu, public key hoặc keyboard-interactive) | 4 (notice) | `login_success` |
| `login_failure` | `LOGIN_FAILED` | Xác thực SSH thất bại (mật khẩu hoặc keyboard-interactive), hoặc `login` trên console thất bại | 5 (warning) | `login_failed` |
| `login_failure` (sudo/su) | `LOGIN_FAILED` | Thao tác sudo/su thất bại, **chỉ ghi journal** (không gửi cảnh báo chat theo từng sự kiện; được tính vào ngưỡng brute-force) | 5 (warning) | `login_failed` (chặn lọc riêng vẫn được áp dụng) |
| `brute_force_detected` | `BRUTE_FORCE_DETECTED` | Số lần thất bại từ một IP **hoặc** từ một actor nội bộ (sudo/su) vượt ngưỡng trong cửa sổ thời gian | 8 (alert) | `brute_force` |
| `login_after_failures` | `LOGIN_AFTER_FAILURES` | Một lần đăng nhập thành công từ IP có ít nhất `success_after_fail_threshold` lần thất bại gần đây: nhiều khả năng mật khẩu đã bị đoán trúng | 9 (critical) | `login_after_failures` |
| `sudo_command` | `SUDO_COMMAND` | sudo đã chạy một lệnh. **Chỉ gửi webhook**, không bao giờ lên chat; không có khi `sudo_command_detail = off` | 3 (info) | không có (không phải cảnh báo chat) |
| `sudo_denied` | `SUDO_DENIED` | sudo từ chối một lệnh | 8 (alert) | `sudo_denied` |
| `secret_on_command_line` | `SECRET_ON_COMMAND_LINE` | Một quy tắc bí mật khớp với dòng lệnh sudo | 5 (warning) | `secret_on_command_line` |
| `sudo_log_forged` | `SUDO_LOG_FORGED` | Một dòng log của sudo không đáng tin: một trường xuất hiện hai lần | 8 (alert) | `sudo_log_forged` |
| `ip_banned` | `IP_BANNED` | Fail2Ban ban một IP (cần [action pamsignal](./configuration.md#fail2ban)). **Chỉ gửi webhook**, không bao giờ lên chat | 3 (info) | không có (không phải cảnh báo chat) |
| `ip_unbanned` | `IP_UNBANNED` | Fail2Ban gỡ một lần ban. **Chỉ gửi webhook**, không bao giờ lên chat | 3 (info) | không có (không phải cảnh báo chat) |
| `login_from_banned_ip` | `LOGIN_FROM_BANNED_IP` | Một lần đăng nhập thành công từ một IP mà Fail2Ban vẫn đang ban, hoặc đã ban không quá `banned_ip_window_sec` trước đó | 9 (critical) | `login_from_banned_ip` |

Cột cuối cùng là token cần liệt kê trong `enable_notification_type` để nhận loại sự kiện đó dưới dạng cảnh báo chat. Mặc định (`all`, hoặc bỏ qua key) bật mọi loại. Bộ lọc kiểm soát việc gửi chat và, ở chế độ gửi mặc định `direct`, cả custom webhook; `journalctl -t pamsignal` ghi lại mọi sự kiện bất kể cài đặt. Với `webhook_delivery = journal`, webhook nhận mọi sự kiện trong bảng này, kể cả những lần sudo/su thất bại vốn không bao giờ báo qua chat. Xem [Configuration → Bộ lọc loại thông báo](./configuration.md#bộ-lọc-loại-thông-báo) để biết tham chiếu đầy đủ.

`pamsignal --test-alert` gửi thêm một payload không phải là phát hiện: `event.action` = `test_alert`, `event.category` = `["configuration"]`, `pamsignal.event_type` = `TEST_ALERT`, severity 3, chỉ gồm `@timestamp`, `event.*`, `host.hostname` và `labels` (nếu có) (xem ví dụ ở trên). Receiver có thể bỏ qua hoặc dùng nó để kiểm tra kết nối.

Với `webhook_heartbeat_post = 1`, daemon cũng POST một heartbeat ngay sau khi khởi động, rồi cứ mỗi `webhook_heartbeat_sec` giây (xem [Cấu hình → Heartbeat](./configuration.md#heartbeat)). Tùy chọn này mặc định tắt, nên receiver hiện có không nhận thêm payload nào. Với `webhook_delivery = journal`, forwarder gửi mọi heartbeat thay cho daemon, kèm thêm backlog của nó. Heartbeat có `event.kind` = `state` và `event.action` = `heartbeat`, và không có `user`, `source`, `process`, `event.outcome` hay `event.severity`. Hãy lưu nó tách khỏi timeline sự kiện. Nó trả lời hai câu hỏi:
- **Máy còn báo về không?** Không có heartbeat quá hai chu kỳ nghĩa là daemon, máy hoặc đường mạng đã ngừng; có heartbeat mà không có sự kiện nghĩa là máy đang yên tĩnh.
- **Có sự kiện bị mất không?** `pamsignal.last_sequence` là `EVENT_SEQUENCE` cuối cùng trong journal của lần khởi động này (`pamsignal.stream`). Với `webhook_delivery = journal`, mọi sự kiện mang `event.sequence` của nó, nên hãy so hai giá trị này (xem [Gửi tin cậy](#gửi-tin-cậy-chế-độ-journal)). Ở chế độ `direct` payload không mang sequence; khi đó hãy so với journal.

Heartbeat không bao giờ được gửi lên kênh chat, và `enable_notification_type` cùng `alert_cooldown_sec` không áp dụng cho nó.

### Gửi tin cậy (chế độ journal)

Với `webhook_delivery = journal`, webhook được journal forwarder `pamsignal-forward.service` cấp dữ liệu (xem [Configuration → Cách gửi webhook](./configuration.md#cách-gửi-webhook)). Nó POST từng entry một, chờ câu trả lời và gửi lại cho đến khi receiver nhận, nên một receiver đang sập, đang restart hay quá tải không mất gì: khi quay lại, nó nhận phần tồn đọng theo đúng thứ tự. Payload giống các payload ở trên, cộng thêm:

- **`event.sequence`**: số thứ tự của sự kiện trong stream của nó, `1`, `2`, `3`, ... Heartbeat và `delivery_gap` không có.
- **`pamsignal.stream`**: ID ngẫu nhiên của lần khởi động daemon đã ghi sự kiện. Giá trị mới nghĩa là daemon vừa restart, và sequence của nó bắt đầu lại từ `1`.
- **`pamsignal.forwarder`** (chỉ ở heartbeat): `backlog`, số entry đang chờ phía sau heartbeat này (đếm tới 10000), và `oldest_age_sec`, heartbeat này đã được ghi cách đây bao lâu. Tuổi lớn nghĩa là forwarder đang đuổi theo sau một lần gián đoạn.

Receiver nên làm gì:

1. **Chống trùng theo `(host.hostname, event.id)`.** Việc gửi đảm bảo ít nhất một lần: một entry được gửi lại khi forwarder dừng giữa lúc receiver trả lời và lúc lưu vị trí. Với bản trùng cũng hãy trả `2xx`.
2. **Theo dõi sequence theo `(host.hostname, pamsignal.stream)`.** Sequence 41 rồi tới 44 trong cùng một stream nghĩa là thiếu hai sự kiện. `pamsignal.last_sequence` của một heartbeat lớn hơn sequence cao nhất đã nhận nghĩa là thiếu sự kiện ở cuối stream.
3. **Theo dõi heartbeat.** Không có heartbeat trong hơn hai khoảng `pamsignal.heartbeat_sec`: daemon, forwarder, host hoặc đường mạng đang có vấn đề.
4. **Trả về status nói đúng chuyện đã xảy ra.** `2xx` nghĩa là đã lưu. `400`, `413`, `415` hoặc `422` nghĩa là "payload này sai, đừng bao giờ gửi lại": forwarder ghi một cảnh báo và đi tiếp. Mọi status khác, kể cả `401`, `403`, `404`, `429` và `5xx`, khiến forwarder gửi lại đúng payload đó (1 giây, nhân đôi tới 5 phút, hoặc sau `Retry-After` giây), và các entry phía sau phải chờ.

Các receiver ví dụ bằng [Python](examples/python-webhook.md#sự-kiện-trùng-lặp-và-bị-thiếu) và [Node.js](examples/nodejs-webhook.md#sự-kiện-trùng-lặp-và-bị-thiếu) làm cả bốn việc này, và liệt kê các số bị thiếu của từng stream qua API chỉ đọc của chúng.

Khi journal không còn giữ entry mà forwarder đã dừng lại (journald đã rotate hoặc vacuum nó trong một lần gián đoạn dài, hoặc journal volatile đã mất khi reboot), forwarder tiếp tục từ entry cũ nhất còn lại và gửi trước một sự kiện `delivery_gap`:

```json
{
  "@timestamp": "2026-03-29T15:02:11+0000",
  "event": {
    "id": "gap-0b4c2f1e9a8d4c7b6e5f4a3b2c1d0e9f-00000000000004d2",
    "action": "delivery_gap",
    "category": ["process"],
    "kind": "state",
    "module": "pamsignal",
    "dataset": "pamsignal.events"
  },
  "host": {"hostname": "web-01"},
  "pamsignal": {
    "event_type": "DELIVERY_GAP",
    "reason": "cursor_vacuumed",
    "after": "2026-03-27T09:14:05+0000",
    "until": "2026-03-29T06:00:12+0000"
  }
}
```

`after` là thời điểm entry cuối cùng đã gửi xong được ghi, còn `until` là thời điểm entry cũ nhất còn trong journal được ghi: các sự kiện nằm giữa hai mốc này có thể đã mất. Sequence number cho biết chính xác là những sự kiện nào. `reason` là `cursor_vacuumed`, hoặc `cursor_unreadable` khi chính vị trí đã lưu không đọc được (khi đó không có `after` và forwarder bắt đầu lại từ boot hiện tại).

### Tham chiếu trường (ECS webhook JSON)

| Đường dẫn | Kiểu | Có mặt trong | Mô tả |
|---|---|---|---|
| `@timestamp` | string | Tất cả | ISO 8601 với timezone offset |
| `event.id` | string | Tất cả trừ test alert | ID ổn định của sự kiện; cùng một sự kiện gửi hai lần có cùng ID. Các phát hiện kết thúc bằng `-bf` (brute force), `-laf` (đăng nhập sau nhiều lần thất bại) hoặc `-ban` (đăng nhập từ IP đã bị ban), `secret_on_command_line` kết thúc bằng `-sec`. Trùng với trường journal `EVENT_ID` |
| `event.sequence` | integer | Chế độ journal: tất cả trừ heartbeat và `delivery_gap` | Số thứ tự của sự kiện trong stream của nó (`pamsignal.stream`), bắt đầu từ 1. Trùng với trường journal `EVENT_SEQUENCE` |
| `event.action` | string | Tất cả | Một trong các giá trị trong bảng trên, `test_alert`, `heartbeat`, hoặc `delivery_gap` |
| `event.category` | array&lt;string&gt; | Tất cả | `"authentication"` đứng đầu; session thêm `"session"`, brute-force và login-after-failures thêm `"intrusion_detection"`. Test alert chỉ có `"configuration"`, heartbeat và `delivery_gap` chỉ có `"process"`. Sự kiện sudo: `["process"]` cho `sudo_command` và `secret_on_command_line`, `["authentication","intrusion_detection"]` cho `sudo_denied`, `["process","intrusion_detection"]` cho `sudo_log_forged`. Fail2Ban: `["network","intrusion_detection"]` cho `ip_banned` và `ip_unbanned`, `["authentication","intrusion_detection"]` cho `login_from_banned_ip` |
| `event.kind` | string | Tất cả | `"event"` cho quan sát, `sudo_command`, `ip_banned`, `ip_unbanned` và test alert, `"alert"` cho brute-force, login-after-failures, `login_from_banned_ip` và các sự kiện sudo còn lại, `"state"` cho heartbeat và `delivery_gap` |
| `event.outcome` | string | Tất cả trừ heartbeat và `delivery_gap` | `"success"`, `"failure"` hoặc `"unknown"` (brute-force, `ip_banned`, `ip_unbanned`) |
| `event.severity` | integer | Tất cả trừ heartbeat và `delivery_gap` | 3=info, 4=notice, 5=warning, 8=alert, 9=critical |
| `event.module` | string | Tất cả | Luôn là `"pamsignal"` |
| `event.dataset` | string | Tất cả | Luôn là `"pamsignal.events"` |
| `host.hostname` | string | Tất cả | Hostname của server |
| `user.name` | string | Tất cả trừ test alert, heartbeat, `delivery_gap`, `ip_banned` và `ip_unbanned` | Tên người dùng từ thông điệp PAM; với brute-force nội bộ là actor |
| `user.target.name` | string | Brute-force nội bộ, sự kiện sudo trừ `sudo_log_forged` | Tài khoản mà actor cố leo thang lên, hoặc tài khoản sudo dùng để chạy lệnh |
| `service.name` | string | Login, session, brute-force nội bộ, login-after-failures, `login_from_banned_ip`, sự kiện sudo | PAM service: `sshd`, `sudo`, `su`, `login`, `other`; luôn là `sudo` với sự kiện sudo |
| `source.ip` | string | Login, brute-force từ xa, login-after-failures, `ip_banned`, `ip_unbanned`, `login_from_banned_ip` | Remote IP (được xác thực qua `inet_pton`); chuỗi rỗng khi dòng log không có IP (ví dụ `login` nội bộ thất bại) |
| `source.port` | integer | Login, login-after-failures, `login_from_banned_ip` | Remote port (0 khi không rõ) |
| `process.pid` | integer | Tất cả trừ test alert, heartbeat, `delivery_gap`, `ip_banned` và `ip_unbanned` | Process ID: sshd session đang chạy cho `login_success`/`session_opened`, auth child (đã kết thúc) cho các trường hợp thất bại và brute-force |
| `process.user.id` | string | Login, session, sự kiện sudo | UID của tiến trình được PAM xử lý; với sự kiện sudo là user đã chạy sudo |
| `process.executable` | string | Sự kiện sudo trừ `sudo_log_forged` | Chương trình sudo đã chạy hoặc từ chối, theo đường dẫn sudo đã phân giải (`/usr/bin/apt`) |
| `process.command_line` | string | Sự kiện sudo, `sudo_command_detail` là `redacted` hoặc `full` | Chương trình và tham số, với bí mật khớp quy tắc được thay bằng `[REDACTED]` ở mức `redacted` |
| `process.working_directory` | string | Giống `process.command_line` | `PWD=` của sudo |
| `pamsignal.event_type` | string | Tất cả | Tên sự kiện viết hoa (`SESSION_OPEN`, `LOGIN_FAILED`, `BRUTE_FORCE_DETECTED`, `LOGIN_AFTER_FAILURES`, `TEST_ALERT`, `HEARTBEAT`, `DELIVERY_GAP`, ...). Vẫn được gửi trong mọi payload |
| `pamsignal.actor` | string | Session opened (nếu có) | Tài khoản đã đăng nhập vào phiên mà `sudo`/`su` chạy từ đó, thường là người đã chạy lệnh (xem lưu ý về `su` ở phần định dạng văn bản chat phía trên). `user.name` vẫn là user của session. Không có mặt khi trùng với `user.name` (một lần đăng nhập SSH), với đăng nhập console (`LOGIN`), hoặc khi pam_unix không ghi tên |
| `pamsignal.auth_method` | string | Login, login-after-failures, `login_from_banned_ip` | `password`, `publickey`, `keyboard-interactive` hoặc `unknown` |
| `pamsignal.ssh_key.type` | string | Login và `login_from_banned_ip` bằng public key, khi sshd có ghi key | Loại key theo cách sshd gọi: `ED25519`, `RSA`, `ECDSA`, `ECDSA-SK`, `ED25519-SK`, hoặc các loại đó kèm `-CERT` với certificate |
| `pamsignal.ssh_key.fingerprint` | string | Như `pamsignal.ssh_key.type` | `SHA256:` và 43 ký tự base64 (`MD5:` và hex khi đặt `FingerprintHash md5`), giống kết quả của `ssh-keygen -lf` |
| `pamsignal.attempts` | integer | Brute-force | Số lần thất bại đã vượt ngưỡng |
| `pamsignal.failures` | integer | Login-after-failures | Độ dài chuỗi lần thất bại xảy ra ngay trước lần đăng nhập thành công |
| `pamsignal.window_sec` | integer | Brute-force + Login-after-failures | Cửa sổ thời gian đã cấu hình |
| `pamsignal.fail2ban.jail` | string | `ip_banned`, `ip_unbanned`, `login_from_banned_ip` | Jail của Fail2Ban (chữ cái, chữ số, `-`, `_`, `.`) |
| `pamsignal.fail2ban.failures` | integer | `ip_banned`, khi được báo | Số lần thất bại Fail2Ban đã đếm trước khi ban; 0 với một lệnh `fail2ban-client set <jail> banip` thủ công |
| `pamsignal.fail2ban.bantime_sec` | integer | `ip_banned`, khi được báo | Thời lượng ban tính bằng giây, `-1` với lần ban vĩnh viễn |
| `pamsignal.fail2ban.restored` | boolean | `ip_banned` | `true` khi Fail2Ban ban lại IP lúc nó khởi động |
| `pamsignal.fail2ban.banned_at` | string | `login_from_banned_ip`, khi biết được | Thời điểm lần ban bắt đầu, theo ISO 8601 |
| `pamsignal.fail2ban.still_banned` | boolean | `login_from_banned_ip` | `true` khi lần ban vẫn còn hiệu lực vào lúc đăng nhập |
| `pamsignal.fail2ban.ended_at` | string | `login_from_banned_ip`, khi lần ban đã kết thúc | Thời điểm unban, hoặc lúc hết thời hạn ban, theo ISO 8601 |
| `pamsignal.fail2ban.window_sec` | integer | `login_from_banned_ip` | Giá trị `banned_ip_window_sec` đang áp dụng |
| `pamsignal.version` | string | Heartbeat | Version của daemon |
| `pamsignal.stream` | string | Heartbeat; chế độ journal: tất cả trừ `delivery_gap` | ID ngẫu nhiên của lần khởi động daemon đã ghi sự kiện; giá trị mới nghĩa là daemon vừa restart |
| `pamsignal.last_sequence` | integer | Heartbeat | `EVENT_SEQUENCE` cuối cùng trong journal đã cấp trong stream này, 0 khi chưa có sự kiện nào |
| `pamsignal.heartbeat_sec` | integer | Heartbeat | Khoảng thời gian đang áp dụng, để receiver biết khi nào chờ heartbeat tiếp theo |
| `pamsignal.forwarder.backlog` | integer | Heartbeat, chế độ journal | Số entry đang chờ phía sau heartbeat này lúc nó được gửi, đếm tới 10000 |
| `pamsignal.forwarder.oldest_age_sec` | integer | Heartbeat, chế độ journal | Số giây kể từ khi heartbeat này được ghi; forwarder đang chậm bao xa |
| `pamsignal.reason` | string | `delivery_gap`, `sudo_denied` | `delivery_gap`: `cursor_vacuumed` hoặc `cursor_unreadable`. `sudo_denied`: `not_in_sudoers`, `command_not_allowed` hoặc `not_allowed_on_host` |
| `pamsignal.sudo.detail` | string | Sự kiện sudo | Mức `sudo_command_detail` lúc ghi sự kiện (`off` được gửi là `program`) |
| `pamsignal.sudo.tty` | string | Sự kiện sudo, khi sudo có ghi | Terminal (`pts/0`); không có khi sudo chạy không có terminal (cron, `ssh host sudo ...`) |
| `pamsignal.sudo.env` | string | Giống `process.command_line`, khi có truyền biến | Các biến truyền trên dòng lệnh sudo (`sudo VAR=value cmd`) |
| `pamsignal.sudo.truncated` | boolean | Sự kiện sudo, khi có phần bị cắt | `true` khi một trường dài hơn mức PAMSignal giữ lại, hoặc dòng dài hơn 16 KB |
| `pamsignal.secret_rules` | array&lt;string&gt; | Sự kiện sudo, khi có quy tắc khớp | Tên các quy tắc bí mật đã khớp (`secret_option`, `secret_variable`, `auth_header`, `url_credential`, `user_password`, `known_token`); không bao giờ là giá trị |
| `pamsignal.after` | string | `delivery_gap`, khi biết | Thời điểm ISO 8601 của entry cuối cùng đã gửi xong |
| `pamsignal.until` | string | `delivery_gap`, khi biết | Thời điểm ISO 8601 của entry cũ nhất còn trong journal |
| `labels.provider` | string | Tất cả, khi được đặt | Giá trị config `provider` |
| `labels.service_name` | string | Tất cả, khi được đặt | Giá trị config `service_name` |

### Tương thích SIEM

ECS payload có thể dùng ngay với:

- **Elastic SIEM**: schema là native; không cần remapping
- **Wazuh**: template wazuh-indexer nhận trực tiếp các sự kiện dạng ECS
- **Sumo Logic, Datadog, Graylog, Loki**: schema linh hoạt; index bất kỳ JSON nào bạn gửi

Cần một bước mapping một lần (Vector / Logstash / Filebeat processor, hoặc pipeline riêng của SIEM) cho:

- **Splunk**: cài [Add-on for Elastic Common Schema] để ánh xạ ECS sang Splunk CIM, hoặc POST lên HEC và viết một Splunk macro tuân theo CIM
- **Microsoft Sentinel**: viết một [KQL parse function](https://learn.microsoft.com/azure/sentinel/normalization-about-parsers) dịch ECS sang ASIM
- **AWS Security Hub**: dịch sang [ASFF] trước khi chuyển tiếp

Đối với các SIEM doanh nghiệp cũ ưa dùng CEF (ArcSight) hoặc LEEF (IBM QRadar), dùng Vector hoặc Logstash để remap các trường ECS. (Chế độ output CEF native nằm trong roadmap nếu có đủ nhu cầu.)

[Add-on for Elastic Common Schema]: https://splunkbase.splunk.com/app/4848
[ASFF]: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html

### Kiến trúc production

Hầu hết SIEM production không nhận webhook trực tiếp. Luồng thông thường là:

```
pamsignal --HTTPS--> ingest layer (Vector / Fluent Bit / Logstash) --> SIEM
```

pamsignal chỉ gửi tới URL `https://`, nên ingest layer phải terminate TLS bằng một certificate mà curl tin cậy (trust store của hệ thống, hoặc `webhook_ca_bundle`). Ví dụ cấu hình Vector nhận từ pamsignal và chuyển tiếp đến Elastic:

```toml
[sources.pamsignal]
type = "http_server"
address = "0.0.0.0:8443"
encoding = "json"
tls.enabled = true
tls.crt_file = "/etc/vector/tls/server.crt"
tls.key_file = "/etc/vector/tls/server.key"

[sinks.elastic]
type = "elasticsearch"
inputs = ["pamsignal"]
endpoints = ["https://es.example.com:9200"]
api_version = "v8"
```

Cùng pattern này áp dụng cho bất kỳ SIEM nào không dùng ECS: thêm bước `transforms.remap` giữa source và sink để đổi tên trường.

## Cơ chế cách ly cảnh báo hoạt động như thế nào

Xem [Architecture: Alert isolation model](./architecture.md#mô-hình-cô-lập-cảnh-báo) để có giải thích đầy đủ. Tóm tắt:

1. Sự kiện **luôn được ghi vào journal trước** (bản ghi cốt lõi được lưu trữ)
2. Tiến trình cha `fork()` một tiến trình con
3. Tiến trình con `execv("/usr/bin/curl", ...)` gửi HTTPS request
4. Tiến trình cha tiếp tục event loop ngay lập tức mà không chờ đợi
5. Nếu tiến trình con bị crash hoặc mạng bị ngắt, tiến trình cha không bị ảnh hưởng
6. Không có HTTP library nào tồn tại trong tiến trình cha
