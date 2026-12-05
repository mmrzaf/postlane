# Sending application mail (OTP, receipts, invoices)

Postlane accepts mail from your backend over authenticated SMTP submission and
reports what happened to it through a small read-only HTTP endpoint. There is
no HTTP send endpoint and there are no webhooks in 1.0.0: one ingestion path
keeps validation, abuse limits and DKIM signing in one place.

## 1. Create an application account

```sh
postlane app create --username billing --address billing@example.com --name "Billing" --ttl 10m
postlane app credential create billing production
```

The credential is printed once, as `plk_<keyid>_<secret>`. Only a SHA-256 of
the secret is stored. An application account cannot sign in to webmail, has no
mailbox login and may send only from its own addresses. Credentials are
revoked independently, so rotating one backend never touches another:

```sh
postlane app credential list billing
postlane app credential revoke billing <KEY_ID>
```

A revoked credential stops working at the next message, including on a
connection that is already open (SMTP answers `421 4.7.0` and closes).

`--ttl` is the message lifetime. A message still undelivered after that time
ends as `expired` and **no bounce is generated**, because a late one-time code
is worse than none.

## 2. Submit over SMTP

Connect to the submission port (587, STARTTLS) or 465, authenticate with
`AUTH PLAIN` or `AUTH LOGIN` using the account name and the `plk_` token as the
password, and send as normal. Application mail is queued ahead of ordinary
user mail.

Always set your own `Message-ID`, derived from something stable such as the
order or code id, and unique per message. Postlane treats `(account,
Message-ID)` as the identity of a message and remembers what you submitted
(sender, recipients and bytes):

- **Same Message-ID, identical submission** (your client retrying after a
  timeout): accepted, nothing is queued twice, and the original trace id is
  returned.
- **Same Message-ID, anything different** (another recipient, another body, for
  example a template that reuses one id): refused with
  `550 5.6.0 Message-ID was already used for a different message`, and nothing
  is queued. This is deliberate: acknowledging it would silently drop the new
  message. Fix the id generation.

This memory lasts as long as the message is retained. A duplicate queues
nothing and gives its sending budget back, so retrying after a timeout does not
eat into your limit.

Python:

```python
import smtplib
from email.message import EmailMessage

msg = EmailMessage()
msg["From"] = "billing@example.com"
msg["To"] = "customer@example.net"
msg["Subject"] = "Your code"
msg["Message-ID"] = "<otp-7731@example.com>"
msg.set_content("123456")
with smtplib.SMTP("mail.example.com", 587) as s:
    s.starttls()
    s.login("billing", "plk_..._...")
    s.send_message(msg)
```

Node (nodemailer):

```js
const t = nodemailer.createTransport({ host: "mail.example.com", port: 587, requireTLS: true,
  auth: { user: "billing", pass: process.env.POSTLANE_TOKEN } });
await t.sendMail({ from: "billing@example.com", to: "customer@example.net", subject: "Your code",
  text: "123456", messageId: "<otp-7731@example.com>" });
```

Go (`net/smtp`):

```go
auth := smtp.PlainAuth("", "billing", os.Getenv("POSTLANE_TOKEN"), "mail.example.com")
err := smtp.SendMail("mail.example.com:587", auth, "billing@example.com",
	[]string{"customer@example.net"}, msg) // msg includes a Message-ID header
```

PHP (PHPMailer): set `SMTPSecure = 'tls'`, `Port = 587`, `Username = 'billing'`,
`Password = getenv('POSTLANE_TOKEN')`, and `MessageID = '<otp-7731@example.com>'`.

Treat `4xx` as "retry the same message with the same Message-ID" and `5xx` as
"do not retry". `451 4.7.0` means the account is over its sending budget.

## 3. Ask what happened

Most SMTP libraries never show you the server's final reply, but they all know
the Message-ID you set, so look the message up by that:

```sh
curl -H "Authorization: Bearer $POSTLANE_TOKEN" \
  "https://mail.example.com/api/v1/messages?message_id=otp-7731@example.com"
```

Angle brackets are optional. If your client does expose the final reply, the
trace id is its last word (`250 2.0.0 Queued as <trace_id>`) and
`GET /api/v1/messages/<trace_id>` returns the same document. The response
lists each envelope recipient:

| state | meaning |
| --- | --- |
| `queued` | accepted, waiting for its first attempt |
| `attempting` | an attempt is in progress |
| `deferred` | the remote side asked us to retry; `next_attempt_at`, `last_smtp_code` and `last_response` say why and when |
| `remotely_accepted` | the recipient's mail server accepted the message over SMTP |
| `failed` | permanently rejected, or retries were exhausted |
| `expired` | the message lifetime passed before delivery; no bounce was sent |
| `delivered_locally` | the recipient is a mailbox on this server (a mailbox copy exists) |
| `unknown` | the delivery history for this recipient was removed by retention |

`remotely_accepted` is the strongest statement Postlane can make. It does not
mean the message reached an inbox rather than a spam folder, and nothing here
reports opens or reads. Only the account that submitted a message can read its
status; anyone else gets `404`. The endpoint has its own rate limits, separate from
webmail sign-in: repeated bad tokens block that IP from the API for five
minutes, and each account may make 1200 requests a minute. Webmail sessions are not accepted by this
endpoint.

## 4. What Postlane keeps

An application account has no mailbox anyone reads, so Postlane keeps no Sent
copy for it, charges it no mailbox quota, and sends it no bounce when delivery
fails permanently (a bounce there would sit unseen). The delivery status above
is how your backend learns of a failure. The message record and its status are
removed by the retention job once the delivery history is purged, after which
the lookup returns `404`; poll within your retention window.

## 5. Budgets and monitoring

Application accounts have their own sending budgets,
`POSTLANE_OUTBOUND_APP_MESSAGE_RATE` and `POSTLANE_OUTBOUND_APP_RECIPIENT_RATE`
(per hour by default), separate from and larger than the limits for people.
Alert on `postlane_delivery_oldest_due_transactional_seconds`: it is how long
the longest-waiting runnable application message has been overdue, and it
should sit near zero.
