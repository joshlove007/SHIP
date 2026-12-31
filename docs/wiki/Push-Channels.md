# Push channels

Besides email, SHIP can send **recovery codes and security notices to phones** through a push service. Admins turn on
the services they want; each user adds their own destination in My profile and confirms it with a code before it counts.

A push is either a one-time code you type in or a security notice to read. It isn't a tap-to-approve prompt, and a
pushed code isn't a second factor at sign-in.

| Service | What admins set | What users enter |
|---|---|---|
| **ntfy** (ntfy.sh or your own server) | The server, and an access token if it needs one to publish | A topic they make up (12 or more letters and digits) and subscribe to in the ntfy app |
| **Gotify** (your own server) | The server | An application token from that server |
| **Pushover** | Your application's token | Their 30-character user key |
| **Telegram** | A bot's name and its token from BotFather | Their chat id, after starting a chat with the bot |
| **Signal** (through [signal-cli-rest-api](https://github.com/bbernhard/signal-cli-rest-api)) | Its address and the number registered there | Their own number |

## 1. Turn on a channel

**Settings › Push channels**:

1. Turn on the service, for example **Use ntfy**, and set its **Server** (ntfy defaults to `https://ntfy.sh`).
2. Enter its token if it needs one. Tokens are write-only: encrypted on the DC, never shown again, and tied to the server
   they were entered for (changing the server means entering the token again).
3. Servers on your LAN (10.x, 172.16-31.x, 192.168.x and the like) need **Allow servers on a private network**; plain
   `http://` is only allowed there.
4. **Send security notices there too** (on by default) also sends notices such as "your password was changed".
5. Save.

![Push channels in Settings](images/settings-push-channels.png)

SHIP only ever connects to the servers set here (and the fixed Pushover and Telegram APIs), never to an address a user
typed, and never to loopback or link-local addresses.

## 2. Let people reset a password with it

In **Settings › Forgotten passwords**, set **Code by push notification** to **Optional** (or **Required**) for everyone,
or in a recovery profile. **Forgot password** then offers "Get a code on my phone instead". See
[Password recovery and registration](Password-Recovery-and-Registration.md).

## 3. What users do

1. **My profile › Sign-in & recovery › Push notifications › Set up.**
2. Pick the service, enter the topic, token, key, chat id or number, and choose **Send a code**.
3. Type the code that arrives on the phone. Only then does the channel count.

![Setting up ntfy in My profile](images/me-push-setup.png)

SHIP never shows a destination in full (My profile shows something like `jos…`) and stores it encrypted, tied to the
account. If the server changes later, users confirm their channel again.

## Troubleshooting

- Messages don't arrive: **Send a code** in My profile shows whether the service accepted it. On the DC, events 6400 to
  6429 say what happened, for example 6422 (a token saved for another server) or 6424 (a token file that can't be read).
- Every setting and the security details: [broker.md](https://github.com/joshlove007/SHIP/blob/main/docs/broker.md#pushchannels-codes-and-notices-on-the-phone).
