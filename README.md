# camoureq

HTTP requests that look like Chrome or Firefox on the wire. Free to use on its own; with a
[CaptchaKraken](https://captchakraken.com/signin?from=camoureq) key and a proxy it can also get past
Cloudflare, DataDome, AWS WAF, PerimeterX and Imperva challenges (**beta**).

- **The browser's handshake.** Every request carries the TLS ClientHello and HTTP/2 settings of a real
  Chrome or Firefox release, with its headers in its order, compressed the way it compresses them.
- **HTTP/3 as the browser speaks it.** A site that offers HTTP/3 gets the browser's QUIC handshake,
  transport parameters and HTTP/3 SETTINGS, directly or through a SOCKS5 proxy.
- **A real visitor.** The browser and operating system are drawn with
  [browserforge](https://github.com/daijro/browserforge) as often as real users have them, and the
  handshake is always the one of the version the user agent names.
- **Current.** Sessions use the newest version of each browser that enough real visitors have. What it
  sends is learned from those visitors and ships in camoureq's next release.
- **Challenges recognised by vendor.** Cloudflare, DataDome, AWS WAF, PerimeterX and Imperva are
  detected and can be solved; Akamai and Kasada are detected.

```
pip install camoureq
```

Python 3.10 or newer, on Linux (x86_64, arm64) or macOS (arm64).

camoureq's transport began as a copy of [httpcloak](https://github.com/sardanioss/httpcloak) by
[sardanioss](https://github.com/sardanioss), MIT. See [Credits](#credits).

## Quickstart

```python
import camoureq

with camoureq.Session(proxy="http://user:pass@proxy.example:8000") as s:
    r = s.get("https://www.example.com/products")
    print(r.status_code, r.blocked, r.vendor)
```

A `Session` works like `requests.Session`: `get`, `post` and `request` take `params`, `headers`,
`data`, `json` and `allow_redirects`, and the response has `status_code`, `headers`, `content`, `text`,
`json()` and `raise_for_status()`; `s.cookies` holds the cookies sites set. These attributes are
camoureq's own:

- `blocked`: the site's content is not in this response, a challenge or block page is.
- `vendor`: the anti-bot vendor that answered (`cloudflare`, `datadome`, `imperva`, `akamai`,
  `perimeterx`, `aws_waf`, `kasada`), or `None`.
- `protocol`: `h1`, `h2` or `h3`, what the response came over.

Without a CaptchaKraken key a challenge comes back as it is, with `blocked=True`. A site or proxy that
cannot be reached raises `camoureq.RequestError`; every error camoureq itself reports about a request is
a `camoureq.CamoureqError`. The proxy is optional: `camoureq.Session()` connects directly. Give each
thread its own session.

## Solving challenges (beta)

```python
import camoureq

with camoureq.Session(proxy="http://user:pass@proxy.example:8000", captchakraken_key="ck_live_your_key") as s:
    r = s.get("https://www.example.com/products")
    print(r.status_code, r.solved, r.vendor)
```

Some sites let a visitor in only after a browser has passed their challenge. When a response is such a
challenge, CaptchaKraken opens a fresh, temporary browser that connects **through your proxy**, passes or
solves the challenge there and hands back the clearance: the cookies, the user agent and the browser
version they were earned with. camoureq switches to that version's handshake, replays the clearance and
sends the request once more. `solved` is `True` on the response that got through.

The browser is there for the challenge only. camoureq does not run a page's JavaScript, so a site that
builds its content in the browser gives you its HTML as served, before any script has run.

- **The key and the proxy go together.** CaptchaKraken has no proxies of its own, so a key without a
  proxy raises `camoureq.ProxyRequired` when the session is created. The proxy must be reachable from the
  internet: one on `localhost` or a private network cannot be used.
- **HTTP and SOCKS5 proxies both work, with or without a login.**
- **Clearances are kept per site and exit IP**, because a cookie is bound to the address it was earned
  from. Share a `camoureq.ClearanceCache()` between sessions (`cache=`) to share their solves; give a
  sticky proxy's address as `exit_ip=` so a new session uses them before its first solve.
- **A failed solve does not raise.** The response stays `blocked`, and `solve_error` carries
  CaptchaKraken's error code (`ERROR_CAPTCHA_UNSOLVABLE`, `ERROR_PROXY_BANNED`,
  `ERROR_NO_SLOT_AVAILABLE`). A problem with the key, the balance or the proxy raises
  `camoureq.CaptchaKrakenError`.
- A proxy this machine reaches by a private address can still be used if the internet reaches the
  same exit another way: pass that address as `solver_proxy=`.
- `solver=camoureq.CaptchaKraken(key=..., timeout=..., poll_interval=...)` takes the place of
  `captchakraken_key=` to set those options.
- Cloudflare, DataDome, AWS WAF, PerimeterX and Imperva challenges are sent to be solved. Akamai and
  Kasada are detected only: no solve is attempted, and nothing is charged. The same goes for a page that
  blocks the visitor outright and offers no challenge.

Sign up for a key at [captchakraken.com](https://captchakraken.com/signin?from=camoureq).

## Managed mode (coming soon)

With `managed=True` camoureq will handle the captcha token and the proxy for you. It launches with
CamouBrowser Pro; until then it raises `camoureq.ManagedComingSoon`. Join the waitlist for a little gift:
[camoubrowser.com](https://camoubrowser.com).

## HTTP/3

The browsers reach a site over TCP first and move to HTTP/3 once a response offers it in an `Alt-Svc`
header; camoureq does the same, from the next request to that site on. Over QUIC it sends what the browser
sends: its QUIC ClientHello, shuffled on every connection as the browser shuffles it, its transport
parameters, its Initial packets cut up and laid out the browser's way, its HTTP/3
SETTINGS and its request headers. If the HTTP/3 connection fails, the request goes over TCP and the site
stays on TCP for five minutes.

QUIC runs over UDP, which an HTTP proxy cannot carry. Through a SOCKS5 proxy (`socks5://` or
`socks5h://`) HTTP/3 goes through the proxy's UDP relay. Through an HTTP proxy the session stays on
TCP, and a response from a site that offers HTTP/3 says so in `http3_unavailable`.

## Who the session is

A session is one desktop Chrome or Firefox user. The browser and operating system are drawn with
browserforge as often as real users have them; the version is the newest that enough real visitors were
seen with on that system. `browser=` (`"chrome"`, `"firefox"` or an exact version) and `os=`
(`"windows"`, `"macos"` or `"linux"`) fix them. `locale=` (default `"en-US"`) is the language the user
reads first, and sets `Accept-Language` as the browsers build it. The handshake is the same on every
desktop operating system, as the browsers' is.

With a solver the session is always Firefox, because CaptchaKraken earns its clearances with it. After a
solve the session takes the user agent and the version the clearance was earned with; `s.user_agent` and
`s.browser` are the ones it sends.

## Browser versions

`camoureq.BROWSERS` lists the versions camoureq can send; `camoureq.Session(browser="firefox-159.0")`
picks one. A solution earned with a version it does not have raises `camoureq.UnsupportedBrowser`
before its cookie is replayed: a clearance sent with another version's handshake is refused on every
request, so the fix is a newer camoureq.

The fingerprints are in `camoureq/fingerprints/`, and each says where it is from: a recording of the
browser's own release build (for Firefox 159.0 and older, the Camoufox build of that version), or such a
recording with what visitors on a newer version were seen to send differently. A recording that disagrees
with what browserforge saw real devices on that version send is rejected. The test suite holds the
library's own handshake to them field by field. Over HTTP/2: every ClientHello field, JA3, JA4, the GREASE
ECH extension, the Akamai HTTP/2 fingerprint, the SETTINGS, window update and stream priority, the stream
numbers and their window updates, and the header names, order and compression. Over HTTP/3: JA4 and every
ClientHello field, the transport parameters and their order, the connection ID and packet number lengths,
the size and layout of the Initial packets, the SETTINGS and the header names, order and compression. What
a browser draws anew for every connection, such as Chrome's order of extensions, camoureq draws too.

Header compression is a fingerprint of its own, which JA3, JA4 and Akamai's do not cover: two clients can
send the same headers and still write them differently. camoureq writes them by the rules of the browser's
own compressor: which entry of the table a name refers to, what is indexed and what never is, when a value
is Huffman coded, and how frames are cut.

Known differences from the browsers, none of them part of a JA3, JA4 or Akamai fingerprint:

- When an HTTP/2 server sets a header table size, camoureq may acknowledge it one request later than
  Firefox.
- Over HTTP/2 a `POST` body goes in frames of the browser's largest size; Firefox mixes in smaller ones.
- Headers you add, a `POST`'s among them, go after the browser's own instead of where the browser puts them.
- To a plain `http://` address camoureq sends the headers of an `https://` one; the browsers leave some out.

## Credits

camoureq's transport began as a copy of [httpcloak](https://github.com/sardanioss/httpcloak) by
[sardanioss](https://github.com/sardanioss), MIT. It was copied, not forked, and changed here to send
the browsers' handshakes over HTTP/2 and HTTP/3; it also carries sardanioss's fork of
[quic-go](https://github.com/sardanioss/quic-go), MIT. `NOTICE` says what was copied, from which commit,
and lists the licences of everything compiled into the wheel.

User agents and version shares come from [browserforge](https://github.com/daijro/browserforge).

## Licence

camoureq is licensed under the GNU Lesser General Public License, version 3 or later (`LICENSE`).
