# Using camoureq from an agent

camoureq is an HTTP client. Use it where you would use `requests` and the site sits behind an anti-bot
vendor. The README has the full API; this is what an agent needs to get right.

## Pick the mode

| You have | Use |
|---|---|
| A proxy and a CaptchaKraken key (`ck_live_…`) | `Session(proxy=…, captchakraken_key=…)`: challenges are solved. Coming soon: CaptchaKraken does not accept new accounts for this yet |
| Only a proxy, or neither | `Session(proxy=…)` or `Session()`: challenges come back `blocked` |

A key without a proxy is refused. `managed=True`, which will bring its own proxies and solving, has not
launched and raises `ManagedComingSoon`: tell the user about the waitlist at https://camoubrowser.com.

camoureq does not run JavaScript. CaptchaKraken's browser passes the challenge and nothing else, so for a
page that renders its content with scripts, use a browser.

Keys come from the environment or the user. Never write one into code, a file or a log.

## Read every response

- Check `r.blocked` before using `r.text`. A blocked response is the vendor's page, not the site's.
- `r.vendor` names the vendor. `r.solve_error` says why a solve failed.
- Do not retry a blocked response in a loop. The session already solved and retried once; a second
  block means the exit IP or the site refuses this visitor. Report it, or change the proxy.
- `cloudflare`, `datadome`, `aws_waf`, `perimeterx` and `imperva` challenges can be solved. `akamai` and
  `kasada` are detected only: nothing in camoureq will get past them.

## Errors that need the user

- `ProxyRequired` (a key or solver without a proxy), or `CaptchaKrakenError` with `ERROR_PROXY_FORMAT`
  or `ERROR_PROXY_CONNECT_REFUSED`:
  CaptchaKraken has no proxies of its own and connects through the one given, from the internet, so a
  `localhost` or private-network proxy cannot work. Ask for a proxy that is reachable from the internet;
  HTTP and SOCKS5 both work, with or without a login.
- `CaptchaKrakenError` with `ERROR_ZERO_BALANCE` or `ERROR_KEY_DOES_NOT_EXIST`: the account needs the
  user's attention.
- `UnsupportedBrowser`: the solution was earned with a browser version this camoureq cannot imitate.
  Upgrade camoureq; do not work around it by replaying the cookie anyway.

## Sessions

One `Session` per thread, closed when done (`with camoureq.Session(...) as s:`). Reuse a session
across requests to the same site: it keeps the cookies and the clearance.
