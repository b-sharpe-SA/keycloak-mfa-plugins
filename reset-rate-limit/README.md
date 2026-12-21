# Reset rate limit

Limits "forgot password" requests (the reset credentials flow) per IP address and per email or username, with a
delay that grows while requests insist. It stops floods of password reset emails, whether one address sends them for
one mailbox or for a whole list.

## How it works

- Every request counts under two keys: its **IP address** (an IPv4 address alone; an IPv6 address with its whole
  `/64`) and the **text typed in the form** (lowercased, trimmed). The text is never resolved to the account, so the
  limit says nothing about which accounts exist: an unknown address is limited exactly like a known one.
- The first request is accepted; further requests are then refused for the **base delay**. Every further request,
  refused or not, multiplies the delay by the **multiplier**, up to the **maximum delay**. With the defaults
  (5 minutes, x5): 5 min, then 25, 125, about 10 h, capped at 24 h. A request refused during a block lengthens it.
- The IP rule is checked first. A request it refuses only lengthens the IP's block: it never counts for the email
  rule, so a blocked IP neither blocks the accounts it targets nor fills the store. A request goes through only if
  both rules accept it.
- A refused request sends no email; the user is sent back to the login page with *"You cannot request a password
  reset at the moment. Please try again later."*, without any duration (the same page where Keycloak shows *"You
  should receive an email shortly"*). Logging in is never affected: the message shows only once, right after the
  refused request.
- A key starts over:
  - after the **forget after** period without any request;
  - when the password is actually reset after an accepted request: the IP that request came from (even if the link
    is opened on another device) and the account's username and email are cleared. Opening the link is never
    counted as a request. A password change without a
    reset request, e.g. in the account console, clears nothing;
  - when an admin sets a new password (*Credentials → Reset password*) or sends the update password email
    (*Send email → Update Password*): the account's username and email are cleared, never an IP.
- The state lives in Keycloak's cluster-wide single-use object store and expires on its own.

## Installation

1. Download `netzbegruenung.reset-rate-limit-v<version>.jar` from the
   [releases page](https://github.com/b-sharpe-SA/keycloak-mfa-plugins/releases), copy it to Keycloak's
   `providers/` directory and rebuild/restart Keycloak.
2. *Authentication*: duplicate the **reset credentials** flow.
3. In the copy, add the step **Reset email rate limit**, move it right after **Choose User** (before **Send Reset
   Email**) and set it to **Required**.
4. Open the step's settings (gear icon) and adjust them if needed (table below). Without settings, the defaults apply.
5. *Bind flow* → *Reset credentials flow*: choose the copy.
6. *Realm settings → Events → Event listeners*: add **reset-rate-limit**. Admin events do not need to be saved for
   the listener to receive them.

## Settings

All durations are in minutes.

| Setting | Default | Meaning |
|---|---|---|
| Email: base delay | 5 | Block after a request for an email or username. 0 disables the email rule. |
| Email: multiplier | 5 | Factor applied on every further request. 1 keeps the delay fixed. |
| Email: maximum delay | 1440 | The email delay never grows beyond this. |
| Email: forget after | 1440 | Without any request for this long, the email or username starts over. |
| IP: base delay | 5 | Block after a request from an IP address (IPv6: its /64). 0 disables the IP rule. |
| IP: multiplier | 5 | Factor applied on every further request. 1 keeps the delay fixed. |
| IP: maximum delay | 1440 | The IP delay never grows beyond this. |
| IP: forget after | 1440 | Without any request for this long, the IP address starts over. |

## Behind a reverse proxy

The IP rule uses the client address Keycloak sees. Behind a proxy, Keycloak must read it from the forwarding
headers, and trust only the proxy for them:

```
proxy-headers=xforwarded        # or forwarded
proxy-trusted-addresses=<your proxy addresses>
```

Without `proxy-headers`, every request seems to come from the proxy and one block would stop password resets for the
whole realm. Without `proxy-trusted-addresses`, anyone reaching Keycloak directly can send the header.

The proxy must also **overwrite** the header with the address it sees, not append to it: Keycloak takes the first
address of `X-Forwarded-For`, so a proxy that appends (nginx `$proxy_add_x_forwarded_for`, a common default) passes a
forged first address through and the attacker gets a new "IP" on every request. With nginx:

```
proxy_set_header X-Forwarded-For $remote_addr;
```

A request rate limit on `/realms/*/login-actions/reset-credentials` at the proxy is recommended in addition: it stops a
flood before it reaches Keycloak.

## Monitoring

Every refused request fires a `SEND_RESET_PASSWORD_ERROR` event with the error `reset_rate_limited` and the details
`reason` (`ip` or `email`) and `username` (the text typed). With *Save events* on, they are listed under
*Events → User events*.

## Known limits

- Someone who owns an account in the realm can clear their own IP by resetting their own password; they then get
  about one request per base delay instead of being blocked for hours.
- The username and the email of one account count separately, so one mailbox can receive one email per key in the
  same delay.
- A real user can be blocked too, by their own insistence or by someone requesting resets for their address; an admin
  can lift the email block as described above.
