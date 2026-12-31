# Who can use the dashboard

Status: **implemented.** _Decisions_ lists what the maintainer decided.

## Problem

Whoever can open the dashboard can use it: read the connections, the peers and the config
without its secrets, close links and set `.myco` names. Without protection, that includes:

- websites that the user opens, also those of other services on `localhost`: they can make the
  browser send requests to the dashboard;
- a website that points its own name at the router, which is called DNS rebinding: the browser
  then takes the dashboard for a part of the website;
- other users and programs on the same host, and containers whose packets the host's NAT gives
  the router's address;
- everyone who can reach an address set in `system.apiListen`, which takes the place of the
  router's own.

## Goal

By default, only the device that runs the router can use the dashboard, and no website can.
That takes no setting, password or click. Who needs more, access from elsewhere or protection
from other programs on the device, turns on a login that takes one command.

## Two ways in

| | Without the login | With the login |
|---|---|---|
| **Answers under** | `fd00::b909`, `router.myco`, `open.myco`, and names that the config resolves to it; with `system.apiListen` also `localhost` and every IP address | every name and address |
| **Lets in** | browsers and programs that reach the address | who logged in with a code |
| **Websites** | kept out | kept out |
| **Other users, programs and containers of the device** | let in | kept out |

`system.dashboard_login` chooses one of them; they do not add up. If it is not set, the address
decides:

| | `dashboard_login` not set | `true` | `false` |
|---|---|---|---|
| **`fd00::b909`,** which exists only on the device | no login | login | no login |
| **`system.apiListen`,** which others may reach | login | login | no login |

So nobody opens the dashboard to a network by setting an address alone, but who wants that can
say so.

## Without the login: a visit

A browser proves that the dashboard was opened itself, and not loaded by a website:

1. The first request gets a page without data. It sets a cookie with `SameSite=Strict` and loads
   itself again at once, with a `meta` refresh, so it needs neither scripts nor a click.
2. The second request has the cookie. The router sends the browser on to the page that it asked
   for.

A browser sends such a cookie with no request that another website makes. In the background, a
website can neither get one nor use it. A link works, such as one to `http://open.myco/open/…`:
the page that it opens makes the second request itself. A website that opens the dashboard so
sees nothing of it.

- **The cookie** is random, new at each start of the router and the same for every browser. It is
  no secret from programs on the device.
- **Cookies turned off:** the second request is marked in the query. Without a cookie, it gets a
  page that says so, instead of loading forever.
- **Programs** send the header `Mycoria-Client: 1` instead of a cookie, as
  `mycoria dashboard table` does. A website cannot: the browser first asks the router whether it
  may, and the router refuses. A service that loads any URL for others does not send it either.
- **The host name** must be one that a website cannot point at the router. By default,
  `localhost` is not allowed, so a tunnel needs the login: browsers send a cookie to every port of
  a host, and so to every other service on `localhost`. No other service runs at the router's own
  address.
- **With `system.apiListen` and `dashboard_login: false`,** `localhost` and every IP address are
  allowed too. A website can point neither at the router, and has only names of its own for DNS
  rebinding. Any IP address will do, as the one that the browser opens can be another than the
  one that the router listens on, such as with a forwarded port.

## The login

### For the user

`mycoria dashboard`, run as the router's user or root, prints a link and a code. The code works
once, within 5 minutes.

- **Browser:** the link sets a cookie for 30 days, which also survives a restart of the router.
- **Not logged in:** every page shows how to get a code, and a field to enter it. The browser
  then goes on to the page that it asked for, so that links from websites to
  `http://open.myco/open/…` lead there.
- **SSH tunnel:** the code works under every name and address of the dashboard. Enter it at
  `http://localhost:8080`, or let a script build the link: `mycoria dashboard --code` prints
  only the code, and `--url` only the link.
- **Text:** `mycoria dashboard table` prints a page as text.
- **Only while the router runs,** which its lock on the state directory shows: another user's
  program could else listen at the address of the dashboard and get the login.
- **Started in a terminal:** `mycoria run` prints a link itself. Otherwise it logs only the name
  of the command, as others may read logs.

### How it works

- At its first start with the login, the router writes a random key of 32 bytes to
  `dashboard-key` in the state directory, with mode 0600. It replaces a key file that others may
  access. Deleting the file and restarting ends every login.
- A code and a cookie are both an end time, a random number and a proof. The proof is derived
  from the key with crop's key derivation, with a context of its own for codes and for
  cookies, so that neither passes as the other. The command makes the code from the key file,
  so it needs no connection to the router.
- The router checks the proof in constant time, then the end time. It remembers used codes
  until they end, and takes each once.
- A code in the query logs in on every path. The router then sends the browser to the same path
  without the code, and never to another host.
- The cookie is `HttpOnly` and `SameSite=Lax`: scripts cannot read it, and links from websites
  to `http://open.myco/…` still work. Its name is derived from the key, so that the dashboards
  of several servers, all opened on `localhost`, do not log each other out.
- With the login, every host name will do: a browser keeps the cookie for the name with which
  the user logged in, and never sends it to a website's own name.
- A program that uses Mycoria as a library and sets no state directory gets a new key at each
  start, and a link from `API.LoginURL`.

## In both cases

- The API checks the visit or the login before every handler. Only the assets, such as the style
  sheet of the login page, work without. A handler added later is protected without doing
  anything for it.
- **What the browser tells of is refused:** another `Origin`, or `Sec-Fetch-Site`, for all but
  links. The router cannot rely on that alone: browsers send `Origin` with changes and with what
  scripts read, and `Sec-Fetch-Site` only to `localhost` and to hosts with HTTPS. An image or a
  link to `http://router.myco` looks like a request of the user. On port 80, which `Host` leaves
  out, `Origin` does not tell a page on another port of the same host apart either, other than at
  an IPv6 address.
- **No answer is readable:** the router sends no `Access-Control-Allow-Origin`, and
  `Cross-Origin-Resource-Policy: same-origin` keeps others from embedding its images and
  scripts, by which a website could tell that Mycoria runs.
- **Links work,** as `/open/` needs. They only show a page to the user, and change nothing: a
  change needs a request token from the page.

## Known limits

- Without the login, every user and program on the device can use the dashboard, and so can a
  hacked service or a container that the host's NAT gives the router's address.
- With `system.apiListen` and `dashboard_login: false`, so can everyone who can reach the address.
- With `system.apiListen`, another user's program can listen at that address while the router does
  not, and gets the login of a browser that opens it. Deleting `dashboard-key` and restarting the
  router ends it. The same goes for `mycoria dashboard` after a change of the address: restart the
  router first, as the command only sees that a router runs, not where it listens.
- On a device that does not ask Mycoria for `.myco` names, such as Linux without the setup for
  them, the network's DNS server answers for `router.myco`. A hostile one can point the name first
  at a page of its own, then at the router, which cannot tell that page from its own. The login
  keeps it out.
- With a tunnel, other services on your `localhost` see the cookie of the login or the visit too,
  and could use it while the tunnel is open.
- Routers without the login that are all opened on `localhost`, such as through tunnels, share the
  name of the visit's cookie. After opening one, a page of another must be opened again before a
  change.
- As a code works under every name, a website that uses DNS rebinding can show the real login
  page under its own name. Whoever enters a code there gives the website the dashboard: enter
  codes only under a name or address of your own router.
- The dashboard uses HTTP. That is fine on the host and in a tunnel, but on a network that
  others can listen to, they can copy the cookie.
- After a restart, a code that was used in the last 5 minutes works again.
- Each name of the dashboard needs a login of its own, such as `router.myco` and `open.myco`.
- A reverse proxy must pass on the `Host` that the browser sent, with or without the port, or the
  router refuses changes, as their `Origin` is another one. It needs the login, as that is a name
  of its own.
- One browser cannot be logged out alone: deleting the key ends every login.
- `mycoria dashboard` trusts the config, which says where the key is and where the login goes. If
  root runs it with the config of a user, that user can get the login of another router on the
  device. For a router that another user runs, run it as that user.

## Why not

- **The login for everyone:** most users open the dashboard on their own device, where the
  default keeps websites out as well as the login does.
- **A check which user owns a connection,** to keep system services out by default: it needs code
  for each operating system, and cannot tell the user's browser from their other programs. Who
  shares a device with others turns on the login.
- **A notification with a password:** the router runs as root or as a service, which cannot
  reach the user's desktop. Servers have none, and any program could trigger one by opening
  the dashboard.
- **The system's password (PAM):** it needs a C library and does not exist on Windows.

## Decisions

1. **Strict without a login by default,** and a login that relaxes where the dashboard can be
   opened from.
2. **No check of the user** who owns a connection.
3. **Codes that work once**, not a password in the link: a link in a chat, a screenshot or the
   browser's history is worthless after its use.
4. **A code works under any host name**, and the command can print only the code, for scripts.
5. **An explicit `dashboard_login: false` counts** with `system.apiListen` too: ignoring it would
   surprise who wrote it.
