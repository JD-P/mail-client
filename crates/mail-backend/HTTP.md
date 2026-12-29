# Parr Mail over HTTP

`contacts/similar_addresses` accepts an address and returns up to five
distinct saved addresses and five active Blue inbox sender addresses,
ranked by Unicode character edit distance with deterministic address ordering
for ties. Exact addresses are omitted. The response includes aligned character
columns for displaying substitutions and gaps. It requires Read access and
uses the HTTP service's budget for expensive operations. Comparison does not
change contact trust.

The GUI and TUI start a backend automatically when you open a local profile.
Both can share the same running backend. The launcher hands the server a fresh
256-bit token through a private pipe and the server listens on a loopback port.
Same-user clients can find the port and token in `http-runtime/local.json` in
the profile. Parr Mail checks a fresh challenge against the server before sending
a token from that file. The runtime directory is excluded from profile backups.

## Self-hosted profiles

Run the server with a profile on the machine that will synchronize mail.
The standalone binary is `lizard-mail-server`. Both frontends also expose the
same commands under `--backend`, including in packaged builds.

On Windows, keep a synchronized profile on a local volume that supports
Windows ACLs and shared-WAL locking. The packaged backend uses a dedicated
AppContainer for IMAP synchronization.

Production remote mode defaults to `127.0.0.1:7391` but requires a
service-manager-reserved listener so an unrelated local process cannot claim
that port during a backend restart and receive bearer credentials from the
reverse proxy. On Linux, install the systemd socket and service units in
`docs/remote-backend.md`, then enable the socket. On other platforms, the
current backend requires the explicit, weaker `--allow-unreserved-loopback`
acknowledgement documented there; run it under a dedicated account and keep
unrelated local workloads out of that account.

Configure your HTTPS reverse proxy to forward requests, including the
`Authorization` header, to the reserved loopback address. Keep authorization
headers and pairing bodies out of proxy logs. Use `--port` to change the
upstream port in both the socket unit and backend command. Remote mode requires
a paired device even when the upstream connection comes from loopback.

With the server running, create an invitation from another terminal on the
server. The first device can use `--admin` to configure mail accounts and
manage devices. Use regular invitations for clients that need to work with
mail and `--read-only` for clients that only need to inspect it.

```sh
lizard-mail-server --profile /path/to/server-profile add-device --admin
```

An invitation is single-use and expires after 15 minutes. Add
`--qr https://mail.example.com/` to print a QR code and pairing link. In the GUI,
open **Accounts → Backend connection**. Paste the invite link or enter the HTTPS
URL and the invite code, then choose **Accept invite**. The GUI saves the device
credential in the OS credential store and opens the paired profile. The same
screen offers connection retry and a profile chooser.

Terminal pairing is also available. Use the same profile path for pairing and
for starting either frontend.

```sh
lizard-mail-gui --backend --profile /path/to/client-profile pair https://mail.example.com/ Laptop
lizard-mail-gui --profile /path/to/client-profile
lizard-mail-tui --profile /path/to/client-profile
```

An admin device can sign in to a mail provider through its own browser. Use
the provider's desktop OAuth registration. The frontend listens on its local
loopback address and sends the one-time authorization code to the backend,
which performs the token exchange and stores the refresh credential. Both
the frontend and backend need the new RPC for remote browser sign-in.

To connect a JMAP mailbox in the desktop client, open Accounts and choose
**Use JMAP instead** in the new account form. In the TUI, press capital J
from Accounts. Enter the provider's HTTPS session URL, usually ending in
`/.well-known/jmap`, along with the login and credential. A remote backend
must be able to reach that origin and have the mail sync worker installed.
Creating or changing JMAP credentials requires an admin device.

To switch a saved account, open its edit screen. Select **Use IMAP instead** or
**Use JMAP instead** in the GUI, or change the **Protocol** field in the TUI.
Enter the new server settings and credential before saving. Parr Mail signs in
first, then starts a fresh sync on the same account. Cached messages stay in
local folders prefixed **Previous IMAP** or **Previous JMAP**. The account
keeps its drafts and outbox. Pending mailbox changes belong to the previous
connection and are retired when the switch succeeds.

The account label identifies the mailbox in Parr Mail. New accounts use a separate
optional sender name for their first sending identity. The GUI requires a
backend that supports this distinction when setting up a new account remotely.

The server stores the credential hash in its profile database so the device
stays paired across restarts. List or revoke devices on the server with these
commands.

```sh
lizard-mail-server --profile /path/to/server-profile list-devices
lizard-mail-server --profile /path/to/server-profile revoke-device DEVICE_ID
```

## Third-party clients

Redeem with `POST /v1/pairing/redeem` using a JSON object with `code` and
`label`. Save the returned `token` in a credential store. Send the token in
`Authorization: Bearer <token>` on subsequent requests. Mail operations use
`POST /v1/rpc/<service>/<operation>` with a JSON array of positional arguments,
or `null` for operations that take no arguments. For example,
`POST /v1/rpc/accounts/list` takes `null`, and `POST /v1/rpc/messages/get` takes
`["message-id"]`. Use `events/cursor` and `events/changes_since` to track
changes, passing `[last_sequence, page_size]` to the latter.
