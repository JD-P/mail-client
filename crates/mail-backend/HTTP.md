# Lizard Mail over HTTP

The GUI and TUI start a backend automatically when you open a local profile.
Both can share the same running backend. The launcher hands the server a fresh
256-bit token through a private pipe and the server listens on a loopback port.
Same-user clients can find the port and token in `http-runtime/local.json` in
the profile. Lizard checks a fresh challenge against the server before sending
a token from that file. The runtime directory is excluded from profile backups.

## Self-hosted profiles

Run the server with a profile on the machine that will synchronize mail.
The standalone binary is `lizard-mail-server`. Both frontends also expose the
same commands under `--backend`, including in packaged builds.

On Windows, keep a synchronized profile on a local volume that supports
Windows ACLs and shared-WAL locking. The packaged backend uses a dedicated
AppContainer for IMAP synchronization.

```sh
lizard-mail-server --profile /path/to/server-profile
```

This defaults to `--remote` and binds to `127.0.0.1:7391`. Configure your HTTPS
reverse proxy to forward requests, including the `Authorization` header, to
that address. Keep authorization headers and pairing bodies out of proxy logs.
Use `--port` to change the upstream port. Remote mode requires a paired device
even when the upstream connection comes from loopback.

With the server running, create an invitation from another terminal on the
server. The first device can use `--admin` to configure mail accounts and
manage devices. Use regular invitations for clients that need to work with
mail and `--read-only` for clients that only need to inspect it.

```sh
lizard-mail-server --profile /path/to/server-profile add-device --admin
```

An invitation is single-use and expires after 15 minutes. You can add
`--qr https://mail.example.com/` to print a QR code and pairing link. On the
client machine, use the same profile path for pairing and for opening either
frontend. Pairing prompts for the code or link and saves the device credential
in the OS credential store.

```sh
lizard-mail-gui --backend --profile /path/to/client-profile pair https://mail.example.com/ Laptop
lizard-mail-gui --profile /path/to/client-profile
lizard-mail-tui --profile /path/to/client-profile
```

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
