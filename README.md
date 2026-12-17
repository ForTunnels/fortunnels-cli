# ForTunnels CLI

ForTunnels is an ngrok alternative that works in Russia: give localhost a public address for demos, webhook testing, and HTTP/HTTPS, TCP, or UDP services.

[Русская версия](README.ru.md) · [Website](https://fortunnels.ru/) · [Documentation](https://fortunnels.ru/docs)

## 1. Install

You don't need Go to use the CLI.

**macOS and Linux with Homebrew:**

```sh
brew install fortunnels/fortunnels/fortunnels
```

**Windows with Chocolatey** (run PowerShell as Administrator):

```powershell
choco install fortunnels
```

Without a package manager, [download a binary](https://fortunnels.ru/#downloads) for your OS and architecture. Extract it and put `fortunnels` (or `fortunnels.exe` on Windows) on your `PATH`. You can check the archive against [SHA256SUMS.txt](https://fortunnels.ru/landing-assets/downloads/SHA256SUMS.txt).

### Client version support

We guarantee compatibility for an older client for three calendar months from publication of the replacement that removes the need for special compatibility measures. Unrelated releases do not start this period. Support does not end automatically. If we end support, new connections and reconnections may be refused. You are responsible for updating your client.

We may revoke a version early only for a critical security issue, a demonstrated risk of data corruption or loss, or a serious threat to service stability or other users. This requires an explicit operator decision, a recorded reason and a verified working replacement.

[Download the current client](https://fortunnels.ru/#downloads)

## 2. Open your first tunnel

Start your web app on port 8000, then run:

```sh
fortunnels 8000
```

Open the public HTTPS URL printed by the CLI. It forwards requests to `localhost:8000`. Keep the CLI running while you use the tunnel and press Ctrl+C to stop it. You can try an HTTP tunnel as a guest when guest access is enabled.

## 3. Register and connect your account

[Create a free account](https://fortunnels.ru/?register=1) to manage your tunnels from the dashboard. The Free plan includes CLI tokens.

1. Open [Dashboard → Settings](https://fortunnels.ru/dashboard/settings) and create a CLI token. The full token is shown once.
2. Copy the command from the dashboard or replace `YOUR_CLI_TOKEN` below with your token:

   ```sh
   fortunnels config add-authtoken YOUR_CLI_TOKEN
   ```

3. Run `fortunnels 8000` again. The CLI uses the saved token automatically, and the new tunnel appears in your dashboard.

Keep the token private. To keep it out of your shell history, run `fortunnels config add-authtoken --stdin` and paste it, or use `--file <path>`. For automation, pass it through `FORTUNNELS_TOKEN` or `-token-file` instead of putting it in the command.

## Choose a server

Use one capable binary with a server origin for each installation:

```sh
FORTUNNELS_CONFIG="$HOME/.config/fortunnels/server-a.yml" fortunnels --server https://server-a.example:8443 http 8000
FORTUNNELS_CONFIG="$HOME/.config/fortunnels/server-b.yml" fortunnels --server https://server-b.example:8443 http 8000
```

Confirm each request in the intended server's tunnel list or request logs; the printed URL alone does not establish which server received it. Use separate config files and credentials for each installation and client capability. Older clients may ignore `server_url` while still reading the saved token; they need their existing build or fixture targeted at the intended server. This exercise does not certify every version pair.

For persistent selection, put this in the selected `FORTUNNELS_CONFIG` file:

```yaml
version: 3
agent:
  server_url: https://server-a.example:8443
  authtoken: YOUR_SERVER_A_CLI_TOKEN
```

`--server` wins over `agent.server_url`, then the compiled default applies (normally `https://fortunnels.ru`). The origin is a scheme, host and optional port, without a path. HTTPS uses system certificate trust; install a private CA there for control HTTP and WebSocket connections. `--transport-ca` supplies a CA only for QUIC/DTLS. Both HTTP and HTTPS server origins are supported. HTTP sends control traffic without TLS. `--server` selects the control server; `http 8000` selects the local target and `--url` selects a reserved public address.

A saved token belongs to its profile's server (or the compiled default when the profile has no server). An override to another server requires explicit credentials or a separate matching profile. When only a non-default profile selects the server, ambient credential environment variables require explicit authorization by repeating `--server` or supplying credentials explicitly. Login credentials override a saved token. Webhook commands use their own API token and accept the same server flag as tunnels, for example `fortunnels --server https://server-a.example:8443 webhook events list --endpoint ID`. Without a flag, webhook commands check `FORTUNNELS_API_URL` before the shared profile. Existing scripts can still use `--api-url` by itself. With a non-default profile and no explicit destination, pass `--api-token` or repeat `--server` to use `FORTUNNELS_API_TOKEN`.

## Reserved addresses

A reserved address is a public address that belongs to your account and outlives any single tunnel. Reserving needs a paid plan; the plan sets how many addresses you can hold. Reserve an HTTP address by renaming a tunnel's subdomain in the dashboard or by passing a free label to `--url`. Reserve a TCP or UDP port from a running tunnel with **Reserve address** on the Tunnels page; the server picks ports, you do not.

Sign in, start your local service, and pass the address with `--url`:

```sh
fortunnels http 8080 --url myapp.<domain>
fortunnels tcp 22 --url tcp://<host>:<port>
fortunnels udp 27015 --url udp://<host>:<port>
```

After you stop the CLI, restart it, or reboot, the same command serves the same address. If another client is still using the address, the CLI waits up to two minutes for it to be released (for example after a crash) and then stops with a hint. If a downgrade left the reservation above your plan limit, the CLI reports that it is frozen and tells you to release other addresses or change the plan. Release addresses you no longer need in the dashboard's reserved addresses section.

## Webhook inbox attachments

Sign in as the inbox owner, then run `fortunnels --tunnel-id <inbox-id>`.
The client uses the inbox's saved loopback target. If the saved target is
on another host, confirm it with `--local <host:port>`. To receive gateway
deliveries on additional ports of that host, list them with
`--allow-ports 3001,3002`. Stopping the client preserves the inbox and its URL.

## CLI reference

| Task | Command |
| --- | --- |
| Share a local web app or API | `fortunnels 8000` |
| Receive webhooks in a local app | `fortunnels http 3000` |
| Forward to a local HTTPS service | `fortunnels https 8443` |
| Expose a local TCP service | `fortunnels tcp 22` |
| Expose a local UDP service | `fortunnels udp 9000` |
| Check the local token configuration | `fortunnels config check` |
| List all flags | `fortunnels --help` |

Sign in with a CLI token before opening TCP or UDP tunnels. Use the printed host and port to connect. Port shortcuts use `localhost` for HTTP, HTTPS, and TCP, and `127.0.0.1` for UDP. To select an exact address, use `-local host:port`, for example `fortunnels -local '[::1]:8000'`.

- `-watch` monitors tunnel status; `-watch-interval 5s` adjusts polling.
- `-token-file` and `-token-stdin` supply a token for one run. An explicit token takes precedence over the saved token.
- The client connects only to the address it serves. For webhook gateway destinations on other local ports of the same host, list those ports with `-allow-ports 3001,3002`.
- `-udp-listen` and `-udp-dst` together select reverse UDP mode. For transport options, see the [CLI documentation](https://fortunnels.ru/docs/cli).

If the public URL returns **502**, first check that `http://localhost:8000` works locally. If authentication fails, check the local config with `fortunnels config check`. That command doesn't contact the server; replace the token in Dashboard → Settings if it expired or was revoked.

### Stream encryption

`--encrypt` protects payloads between the CLI and an encrypting ForTunnels server using a shared data-plane secret. With an upgraded server, negotiated v2 detects replayed and reordered frames. The server decrypts the payload before forwarding it.

Once every peer supports v2, enable `tunnel.encryption_require_v2` on the encrypting server and start the client with `--encrypt-require-v2`.

```sh
fortunnels 8000 --encrypt --psk-file ./dataplane.psk --encrypt-require-v2
```

Put the server's data-plane secret in the protected PSK file. With strict mode off, an older peer can use v1-compatible framing. See [the security policy](SECURITY.md) for the trust boundary and secret handling.

## Build from source

From a clone of this repository, run the following with the Go toolchain specified in [go.mod](go.mod):

```sh
go build -o fortunnels ./cmd/client
```

On Windows, use `go build -o fortunnels.exe ./cmd/client`.

## License

The CLI is distributed under the [ForTunnels proprietary license](LICENSE).
