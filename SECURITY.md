# Security Policy

## Reporting a Vulnerability

**Please do not open public GitHub issues for security vulnerabilities.**

Instead, email [support@fortunnels.ru](mailto:support@fortunnels.ru) with details of the issue.

### What to include

- Vulnerability type (e.g., XSS, SQL injection, etc.)
- Full path to the affected file
- Description of the issue
- Potential impact
- Steps to reproduce
- Suggested fix (if any)

### Process

1. We acknowledge receipt within 48 hours
2. We assess the issue and provide status within 7 days
3. We fix the vulnerability and ship a patch
4. We publish a security advisory after the fix

## Client security

### Encryption

- The standard endpoint uses HTTPS and secure WebSockets. A configured HTTP endpoint uses an unencrypted control connection.
- `--encrypt` enables PSK-based XChaCha20-Poly1305 stream encryption. With an upgraded encrypting server, negotiated v2 authenticates each frame's stream, direction, and position. This protects against observers and active relays on the CLI-to-server connection that lack the PSK.
- The ForTunnels server decrypts and forwards the payload. For payload secrecy from the relay, use application-layer end-to-end encryption such as TLS carried inside a TCP tunnel.
- Compatibility mode supports published v1 peers. Enable `--encrypt-require-v2` on the client and `tunnel.encryption_require_v2` on the encrypting server after all peers support v2.

### Secret handling

- Supply the PSK through a protected file, standard input, or an environment variable
- Tokens and passwords can be provided via environment variables, files, or stdin
- Prefer environment variables, files, or stdin over CLI flags

### Recommendations

1. **Use a long random PSK configured on the server and shared with the client.**

   ```bash
   ./bin/client 8000 --encrypt --psk-file ./dataplane.psk --encrypt-require-v2
   ```

2. **Store secrets in environment variables:**

   ```bash
   export FORTUNNELS_TOKEN="your-token"
   export FORTUNNELS_PSK="your-psk"
   ```

3. **Use files or stdin for secrets:**

   ```bash
   ./bin/client 8000 -token-file ./token.txt -psk-stdin
   ```

4. **Do not reuse a PSK across tunnels**

5. **Keep the client up to date** to receive the latest security fixes

## Acknowledgements

We thank everyone who responsibly reports security vulnerabilities.
