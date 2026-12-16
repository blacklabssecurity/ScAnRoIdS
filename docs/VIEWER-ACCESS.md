# Dashboard connections

The dashboard is read-only. The instructor starts and stops all work in the ScAnRoIdS terminal. Use localhost for a single operator or put an HTTPS reverse proxy on the same machine for authorized viewers.

```mermaid
flowchart LR
    Local["Operator browser"] -->|"HTTP over loopback"| Viewer["ScAnRoIdS / Waitress<br/>127.0.0.1:8888"]
    Lab["Authorized lab browsers"] -->|"HTTPS · TCP 443"| Proxy["Reverse proxy<br/>TLS certificate"]
    Proxy -->|"HTTP over loopback"| Viewer
    Controller["Instructor terminal"] -->|"Session evidence and events"| Viewer
```

The operator browser's direct HTTP path applies in local mode. In proxy mode, the operator and lab viewers use the HTTPS path. The reverse proxy and Waitress share a host, so only the proxy needs an inbound lab firewall rule.

## Local operator

Start ScAnRoIdS as usual and open <http://127.0.0.1:8888/> on the same computer. Interactive startup opens the login page when a browser is available. Use `--no-browser` for a terminal-only launch.

Sign in as `operator` with the random password printed at startup, or set `SCANROIDS_PASSWORD` before launching. Share credentials through an approved private channel and avoid recording terminal output when credentials are printed. The password and viewer cookies reset on each controller restart unless you supply a password, in which case only cookies reset.

## HTTPS for a classroom or assessment team

1. Point a lab DNS name at the instructor machine. Install a certificate and private key for that name in Nginx. For an internal CA, make sure viewer devices trust it.
2. Start the controller with `--viewer-https-proxy`. Keep the default listener at `127.0.0.1:8888`. This mode sets the Secure cookie attribute, disables direct browser auto-launch, and trusts the local proxy's client address for login rate limiting.
3. Configure Nginx using the example below, substituting your name and certificate paths. Restrict TCP 443 to the authorized viewer network. Run `nginx -t` before reloading the proxy.
4. Open your HTTPS URL, sign in, and confirm the dashboard shows **Live output connected**. The most recent output time stays visible when a job is quiet. Viewers can reconnect to the retained event stream. Use the job log from History for the full retained output.

```nginx
server {
    listen 443 ssl;
    server_name scanroids.lab.example;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8888;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 60s;
    }
}
```

Turn off response buffering so terminal output and heartbeats reach browsers as they are produced. Overwrite `X-Forwarded-For` with the proxy's observed remote address. If using a different reverse proxy, apply the same streaming and header behavior. If you change the dashboard port, update the proxy upstream as well.

For an isolated lab that explicitly allows direct HTTP, `--host <lab-interface-address>` exposes the viewer on that interface. Use HTTPS for shared networks where credentials or evidence could be observed in transit.
