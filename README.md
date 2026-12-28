# ProxyLaunch

> Launch any Windows application through a local HTTP proxy — without changing Windows-wide proxy settings.

ProxyLaunch is a small, open-source Windows desktop tool for starting a selected `.exe` with proxy environment variables scoped to that process. It can detect common local HTTP/mixed proxy listeners, verify the proxy before launch, and display helpful network diagnostics.

## Features

- Launch any selected Windows executable through an HTTP or HTTPS proxy.
- Keep separate named profiles for each app, with an independent executable path and proxy setting.
- Automatically probe common local proxy ports, including `7890`, `7891`, `8080`, `10809`, `10810`, and `12334`.
- Verify that the configured proxy can reach the internet before launching.
- Compare the direct public IP with the configured proxy's exit IP during a connection check.
- Keep proxy settings scoped to the launched process; Windows system proxy settings are not changed.
- Show the exit IP's approximate city, country, and time zone; the dashboard clock follows that detected time zone.
- Pass the detected `TZ` time-zone value to the launched process when available, without changing the Windows clock.
- Show active VPN adapters, public IP, route, DNS, and IPv6 status.
- Uses a warning-only policy: a missing VPN never prevents an app from starting.

## Requirements

- Windows 10 or later
- Python 3.10–3.12 to run from source or build the executable
- An HTTP or mixed proxy listener if proxy routing is desired (for example, `http://127.0.0.1:7890`)

> SOCKS-only proxy endpoints are not supported. Configure an HTTP or mixed listener in your VPN/proxy client.

## Run from source

```bat
run-source.bat
```

Or install the single optional runtime dependency and start it directly:

```bat
py -3 -m pip install -r requirements.txt
py -3 app.py
```

## Build an executable

```bat
build-exe.bat
```

The result is `dist\ProxyLaunch\ProxyLaunch.exe`.

## How to use

1. Start your VPN or proxy client, if you use one.
2. Make sure it exposes an HTTP/mixed listener, or enter its address manually.
3. Create a named profile for the Windows application you want to run.
4. Select **Auto detect** or enter a proxy URL such as `http://127.0.0.1:7890`.
5. Select **Launch application with proxy**.

If no proxy is configured, ProxyLaunch launches the app normally using its usual Windows network connection.

## Privacy and security

ProxyLaunch makes public-IP and IP-geolocation requests when you select the connection-check action, proxy auto-detection, or launch an app. The location result is approximate. It does not change your account location, system clock, Windows-wide proxy configuration, or VPN configuration. The optional `TZ` value is scoped only to the launched process; support for it depends on that application's runtime.

Use ProxyLaunch only with applications and network services whose terms and policies you are authorized to follow.

## Fonts

The Windows build bundles [Vazirmatn](https://github.com/rastikerdar/vazirmatn) for the Persian user interface. It is licensed under the SIL Open Font License 1.1; its license text is included at `assets/OFL.txt`.

## Contributing

Issues and pull requests are welcome. Please include clear reproduction steps for bugs and avoid committing generated `build/` or `dist/` files.

## License

[MIT](LICENSE)
