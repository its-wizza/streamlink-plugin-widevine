# streamlink-plugin-widevine

A Streamlink plugin for playing Widevine DRM-encrypted MPEG-DASH and HLS 
streams.

The plugin resolves Widevine PSSH data from the media manifest, obtains the
required content keys from a Widevine license server, and passes those keys to
third-party [dashdrm](https://github.com/its-wizza/streamlink-plugin-dashdrm/tree/production) /
[hlsdrm](https://github.com/its-wizza/streamlink-plugin-hlsdrm/tree/production) Streamlink
plugins.

## Requirements

- [Streamlink](https://streamlink.github.io/)
- A local Widevine device (`.wvd`) provision (or a pywidevine serve API)
- Additional third-party Streamlink plugins:
  - [dashdrm.py](https://github.com/its-wizza/streamlink-plugin-dashdrm/tree/production)
  - [hlsdrm.py](https://github.com/its-wizza/streamlink-plugin-hlsdrm/tree/production)

## Installation

Clone the repository and point Streamlink's `--plugin-dir` option
to the `plugin` subdirectory:

```sh
streamlink --plugin-dir /path/to/repo/widevine ...
```

Alternatively, [sideload](https://streamlink.github.io/cli/plugin-sideloading.html)
`widevine.py`.

## Usage

The plugin accepts DASH (.mpd) and HLS (.m3u8) manifests prefixed with the 
`widevine://` scheme.

A license server URL must be provided. 

The plugin requires either a local Widevine device or a pywidevine serve API.
For a local device, specify `--widevine-cdm-device` or place the file in Streamlink's
default configuration directory. For a remote CDM, provide all of the
`--widevine-cdm-remote-*` options instead.

```sh
streamlink \
    --plugin-dir /path/to/streamlink-plugin-widevine \
    --widevine-cdm-device /path/to/device.wvd \
    --widevine-license-url "https://license.example.com/..." \
    "widevine://https://example.com/manifest.mpd" \
    best
```

## Plugin options

The plugin accepts the following parameters:

### `license-url`

Widevine license server URL.

This parameter is required.

```sh
--widevine-license-url "https://license.example.com/..."
```

### `license-header`

A header to add to the license server HTTP request, in `Key=Value` format.

Can be repeated to add multiple headers.

```sh
--widevine-license-header "Host=license.example.com"
```

### `license-format`

The format of the license server response.

Supported values are:
- `raw` (default)
- `json`

```sh
--widevine-license-format json
```

### `license-path`

Comma-separated path to the license message in a JSON response.

For example, if the license server returns a JSON object like this:

```json
{
    "license": {
        "message": "BASE64_LICENSE"
    }
}
```

```shell
--widevine-license-format json \
--widevine-license-path "license,message"
```

### `cdm-device`

Path to the Widevine device (`.wvd`) file.

```sh
--widevine-cdm-device /path/to/device.wvd
```

If this option is not specified, the plugin searches for a device in the
following locations:

1. `STREAMLINK_WIDEVINE_CDM_DEVICE` environment variable
2. Streamlink's default configuration directory for a file named `device.wvd`

`--widevine-device` is also accepted as a shorthand alias.

### `cdm-remote-*`

Connect to a pywidevine serve API instead of loading a local device. All six
options are required when using a remote CDM: `cdm-remote-host`,
`cdm-remote-secret`, `cdm-remote-device-name`,`cdm-remote-device-type`
(`CHROME` or `ANDROID`), `cdm-remote-system-id`, and
`cdm-remote-security-level`. The remote secret is treated as a sensitive 
option. Do not combine these options with `cdm-device`.

```sh
streamlink \
    --plugin-dir /path/to/streamlink-plugin-widevine \
    --widevine-cdm-remote-host "https://cdm.example.com" \
    --widevine-cdm-remote-secret "API_SECRET" \
    --widevine-cdm-remote-device-name "device-name" \
    --widevine-cdm-remote-device-type CHROME \
    --widevine-cdm-remote-system-id 1234 \
    --widevine-cdm-remote-security-level 1 \
    --widevine-license-url "https://license.example.com/..." \
    "widevine://https://example.com/manifest.mpd" \
    best
```

### `pssh`

Widevine PSSH data.

Multiple PSSH strings can be supplied as a comma-separated list.

If omitted, the plugin will attempt to extract Widevine PSSH data automatically
from the media manifest and, where applicable, its initialisation segments.

```sh
--widevine-pssh "BASE64_PSSH"
```

Multiple PSSH values:

```sh
--widevine-pssh "BASE64_PSSH_1,BASE64_PSSH_2"
```

## Development

The repository contains compatibility code and a bundled version of
`pywidevine`.

No changes should be made to `widevine.py` or `pywidevine_bundled.py` 
directly as these files are generated automatically and any changes to these 
will be overwritten.

Instead, make changes elsewhere and run the build script to generate the 
bundled implementation and the Streamlink plugin:

`python tools/build.py`

The generated `widevine.py` can then be tested with Streamlink:

```sh
streamlink \
    --plugin-dir . \
    --loglevel debug \
    --widevine-license-url "https://license.example.com/..." \
    "widevine://https://example.com/manifest.mpd" \
    best
```

## Disclaimer

This project is intended for lawful use with content and services for which
you have the necessary authorisation.

Users are responsible for complying with applicable laws, license terms, and
the terms of service of the services they access.

## Third-party source code

This project incorporates and modifies code from:
- [pywidevine](https://github.com/devine-dl/pywidevine)
- [protobuf](https://github.com/protocolbuffers/protobuf)
- [construct](https://github.com/construct/construct)
- [pymp4](https://github.com/beardypig/pymp4)

See `LICENSE` and `THIRD-PARTY-NOTICES.md` for licensing and attribution 
information.
