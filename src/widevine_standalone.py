from __future__ import annotations

import base64
import os
import re
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import urlsplit
from uuid import UUID

from requests.structures import CaseInsensitiveDict
from streamlink.compat import is_darwin, is_win32
from streamlink.exceptions import PluginError
from streamlink.logger import getLogger
from streamlink.options import Options
from streamlink.plugin import Plugin, pluginargument, pluginmatcher
from streamlink.plugin.api import validate
from streamlink.plugin.plugin import parse_params
from streamlink.stream.dash import MPD, DASHStream
from streamlink.stream.hls import M3U8, HLSPlaylist, HLSSegment, HLSStream, Key as HLSKey, M3U8Parser, parse_tag
from streamlink.utils.parse import parse_xml

from pywidevine_bundled import PSSH, Cdm, DecodeError, Device, LicenseRequest, RemoteCdm, SignedMessage


if TYPE_CHECKING:
    from collections.abc import Iterator

    from streamlink import Streamlink
    from streamlink.stream.dash.manifest import Representation


if is_win32:
    CONFIG_DIR = (Path(os.environ.get("APPDATA") or Path.home() / "AppData")) / "streamlink"
elif is_darwin:
    CONFIG_DIR = Path.home() / "Library" / "Application Support" / "streamlink"
else:
    CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", "~/.config")).expanduser() / "streamlink"


WIDEVINE_SYSTEM_ID = UUID("edef8ba9-79d6-4ace-a3c8-27dcd51d21ed")
CENC_NS = "urn:mpeg:cenc:2013"

MANIFEST_TO_PLUGIN = {
    "mpd": "dashdrm",
    "m3u8": "hlsdrm",
}

OPTION_ALIASES = {
    "cdm-device": ("device",),
}

log = getLogger(__name__)


class M3U8DRM(M3U8):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.session_keys: list[HLSKey] = []


class M3U8ParserDRM(M3U8Parser):
    __m3u8__: ClassVar[type[M3U8[HLSSegment, HLSPlaylist]]] = M3U8DRM

    @parse_tag("EXT-X-SESSION-KEY")
    def parse_tag_ext_x_session_key(self, value: str) -> None:
        attr = self.parse_attributes(value)
        method = attr.get("METHOD")
        uri = attr.get("URI")

        if not method:
            return

        self.m3u8.session_keys.append(
            HLSKey(
                method=method,
                uri=self.uri(uri) if uri else None,
                iv=self.parse_hex(attr.get("IV")),
                key_format=attr.get("KEYFORMAT"),
                key_format_versions=attr.get("KEYFORMATVERSIONS"),
            ),
        )


class HLSStreamDRM(HLSStream):
    __shortname__ = "hlsdrm"
    __parser__: ClassVar[type[M3U8Parser[M3U8[HLSSegment, HLSPlaylist], HLSSegment, HLSPlaylist]]] = M3U8ParserDRM


def _resolve_psshs(session: Streamlink, manifest_type: str, url: str, **kwargs) -> list[str]:
    if manifest_type == "mpd":
        return _resolve_dash_psshs(session, url, **kwargs)
    elif manifest_type == "m3u8":
        return _resolve_hls_psshs(session, url, **kwargs)
    else:
        raise PluginError("Unsupported stream type: %s", manifest_type)


def _resolve_dash_psshs(session: Streamlink, url: str, **kwargs) -> list[str]:
    manifest, mpd_params = DASHStream.fetch_manifest(session, url, **kwargs)
    mpd = MPD(
        parse_xml(manifest, ignore_ns=True),
        **mpd_params,
    )

    # PSSH from MPD
    psshs = _extract_widevine_psshs_from_mpd(mpd)
    if psshs:
        return psshs

    # PSSH from init
    log.debug("No PSSH found in DASH manifest; inspecting initialisation segments")
    psshs = []
    seen = set()
    for representation in _iter_widevine_dash_representations(mpd):
        log.debug(
            "Inspecting initialisation segment for representation %s",
            representation.id,
        )
        init = _fetch_dash_init_segment(session, representation, **kwargs)

        if not init:
            continue

        for pssh in _extract_widevine_psshs_from_init_segment(init):
            if pssh not in seen:
                seen.add(pssh)
                psshs.append(pssh)

    if not psshs:
        raise PluginError("Unable to resolve a Widevine PSSH from DASH manifest")

    return psshs


def _extract_widevine_psshs_from_mpd(mpd: MPD) -> list[str]:
    psshs: list[str] = []
    seen: set[str] = set()

    def extract(content_protections):
        for cp in content_protections:
            if cp.schemeIdUri.lower() != f"urn:uuid:{WIDEVINE_SYSTEM_ID}".lower():
                continue

            pssh = cp.node.findtext(f"{{{CENC_NS}}}pssh")
            if not pssh:
                continue

            pssh = pssh.strip()

            if pssh in seen:
                continue

            seen.add(pssh)
            psshs.append(pssh)

    for period in mpd.periods:
        for adaptation_set in period.adaptationSets:
            extract(adaptation_set.contentProtections)

            for representation in adaptation_set.representations:
                extract(representation.contentProtections)

    return psshs


def _iter_widevine_dash_representations(mpd: MPD) -> Iterator[Representation]:
    for period in mpd.periods:
        for adaptation_set in period.adaptationSets:
            adaptation_has_widevine = any(
                cp.schemeIdUri.lower() == f"urn:uuid:{WIDEVINE_SYSTEM_ID}".lower() for cp in adaptation_set.contentProtections
            )

            for representation in adaptation_set.representations:
                if adaptation_has_widevine or any(
                    cp.schemeIdUri.lower() == f"urn:uuid:{WIDEVINE_SYSTEM_ID}".lower()
                    for cp in representation.contentProtections
                ):
                    yield representation


def _fetch_dash_init_segment(session: Streamlink, representation: Representation, **kwargs) -> bytes | None:
    segments = representation.segments(init=True)

    try:
        segment = next(segments)
    except StopIteration:
        return None

    if not segment.init:
        return None

    request_args = dict(kwargs)
    headers = dict(request_args.pop("headers", {}) or {})

    if segment.byterange:
        start, length = segment.byterange
        end = start + length - 1 if length else ""
        headers["Range"] = f"bytes={start}-{end}"

    return session.http.get(
        segment.uri,
        headers=headers,
        **request_args,
    ).content


def _resolve_hls_psshs(session: Streamlink, url: str, **kwargs) -> list[str]:
    playlist = _parse_hls_playlist(session, url, **kwargs)

    if playlist.is_master:
        return _resolve_hls_master_psshs(session, playlist, **kwargs)

    return _resolve_hls_playlist_psshs(session, playlist, **kwargs)


def _parse_hls_playlist(session: Streamlink, url: str, **kwargs) -> M3U8DRM:
    request_args = session.http.valid_request_args(**kwargs)
    res = session.http.get(url, **request_args)
    parser = HLSStreamDRM.__parser__(url)
    return parser.parse(res.text)


def _resolve_hls_master_psshs(
    session: Streamlink,
    playlist: M3U8DRM,
    **kwargs,
) -> list[str]:
    log.debug("Inspecting HLS master playlist")

    # EXT-X-SESSION-KEY
    psshs = _extract_widevine_psshs_from_hls_playlist(playlist)
    if psshs:
        log.debug(
            "Found Widevine PSSH in HLS master playlist",
        )
        return psshs

    # Inspect variants
    for variant in playlist.playlists:
        log.debug("Inspecting variant playlist: %s", variant.uri)

        media = _parse_hls_playlist(session, variant.uri, **kwargs)

        try:
            return _resolve_hls_playlist_psshs(
                session,
                media,
                **kwargs,
            )
        except PluginError:
            continue

    raise PluginError(
        "Unable to resolve a Widevine PSSH from HLS master playlist",
    )


def _resolve_hls_playlist_psshs(
    session: Streamlink,
    playlist: M3U8DRM,
    **kwargs,
) -> list[str]:
    # EXT-X-KEY
    psshs = _extract_widevine_psshs_from_hls_playlist(playlist)
    if psshs:
        return psshs

    # EXT-X-MAP / initialization segment
    log.debug(
        "No PSSH found in HLS playlist; inspecting EXT-X-MAP",
    )

    seen_maps = set()

    for segment in playlist.segments:
        if not segment.map:
            continue

        if segment.map.uri in seen_maps:
            continue

        seen_maps.add(segment.map.uri)

        log.debug(
            "Inspecting HLS initialisation segment: %s",
            segment.map.uri,
        )

        request_args = dict(kwargs)
        headers = dict(request_args.pop("headers", {}) or {})

        if segment.map.byterange:
            start = segment.map.byterange.offset or 0
            end = start + segment.map.byterange.range - 1
            headers["Range"] = f"bytes={start}-{end}"

        data = session.http.get(
            segment.map.uri,
            headers=headers,
            **request_args,
        ).content

        psshs = _extract_widevine_psshs_from_init_segment(data)

        if psshs:
            return psshs

    raise PluginError(
        "Unable to resolve a Widevine PSSH from HLS playlist",
    )


def _extract_widevine_psshs_from_hls_playlist(playlist: M3U8DRM) -> list[str]:
    psshs = []
    seen = set()

    keys = [
        *playlist.session_keys,
        *(segment.key for segment in playlist.segments if segment.key),
    ]

    for key in keys:
        if not key or not key.uri:
            continue

        if key.key_format:
            if key.key_format.lower() != f"urn:uuid:{WIDEVINE_SYSTEM_ID}".lower():
                continue

        parsed = urlsplit(key.uri)

        if parsed.scheme != "data":
            continue

        try:
            metadata, payload = parsed.path.split(",", 1)
        except ValueError:
            continue

        if ";base64" not in metadata.lower():
            continue

        try:
            data = base64.b64decode(payload, validate=True)
        except ValueError:
            continue

        pssh = base64.b64encode(data).decode("ascii")

        if pssh not in seen:
            seen.add(pssh)
            psshs.append(pssh)

    return psshs


def _extract_widevine_psshs_from_init_segment(data: bytes) -> list[str]:
    psshs = []
    seen = set()

    container_types = {
        b"moov",
        b"moof",
        b"meta",
    }

    def extract_boxes(box_data: memoryview) -> None:
        offset = 0

        while offset + 8 <= len(box_data):
            size = int.from_bytes(box_data[offset : offset + 4], "big")
            typ = box_data[offset + 4 : offset + 8].tobytes()

            header = 8

            if size == 0:
                size = len(box_data) - offset
            elif size == 1:
                if offset + 16 > len(box_data):
                    break

                size = int.from_bytes(box_data[offset + 8 : offset + 16], "big")
                header = 16

            if size < header or offset + size > len(box_data):
                break

            body = offset + header
            end = offset + size

            if typ == b"pssh" and body + 20 <= end:
                system_id = box_data[body + 4 : body + 20]

                if system_id == WIDEVINE_SYSTEM_ID.bytes:
                    pssh = base64.b64encode(box_data[offset:end]).decode("ascii")
                    if pssh not in seen:
                        seen.add(pssh)
                        psshs.append(pssh)
            elif typ in container_types:
                child_start = body + 4 if typ == b"meta" else body
                extract_boxes(box_data[child_start:end])

            offset = end

    extract_boxes(memoryview(data))

    return psshs


def _get_json_path(path):
    def _get(value):
        for part in path:
            if isinstance(value, dict):
                try:
                    value = value[part]
                except KeyError as err:
                    raise PluginError(
                        f"JSON path key not found: {part!r}",
                    ) from err

            elif isinstance(value, list):
                try:
                    value = value[int(part)]
                except ValueError as err:
                    raise PluginError(
                        f"Expected array index, got {part!r}",
                    ) from err
                except IndexError as err:
                    raise PluginError(
                        f"Array index out of range: {part}",
                    ) from err

            else:
                raise PluginError(
                    f"Cannot access {part!r} in {type(value).__name__}",
                )

        return value

    return _get


@pluginmatcher(
    re.compile(
        r"widevine://(?P<url>\S+\.(?P<type>mpd|m3u8)(?:\?\S*)?)(?:\s(?P<params>.+))?$",
        re.IGNORECASE,
    ),
)
@pluginargument(
    "pssh",
    metavar="PSSH[,PSSH2,...]",
    type="comma_list",
    help="""
        Widevine PSSH data. Multiple PSSH strings can be supplied, comma-separated.
        If omitted, the plugin will attempt to extract PSSH data automatically.
    """,
)
@pluginargument(
    "cdm-device",
    metavar="FILEPATH",
    help="""
        Path to the local Widevine device (.wvd) file.
    """,
)
@pluginargument(
    "device",
    metavar="FILEPATH",
    help="""
        Alias for --widevine-cdm-device.
    """,
)
@pluginargument(
    "cdm-remote-host",
    metavar="URL",
    help="""
        URL of a pywidevine serve API. When provided, remote CDM options are used
        instead of a local device file.
    """,
)
@pluginargument(
    "cdm-remote-secret",
    metavar="SECRET",
    sensitive=True,
    help="""
        Secret key for the pywidevine serve API.
    """,
)
@pluginargument(
    "cdm-remote-device-name",
    metavar="NAME",
    help="""
        Device name configured on the pywidevine serve API.
    """,
)
@pluginargument(
    "cdm-remote-device-type",
    metavar="{CHROME,ANDROID}",
    choices=["CHROME", "ANDROID"],
    help="""
        Device type configured on the pywidevine serve API.
    """,
)
@pluginargument(
    "cdm-remote-system-id",
    metavar="ID",
    type="int",
    help="""
        Widevine system ID configured on the pywidevine serve API.
    """,
)
@pluginargument(
    "cdm-remote-security-level",
    metavar="LEVEL",
    type="int",
    help="""
        Device security level configured on the pywidevine serve API.
    """,
)
@pluginargument(
    "license-url",
    required=True,
    metavar="URL",
    help="""
        Widevine license server URL.
    """,
)
@pluginargument(
    "license-header",
    metavar="KEY=VALUE",
    type="keyvalue",
    action="append",
    help="""
        A header to add to the license server HTTP request.

        Can be repeated to add multiple headers.
    """,
)
@pluginargument(
    "license-format",
    metavar="{raw,json}",
    choices=["raw", "json"],
    default="raw",
    help="""
        License server response format.
    """,
)
@pluginargument(
    "license-path",
    metavar="KEY[,KEY2,...]",
    type="comma_list",
    help="""
        Comma-separated path to the license message in a JSON response.
        Path components access object keys or array indexes depending on
        the type of the current value.

        Required if license-format is set to "json".
    """,
)
class Widevine(Plugin):
    def get_option(self, key: str):
        base_get_option = super().get_option
        for canonical, aliases in OPTION_ALIASES.items():
            if key == canonical or key in aliases:
                values = [(name, value) for name in (canonical, *aliases) if (value := base_get_option(name)) is not None]
                if len(values) > 1 and any(value != values[0][1] for _, value in values[1:]):
                    option_names = ", ".join(f"--widevine-{name}" for name, _ in values)
                    raise PluginError(f"Conflicting values were provided for options {option_names}")

                return values[0][1] if values else None

        return base_get_option(key)

    def _get_device_path(self) -> Path:
        if device := self.get_option("cdm-device"):
            return Path(device)

        if env := os.getenv("STREAMLINK_WIDEVINE_CDM_DEVICE"):
            return Path(env)

        default = CONFIG_DIR / "device.wvd"
        if default.is_file():
            return default

        raise PluginError(
            "No local Widevine device found. "
            "Provide a device path via --widevine-cdm-device, "
            "or set the STREAMLINK_WIDEVINE_CDM_DEVICE environment variable, "
            f"or place device.wvd in the Streamlink config directory ({CONFIG_DIR}).",
        )

    def _get_cdm(self) -> tuple[Cdm, dict[str, str]]:
        device_path = self.get_option("cdm-device")
        remote_options = {
            "host": self.get_option("cdm-remote-host"),
            "secret": self.get_option("cdm-remote-secret"),
            "device_name": self.get_option("cdm-remote-device-name"),
            "device_type": self.get_option("cdm-remote-device-type"),
            "system_id": self.get_option("cdm-remote-system-id"),
            "security_level": self.get_option("cdm-remote-security-level"),
        }
        configured_remote_options = {name: value for name, value in remote_options.items() if value is not None}

        if device_path is not None and configured_remote_options:
            raise PluginError(
                "Cannot combine --widevine-cdm-device with any --widevine-cdm-remote-* options",
            )

        if configured_remote_options:
            missing = set(remote_options) - configured_remote_options.keys()
            if missing:
                option_names = ", ".join(f"--widevine-cdm-remote-{name.replace('_', '-')}" for name in sorted(missing))
                raise PluginError(f"Remote CDM configuration is incomplete; provide {option_names}")

            try:
                return RemoteCdm(**configured_remote_options), {}
            except Exception as err:
                raise PluginError(f"Failed to initialise remote Widevine CDM: {err}") from err

        try:
            device = Device.load(self._get_device_path())
        except Exception as err:
            raise PluginError(f"Failed to load Widevine device: {err}") from err

        try:
            cdm = Cdm.from_device(device)

            client_info = {item.name: item.value for item in device.client_id.client_info}
            client_info["device_type"] = device.type.name

            return cdm, client_info
        except Exception as err:
            raise PluginError(f"Failed to initialise Widevine CDM: {err}") from err

    @staticmethod
    def _get_challenge_client_info(challenge: bytes) -> dict[str, str]:
        try:
            message = SignedMessage()
            message.ParseFromString(challenge)

            if message.type != SignedMessage.MessageType.Value("LICENSE_REQUEST"):
                return {}

            request = LicenseRequest()
            request.ParseFromString(message.msg)

            if not request.HasField("client_id"):
                return {}

            return {item.name: item.value for item in request.client_id.client_info}

        except (DecodeError, ValueError, TypeError):
            return {}

    def _get_license_message(self, response):
        license_format = self.get_option("license-format")

        if license_format is None or license_format == "raw":
            schema = validate.Schema(bytes)

        elif license_format == "json":
            license_path = self.get_option("license-path")

            if not license_path:
                raise PluginError(
                    "The license-path option is required for JSON license responses",
                )

            schema = validate.Schema(
                validate.parse_json(),
                validate.transform(_get_json_path(license_path)),
            )

        else:
            raise PluginError(
                f"Unsupported license response format: {license_format}",
            )

        return schema.validate(response.content)

    def _transform_license_request(
        self,
        request: dict[str, Any],
        context: Mapping[str, Any],
    ) -> dict[str, Any]:
        transformer = self.options.get("license-request-transformer")

        if transformer is None:
            return request

        if not callable(transformer):
            raise PluginError("Invalid license-request-transformer")

        try:
            transformed = transformer(request, context)
        except PluginError:
            raise
        except Exception as err:
            raise PluginError("License request transformer failed") from err

        if not isinstance(transformed, Mapping):
            raise PluginError("License request transformer must return a mapping")

        result = dict(transformed)

        if "url" not in result:
            raise PluginError("Transformed request is missing a URL")

        return result

    def _get_streams(self):
        data = self.match.groupdict()

        url = data["url"]
        params_string = data.get("params")
        params = parse_params(params_string)
        manifest_type = data["type"].lower()

        license_url = self.get_option("license-url")
        license_header = self.get_option("license-header")

        if not license_url:
            raise PluginError("The license-url option is required")

        cdm, client_info = self._get_cdm()

        psshs = self.get_option("pssh")

        if psshs:
            log.debug("Using %d supplied PSSH value(s)", len(psshs))
        else:
            log.debug("Attempting to resolve Widevine PSSH")
            try:
                psshs = _resolve_psshs(
                    self.session,
                    manifest_type,
                    url,
                    **params,
                )
            except PluginError:
                raise
            except Exception as err:
                raise PluginError(f"Failed to resolve Widevine PSSH: {err}") from err

        if not psshs:
            raise PluginError("No Widevine PSSH values were found")

        try:
            session_id = cdm.open()
        except Exception as err:
            raise PluginError(f"Failed to open Widevine CDM session: {err}") from err

        try:
            decryption_keys = {}

            for index, pssh_data in enumerate(psshs, 1):
                log.debug(
                    "Processing Widevine PSSH %d/%d",
                    index,
                    len(psshs),
                )

                try:
                    pssh = PSSH(pssh_data)
                except Exception as err:
                    raise PluginError(f"Failed to parse Widevine PSSH: {err}") from err

                try:
                    challenge = cdm.get_license_challenge(
                        session_id,
                        pssh,
                    )
                except Exception as err:
                    raise PluginError(
                        f"Failed to generate Widevine license challenge: {err}",
                    ) from err

                if not client_info:
                    client_info = self._get_challenge_client_info(
                        challenge,
                    )

                context = MappingProxyType({
                    "cdm": MappingProxyType({
                        "device_type": cdm.device_type.name,
                        "system_id": cdm.system_id,
                        "security_level": cdm.security_level,
                        "client_info": MappingProxyType(dict(client_info)),
                    }),
                })
                request = self._transform_license_request(
                    {
                        "url": license_url,
                        "data": challenge,
                        "headers": CaseInsensitiveDict(license_header or []),
                    },
                    context,
                )

                try:
                    request_url = request.pop("url")
                    response = self.session.http.post(
                        request_url,
                        **request,
                    )
                except PluginError:
                    raise
                except Exception as err:
                    raise PluginError(
                        f"Widevine license request failed: {err}",
                    ) from err

                try:
                    license_message = self._get_license_message(response)

                    cdm.parse_license(
                        session_id,
                        license_message,
                    )
                except PluginError:
                    raise
                except Exception as err:
                    raise PluginError(
                        f"Failed to parse Widevine license response: {err}",
                    ) from err

                for key in cdm.get_keys(session_id, "CONTENT"):
                    decryption_keys[key.kid.hex] = key.key.hex()

            if not decryption_keys:
                log.warning("Widevine license server returned no content keys")

            log.debug(
                "Got %d Widevine content key(s)",
                len(decryption_keys),
            )

            drm_url = f"{MANIFEST_TO_PLUGIN[manifest_type]}://{url}"
            if params_string:
                drm_url += f" {params_string}"

            options = Options({
                "decryption-key": [f"{kid}:{key}" for kid, key in decryption_keys.items()],
            })

            return self.session.streams(
                drm_url,
                options=options,
            )
        finally:
            cdm.close(session_id)


__plugin__ = Widevine
