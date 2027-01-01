import base64
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest
from streamlink import Streamlink
from streamlink.exceptions import PluginError
from streamlink.options import Options

import widevine_standalone as plugin_module


def _plugin(options, url="widevine://https://example.com/manifest.mpd"):
    return plugin_module.Widevine(
        Streamlink(),
        url,
        options=Options(options),
    )


def _pssh_box(system_id=plugin_module.WIDEVINE_SYSTEM_ID, payload=b"data"):
    body = b"\x00\x00\x00\x00" + system_id.bytes + len(payload).to_bytes(4, "big") + payload
    return (8 + len(body)).to_bytes(4, "big") + b"pssh" + body


def _mp4_box(box_type, data):
    return (8 + len(data)).to_bytes(4, "big") + box_type + data


class _FakeCdm:
    def __init__(self, *, keys=(), failure=None):
        self.keys = keys
        self.failure = failure
        self.closed = []
        self.challenges = []
        self.licenses = []
        self.key_queries = []

    def open(self):
        if self.failure == "open":
            raise ValueError("open failed")
        return b"session"

    def get_license_challenge(self, session_id, pssh):
        if self.failure == "challenge":
            raise ValueError("challenge failed")
        self.challenges.append((session_id, pssh))
        return b"challenge"

    def parse_license(self, session_id, license_message):
        if self.failure == "parse":
            raise ValueError("license parse failed")
        self.licenses.append((session_id, license_message))

    def get_keys(self, session_id, key_type):
        self.key_queries.append((session_id, key_type))
        return self.keys

    def close(self, session_id):
        self.closed.append(session_id)


def test_remote_cdm_is_initialized_from_options(monkeypatch):
    expected = object()
    remote_options = {
        "host": "https://cdm.example.com",
        "secret": "api-secret",
        "device_name": "test-device",
        "device_type": "CHROME",
        "system_id": 1234,
        "security_level": 1,
    }
    received = {}

    def remote_cdm(**kwargs):
        received.update(kwargs)
        return expected

    monkeypatch.setattr(plugin_module, "RemoteCdm", remote_cdm)
    plugin = _plugin({f"cdm-remote-{key.replace('_', '-')}": value for key, value in remote_options.items()})

    assert plugin._get_cdm() is expected
    assert received == remote_options


@pytest.mark.parametrize("option", ["cdm-device", "device"])
def test_device_path_option_and_legacy_alias(option):
    plugin = _plugin({option: "device.wvd"})

    assert plugin._get_device_path() == Path("device.wvd")


def test_conflicting_device_option_aliases_are_rejected():
    plugin = _plugin({"cdm-device": "new.wvd", "device": "old.wvd"})

    with pytest.raises(PluginError, match="Conflicting values"):
        plugin._get_device_path()


def test_matching_device_option_alias_values_are_accepted():
    plugin = _plugin({"cdm-device": "same.wvd", "device": "same.wvd"})

    assert plugin._get_device_path() == Path("same.wvd")


def test_cdm_option_aliases_are_registered():
    arguments = {argument.argument_name("widevine"): argument for argument in plugin_module.Widevine.arguments}

    for canonical, aliases in plugin_module.OPTION_ALIASES.items():
        assert f"--widevine-{canonical}" in arguments
        assert all(f"--widevine-{alias}" in arguments for alias in aliases)

    assert arguments["--widevine-cdm-remote-secret"].sensitive
    assert arguments["--widevine-cdm-remote-device-type"].choices == ("CHROME", "ANDROID")


def test_missing_device_error_mentions_remote_cdm_options(monkeypatch, tmp_path):
    monkeypatch.delenv("STREAMLINK_WIDEVINE_CDM_DEVICE", raising=False)
    monkeypatch.setattr(plugin_module, "CONFIG_DIR", tmp_path)

    with pytest.raises(PluginError, match="all --widevine-cdm-remote-\\* options"):
        _plugin({})._get_device_path()


def test_remote_cdm_requires_all_configuration_options():
    plugin = _plugin({"cdm-remote-host": "https://cdm.example.com"})

    with pytest.raises(PluginError, match="Remote CDM configuration is incomplete"):
        plugin._get_cdm()


def test_device_option_cannot_be_combined_with_remote_cdm(monkeypatch):
    plugin = _plugin({"device": "device.wvd", "cdm-remote-host": "https://cdm.example.com"})
    monkeypatch.setattr(plugin_module.Device, "load", lambda *args: pytest.fail("local device should not load"))

    with pytest.raises(PluginError, match=r"Cannot combine.*remote"):
        plugin._get_cdm()


def test_device_path_uses_environment_variable(monkeypatch, tmp_path):
    monkeypatch.setenv("STREAMLINK_WIDEVINE_CDM_DEVICE", str(tmp_path / "env-device.wvd"))

    assert _plugin({})._get_device_path() == tmp_path / "env-device.wvd"


def test_device_path_uses_config_directory_default(monkeypatch, tmp_path):
    default = tmp_path / "device.wvd"
    default.touch()
    monkeypatch.delenv("STREAMLINK_WIDEVINE_CDM_DEVICE", raising=False)
    monkeypatch.setattr(plugin_module, "CONFIG_DIR", tmp_path)

    assert _plugin({})._get_device_path() == default


def test_local_cdm_loads_device_and_initializes_cdm(monkeypatch):
    device = object()
    expected = object()
    loaded_paths = []
    initialized_devices = []

    def load(path):
        loaded_paths.append(path)
        return device

    def from_device(loaded_device):
        initialized_devices.append(loaded_device)
        return expected

    monkeypatch.setattr(plugin_module.Device, "load", load)
    monkeypatch.setattr(plugin_module.Cdm, "from_device", from_device)
    plugin = _plugin({"cdm-device": "device.wvd"})

    assert plugin._get_cdm() is expected
    assert loaded_paths == [Path("device.wvd")]
    assert initialized_devices == [device]


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        ("load", "Failed to load Widevine device"),
        ("initialize", "Failed to initialize Widevine CDM"),
    ],
)
def test_local_cdm_initialization_errors_are_reported(monkeypatch, failure, message):
    if failure == "load":
        monkeypatch.setattr(plugin_module.Device, "load", lambda path: (_ for _ in ()).throw(ValueError("bad device")))
    else:
        monkeypatch.setattr(plugin_module.Device, "load", lambda path: object())
        monkeypatch.setattr(
            plugin_module.Cdm,
            "from_device",
            lambda device: (_ for _ in ()).throw(ValueError("cdm failed")),
        )

    with pytest.raises(PluginError, match=message):
        _plugin({"cdm-device": "device.wvd"})._get_cdm()


def test_remote_cdm_initialization_errors_are_reported(monkeypatch):
    monkeypatch.setattr(
        plugin_module,
        "RemoteCdm",
        lambda **kwargs: (_ for _ in ()).throw(ValueError("remote unavailable")),
    )
    options = {
        "cdm-remote-host": "https://cdm.example.com",
        "cdm-remote-secret": "secret",
        "cdm-remote-device-name": "device",
        "cdm-remote-device-type": "CHROME",
        "cdm-remote-system-id": 1234,
        "cdm-remote-security-level": 1,
    }

    with pytest.raises(PluginError, match="Failed to initialize remote Widevine CDM"):
        _plugin(options)._get_cdm()


def test_license_message_supports_raw_bytes():
    plugin = _plugin({})
    response = SimpleNamespace(content=b"raw-license")

    assert plugin._get_license_message(response) == b"raw-license"


def test_license_message_supports_nested_json_path_and_array_index():
    plugin = _plugin({
        "license-format": "json",
        "license-path": ["response", "licenses", "0", "message"],
    })
    response = SimpleNamespace(content=b'{"response":{"licenses":[{"message":"BASE64-LICENSE"}]}}')

    assert plugin._get_license_message(response) == "BASE64-LICENSE"


def test_license_message_rejects_unknown_format():
    plugin = _plugin({"license-format": "unsupported"})

    with pytest.raises(PluginError, match="Unsupported license response format"):
        plugin._get_license_message(SimpleNamespace(content=b"license"))


@pytest.mark.parametrize(
    ("path", "content", "message"),
    [
        (None, b'{"license":"value"}', "license-path option is required"),
        (["missing"], b"{}", "JSON path key not found"),
        (["items", "4"], b'{"items":[]}', "Array index out of range"),
        (["items", "nope"], b'{"items":[]}', "Expected array index"),
        (["value", "key"], b'{"value":1}', "Cannot access"),
    ],
)
def test_json_license_path_errors_are_reported(path, content, message):
    options = {"license-format": "json"}
    if path is not None:
        options["license-path"] = path

    with pytest.raises(PluginError, match=message):
        _plugin(options)._get_license_message(SimpleNamespace(content=content))


def test_pssh_extraction_from_initialization_segment_deduplicates_and_filters_system_id():
    expected = _pssh_box()
    other = _pssh_box(UUID("00000000-0000-0000-0000-000000000001"))
    data = expected + other + expected

    assert plugin_module._extract_widevine_psshs_from_init_segment(data) == [
        base64.b64encode(expected).decode("ascii"),
    ]


def test_pssh_extraction_ignores_truncated_boxes():
    valid = _pssh_box()
    truncated = (len(valid) + 1).to_bytes(4, "big") + valid[4:]

    assert plugin_module._extract_widevine_psshs_from_init_segment(truncated) == []


def test_pssh_extraction_finds_boxes_nested_in_moov():
    pssh = _pssh_box()
    init_segment = _mp4_box(b"ftyp", b"") + _mp4_box(b"moov", pssh)

    assert plugin_module._extract_widevine_psshs_from_init_segment(init_segment) == [
        base64.b64encode(pssh).decode("ascii"),
    ]


def test_pssh_extraction_supports_extended_size_boxes():
    pssh = _pssh_box()
    extended = b"\x00\x00\x00\x01pssh" + (16 + len(pssh) - 8).to_bytes(8, "big") + pssh[8:]

    assert plugin_module._extract_widevine_psshs_from_init_segment(extended) == [
        base64.b64encode(extended).decode("ascii"),
    ]


def test_mpd_pssh_extraction_deduplicates_and_only_accepts_widevine():
    def protection(system_id, pssh):
        node = ET.Element("ContentProtection")
        ET.SubElement(node, f"{{{plugin_module.CENC_NS}}}pssh").text = pssh
        return SimpleNamespace(schemeIdUri=f"urn:uuid:{system_id}", node=node)

    expected = " first-pssh "
    rep = SimpleNamespace(
        contentProtections=[
            protection(plugin_module.WIDEVINE_SYSTEM_ID, expected),
            protection(UUID("00000000-0000-0000-0000-000000000001"), "other"),
        ],
    )
    adaptation_set = SimpleNamespace(
        contentProtections=[
            protection(str(plugin_module.WIDEVINE_SYSTEM_ID).upper(), expected),
            protection(plugin_module.WIDEVINE_SYSTEM_ID, "second"),
        ],
        representations=[rep],
    )
    mpd = SimpleNamespace(periods=[SimpleNamespace(adaptationSets=[adaptation_set])])

    assert plugin_module._extract_widevine_psshs_from_mpd(mpd) == ["first-pssh", "second"]


def test_dash_representation_iterator_filters_non_widevine_content():
    widevine = SimpleNamespace(schemeIdUri=f"urn:uuid:{plugin_module.WIDEVINE_SYSTEM_ID}")
    other = SimpleNamespace(schemeIdUri="urn:uuid:00000000-0000-0000-0000-000000000001")
    expected = SimpleNamespace(contentProtections=[widevine])
    excluded = SimpleNamespace(contentProtections=[other])
    adaptation_set = SimpleNamespace(contentProtections=[], representations=[expected, excluded])
    mpd = SimpleNamespace(periods=[SimpleNamespace(adaptationSets=[adaptation_set])])

    assert list(plugin_module._iter_widevine_dash_representations(mpd)) == [expected]


def test_dash_representation_iterator_inherits_adaptation_protection():
    widevine = SimpleNamespace(schemeIdUri=f"urn:uuid:{plugin_module.WIDEVINE_SYSTEM_ID}")
    reps = [SimpleNamespace(contentProtections=[]), SimpleNamespace(contentProtections=[])]
    adaptation_set = SimpleNamespace(contentProtections=[widevine], representations=reps)
    mpd = SimpleNamespace(periods=[SimpleNamespace(adaptationSets=[adaptation_set])])

    assert list(plugin_module._iter_widevine_dash_representations(mpd)) == reps


def test_fetch_dash_init_segment_uses_range_request():
    segment = SimpleNamespace(
        init=True,
        uri="https://cdn.example.com/init.mp4",
        byterange=(100, 50),
    )
    representation = SimpleNamespace(segments=lambda *, init: iter([segment]))
    received = {}

    class Http:
        @staticmethod
        def get(url, headers, **kwargs):
            received.update(url=url, headers=headers, **kwargs)
            return SimpleNamespace(content=b"init")

    result = plugin_module._fetch_dash_init_segment(
        SimpleNamespace(http=Http()),
        representation,
        cookies={"session": "cookie"},
        headers={"Authorization": "Bearer token"},
    )

    assert result == b"init"
    assert received == {
        "url": segment.uri,
        "headers": {"Authorization": "Bearer token", "Range": "bytes=100-149"},
        "cookies": {"session": "cookie"},
    }


def test_fetch_dash_init_segment_skips_missing_init():
    representation = SimpleNamespace(segments=lambda *, init: iter([]))

    assert plugin_module._fetch_dash_init_segment(None, representation) is None


def test_fetch_dash_init_segment_skips_non_init_segment():
    segment = SimpleNamespace(init=False)
    representation = SimpleNamespace(segments=lambda *, init: iter([segment]))

    assert plugin_module._fetch_dash_init_segment(None, representation) is None


def test_pssh_extraction_supports_zero_size_box():
    pssh = _pssh_box()
    zero_size = b"\x00\x00\x00\x00pssh" + pssh[8:]

    assert plugin_module._extract_widevine_psshs_from_init_segment(zero_size) == [
        base64.b64encode(zero_size).decode("ascii"),
    ]


def test_dash_resolver_uses_manifest_pssh_before_fetching_init(monkeypatch):
    expected = ["manifest-pssh"]
    mpd = object()
    monkeypatch.setattr(plugin_module.DASHStream, "fetch_manifest", lambda *args, **kwargs: ("xml", {}))
    monkeypatch.setattr(plugin_module, "parse_xml", lambda manifest, **kwargs: "parsed xml")
    monkeypatch.setattr(plugin_module, "MPD", lambda *args, **kwargs: mpd)
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_mpd", lambda value: expected)
    monkeypatch.setattr(
        plugin_module,
        "_fetch_dash_init_segment",
        lambda *args: pytest.fail("init segment should not be fetched when the manifest has PSSH"),
    )

    assert plugin_module._resolve_dash_psshs(object(), "https://media.example/manifest.mpd") == expected


def test_dash_resolver_extracts_pssh_from_real_mpd(monkeypatch):
    manifest = f"""\
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" xmlns:cenc="{plugin_module.CENC_NS}"
     profiles="urn:mpeg:dash:profile:isoff-live:2011" type="static"
     mediaPresentationDuration="PT10S" minBufferTime="PT1S">
  <Period>
    <AdaptationSet>
      <ContentProtection schemeIdUri="urn:uuid:{plugin_module.WIDEVINE_SYSTEM_ID}">
        <cenc:pssh>YWJj</cenc:pssh>
      </ContentProtection>
      <Representation id="video" bandwidth="1000" mimeType="video/mp4" />
    </AdaptationSet>
  </Period>
</MPD>
"""
    monkeypatch.setattr(plugin_module.DASHStream, "fetch_manifest", lambda *args, **kwargs: (manifest, {}))

    assert plugin_module._resolve_dash_psshs(object(), "https://media.example/manifest.mpd") == ["YWJj"]


def test_dash_resolver_falls_back_to_init_segment_psshs(monkeypatch):
    rep = SimpleNamespace(id="video")
    expected = ["init-pssh"]
    monkeypatch.setattr(plugin_module.DASHStream, "fetch_manifest", lambda *args, **kwargs: ("xml", {}))
    monkeypatch.setattr(plugin_module, "parse_xml", lambda manifest, **kwargs: "parsed xml")
    monkeypatch.setattr(plugin_module, "MPD", lambda *args, **kwargs: object())
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_mpd", lambda mpd: [])
    monkeypatch.setattr(plugin_module, "_iter_widevine_dash_representations", lambda mpd: [rep, rep])
    monkeypatch.setattr(plugin_module, "_fetch_dash_init_segment", lambda session, representation: b"init")
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_init_segment", lambda data: expected)

    assert plugin_module._resolve_dash_psshs(object(), "https://media.example/manifest.mpd") == expected


def test_dash_resolver_reports_missing_pssh(monkeypatch):
    monkeypatch.setattr(plugin_module.DASHStream, "fetch_manifest", lambda *args, **kwargs: ("xml", {}))
    monkeypatch.setattr(plugin_module, "parse_xml", lambda manifest, **kwargs: "parsed xml")
    monkeypatch.setattr(plugin_module, "MPD", lambda *args, **kwargs: object())
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_mpd", lambda mpd: [])
    monkeypatch.setattr(plugin_module, "_iter_widevine_dash_representations", lambda mpd: [])

    with pytest.raises(PluginError, match="Unable to resolve a Widevine PSSH from DASH"):
        plugin_module._resolve_dash_psshs(object(), "https://media.example/manifest.mpd")


@pytest.mark.parametrize(("manifest_type", "resolver"), [("mpd", "_resolve_dash_psshs"), ("m3u8", "_resolve_hls_psshs")])
def test_pssh_resolver_dispatches_by_manifest_type(monkeypatch, manifest_type, resolver):
    expected = ["pssh"]
    called = []
    monkeypatch.setattr(
        plugin_module,
        resolver,
        lambda session, url, **kwargs: called.append((session, url, kwargs)) or expected,
    )

    assert plugin_module._resolve_psshs("session", manifest_type, "url", token="x") == expected
    assert called == [("session", "url", {"token": "x"})]


def test_pssh_resolver_rejects_unsupported_manifest_type():
    with pytest.raises(PluginError, match="Unsupported stream type"):
        plugin_module._resolve_psshs(object(), "mp4", "url")


def test_hls_parser_reads_session_keys():
    pssh = base64.b64encode(b"pssh-data").decode("ascii")
    manifest = (
        "#EXTM3U\n"
        "#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,"
        f'URI="data:application/octet-stream;base64,{pssh}",'
        f'KEYFORMAT="urn:uuid:{plugin_module.WIDEVINE_SYSTEM_ID}"\n'
    )

    playlist = plugin_module.M3U8ParserDRM("https://media.example/master.m3u8").parse(manifest)

    assert len(playlist.session_keys) == 1
    assert playlist.session_keys[0].uri.endswith(pssh)


def test_parse_hls_playlist_uses_streamlink_request_arguments():
    manifest = "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\nsegment.ts\n"
    calls = []

    class Http:
        @staticmethod
        def valid_request_args(**kwargs):
            return {"headers": kwargs}

        @staticmethod
        def get(url, **kwargs):
            calls.append((url, kwargs))
            return SimpleNamespace(text=manifest)

    playlist = plugin_module._parse_hls_playlist(
        SimpleNamespace(http=Http()),
        "https://media.example/playlist.m3u8",
        cookies={"session": "cookie"},
    )

    assert isinstance(playlist, plugin_module.M3U8DRM)
    assert calls == [
        ("https://media.example/playlist.m3u8", {"headers": {"cookies": {"session": "cookie"}}}),
    ]


@pytest.mark.parametrize(
    ("is_master", "resolver"),
    [(True, "_resolve_hls_master_psshs"), (False, "_resolve_hls_playlist_psshs")],
)
def test_hls_pssh_resolver_uses_playlist_kind(monkeypatch, is_master, resolver):
    playlist = SimpleNamespace(is_master=is_master)
    expected = ["resolved-pssh"]
    monkeypatch.setattr(plugin_module, "_parse_hls_playlist", lambda *args, **kwargs: playlist)
    monkeypatch.setattr(
        plugin_module,
        resolver,
        lambda session, value, **kwargs: expected,
    )

    assert plugin_module._resolve_hls_psshs(object(), "https://media.example/playlist.m3u8") == expected


def test_hls_pssh_extraction_filters_invalid_and_duplicate_keys():
    pssh = base64.b64encode(b"pssh-data").decode("ascii")
    uri = f"data:application/octet-stream;base64,{pssh}"
    valid_key = SimpleNamespace(key_format=f"urn:uuid:{plugin_module.WIDEVINE_SYSTEM_ID}", uri=uri)
    playlist = SimpleNamespace(
        session_keys=[valid_key, valid_key],
        segments=[
            SimpleNamespace(key=SimpleNamespace(key_format="urn:uuid:other", uri=uri)),
            SimpleNamespace(key=SimpleNamespace(key_format=None, uri="https://license.example/key")),
            SimpleNamespace(key=SimpleNamespace(key_format=None, uri="data:foo;base64,***")),
        ],
    )

    assert plugin_module._extract_widevine_psshs_from_hls_playlist(playlist) == [pssh]


def test_hls_master_uses_session_key_pssh_without_loading_variants(monkeypatch):
    playlist = SimpleNamespace()
    expected = ["session-pssh"]
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_hls_playlist", lambda value: expected)
    monkeypatch.setattr(
        plugin_module,
        "_parse_hls_playlist",
        lambda *args, **kwargs: pytest.fail("variants should not load when session-key PSSH exists"),
    )

    assert plugin_module._resolve_hls_master_psshs(object(), playlist) == expected


def test_hls_master_continues_to_next_variant_after_missing_pssh(monkeypatch):
    variants = [SimpleNamespace(uri="variant-1"), SimpleNamespace(uri="variant-2")]
    master = SimpleNamespace(playlists=variants)
    media = object()
    calls = []
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_hls_playlist", lambda playlist: [])
    monkeypatch.setattr(plugin_module, "_parse_hls_playlist", lambda session, url, **kwargs: media)

    def resolve(session, playlist, **kwargs):
        calls.append(playlist)
        if len(calls) == 1:
            raise PluginError("no pssh")
        return ["variant-pssh"]

    monkeypatch.setattr(plugin_module, "_resolve_hls_playlist_psshs", resolve)

    assert plugin_module._resolve_hls_master_psshs(object(), master) == ["variant-pssh"]
    assert calls == [media, media]


def test_hls_master_reports_missing_pssh_after_all_variants(monkeypatch):
    master = SimpleNamespace(playlists=[SimpleNamespace(uri="variant.m3u8")])
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_hls_playlist", lambda playlist: [])
    monkeypatch.setattr(plugin_module, "_parse_hls_playlist", lambda *args, **kwargs: object())
    monkeypatch.setattr(
        plugin_module,
        "_resolve_hls_playlist_psshs",
        lambda *args, **kwargs: (_ for _ in ()).throw(PluginError("no pssh")),
    )

    with pytest.raises(PluginError, match="Unable to resolve a Widevine PSSH from HLS master playlist"):
        plugin_module._resolve_hls_master_psshs(object(), master)


def test_hls_playlist_finds_pssh_in_init_map_and_deduplicates_maps(monkeypatch):
    init_map = SimpleNamespace(uri="init.mp4", byterange=SimpleNamespace(offset=5, range=10))
    segments = [SimpleNamespace(map=init_map), SimpleNamespace(map=init_map)]
    playlist = SimpleNamespace(segments=segments)
    received = []

    class Http:
        @staticmethod
        def get(uri, headers, **kwargs):
            received.append((uri, headers, kwargs))
            return SimpleNamespace(content=b"init")

    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_hls_playlist", lambda value: [])
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_init_segment", lambda data: ["init-pssh"])

    assert plugin_module._resolve_hls_playlist_psshs(
        SimpleNamespace(http=Http()),
        playlist,
        timeout=10,
        headers={"Authorization": "Bearer token"},
    ) == ["init-pssh"]
    assert received == [
        ("init.mp4", {"Authorization": "Bearer token", "Range": "bytes=5-14"}, {"timeout": 10}),
    ]


def test_hls_playlist_returns_pssh_from_key_without_fetching_init(monkeypatch):
    playlist = SimpleNamespace(
        segments=[SimpleNamespace(map=None)],
    )
    expected = ["key-pssh"]
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_hls_playlist", lambda value: expected)

    assert plugin_module._resolve_hls_playlist_psshs(None, playlist) == expected


def test_hls_playlist_does_not_fetch_duplicate_maps(monkeypatch):
    init_map = SimpleNamespace(uri="init.mp4", byterange=None)
    playlist = SimpleNamespace(segments=[SimpleNamespace(map=init_map), SimpleNamespace(map=init_map)])
    received = []

    class Http:
        @staticmethod
        def get(uri, headers, **kwargs):
            received.append(uri)
            return SimpleNamespace(content=b"init")

    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_hls_playlist", lambda value: [])
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_init_segment", lambda data: [])

    with pytest.raises(PluginError, match="Unable to resolve a Widevine PSSH from HLS playlist"):
        plugin_module._resolve_hls_playlist_psshs(SimpleNamespace(http=Http()), playlist)

    assert received == ["init.mp4"]


def test_hls_playlist_reports_missing_pssh(monkeypatch):
    playlist = SimpleNamespace(segments=[SimpleNamespace(map=None)])
    monkeypatch.setattr(plugin_module, "_extract_widevine_psshs_from_hls_playlist", lambda value: [])

    with pytest.raises(PluginError, match="Unable to resolve a Widevine PSSH from HLS playlist"):
        plugin_module._resolve_hls_playlist_psshs(SimpleNamespace(), playlist)


def _mock_stream_outputs(plugin, monkeypatch, *, post_error=None):
    posts = []
    streams = []

    def post(url, *, data, headers):
        posts.append((url, data, headers))
        if post_error:
            raise post_error
        return SimpleNamespace(content=b"license-message")

    def open_streams(url, *, options):
        streams.append((url, options))
        return {"best": "stream"}

    monkeypatch.setattr(plugin.session.http, "post", post)
    monkeypatch.setattr(plugin.session, "streams", open_streams)
    return posts, streams


def test_get_streams_processes_psshs_and_passes_content_keys(monkeypatch):
    kid = UUID("00112233-4455-6677-8899-aabbccddeeff")
    keys = [
        SimpleNamespace(kid=kid, key=bytes.fromhex("0123456789abcdef")),
        SimpleNamespace(
            kid=UUID("ffeeddcc-bbaa-9988-7766-554433221100"),
            key=bytes.fromhex("fedcba9876543210"),
        ),
    ]
    cdm = _FakeCdm(keys=keys)
    plugin = _plugin({
        "license-url": "https://license.example.com",
        "license-header": [("Authorization", "Bearer token")],
        "pssh": ["pssh-one", "pssh-two"],
    })
    posts, streams = _mock_stream_outputs(plugin, monkeypatch)
    monkeypatch.setattr(plugin, "_get_cdm", lambda: cdm)
    monkeypatch.setattr(plugin_module, "PSSH", lambda value: f"parsed:{value}")

    assert plugin._get_streams() == {"best": "stream"}
    assert cdm.challenges == [(b"session", "parsed:pssh-one"), (b"session", "parsed:pssh-two")]
    assert cdm.licenses == [(b"session", b"license-message"), (b"session", b"license-message")]
    assert cdm.key_queries == [(b"session", "CONTENT"), (b"session", "CONTENT")]
    assert posts == [
        ("https://license.example.com", b"challenge", {"Authorization": "Bearer token"}),
        ("https://license.example.com", b"challenge", {"Authorization": "Bearer token"}),
    ]
    assert streams[0][0] == "dashdrm://https://example.com/manifest.mpd"
    assert streams[0][1].get("decryption-key") == [
        f"{kid.hex}:0123456789abcdef",
        "ffeeddccbbaa99887766554433221100:fedcba9876543210",
    ]
    assert cdm.closed == [b"session"]


def test_get_streams_resolves_pssh_automatically(monkeypatch):
    cdm = _FakeCdm()
    plugin = _plugin(
        {"license-url": "https://license.example.com"},
        url="widevine://https://example.com/manifest.m3u8 foo=bar",
    )
    _, streams = _mock_stream_outputs(plugin, monkeypatch)
    monkeypatch.setattr(plugin, "_get_cdm", lambda: cdm)
    monkeypatch.setattr(plugin_module, "PSSH", lambda value: value)
    resolved = []

    def resolve(session, manifest_type, url, **kwargs):
        resolved.append((session, manifest_type, url, kwargs))
        return ["resolved-pssh"]

    monkeypatch.setattr(plugin_module, "_resolve_psshs", resolve)

    plugin._get_streams()

    assert resolved == [(plugin.session, "m3u8", "https://example.com/manifest.m3u8", {"foo": "bar"})]
    assert cdm.challenges == [(b"session", "resolved-pssh")]
    assert streams[0][0] == "hlsdrm://https://example.com/manifest.m3u8 foo=bar"


def test_get_streams_requires_license_url_before_initializing_cdm(monkeypatch):
    plugin = _plugin({})
    monkeypatch.setattr(plugin, "_get_cdm", lambda: pytest.fail("CDM should not initialize"))

    with pytest.raises(PluginError, match="license-url option is required"):
        plugin._get_streams()


def test_get_streams_reports_no_resolved_pssh(monkeypatch):
    plugin = _plugin({"license-url": "https://license.example.com"})
    monkeypatch.setattr(plugin, "_get_cdm", _FakeCdm)
    monkeypatch.setattr(plugin_module, "_resolve_psshs", lambda *args, **kwargs: [])

    with pytest.raises(PluginError, match="No Widevine PSSH values were found"):
        plugin._get_streams()


def test_get_streams_wraps_pssh_resolution_errors(monkeypatch):
    plugin = _plugin({"license-url": "https://license.example.com"})
    monkeypatch.setattr(plugin, "_get_cdm", _FakeCdm)
    monkeypatch.setattr(
        plugin_module,
        "_resolve_psshs",
        lambda *args, **kwargs: (_ for _ in ()).throw(ValueError("bad manifest")),
    )

    with pytest.raises(PluginError, match="Failed to resolve Widevine PSSH"):
        plugin._get_streams()


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        ("open", "Failed to open Widevine CDM session"),
        ("parse_pssh", "Failed to parse Widevine PSSH"),
        ("challenge", "Failed to generate Widevine license challenge"),
        ("request", "Widevine license request failed"),
        ("parse", "Failed to parse Widevine license response"),
    ],
)
def test_get_streams_reports_cdm_and_license_failures(monkeypatch, failure, message):
    cdm = _FakeCdm(failure=failure)
    plugin = _plugin({
        "license-url": "https://license.example.com",
        "pssh": ["pssh-data"],
    })
    _mock_stream_outputs(
        plugin,
        monkeypatch,
        post_error=RuntimeError("request failed") if failure == "request" else None,
    )
    monkeypatch.setattr(plugin, "_get_cdm", lambda: cdm)
    if failure == "parse_pssh":
        monkeypatch.setattr(
            plugin_module,
            "PSSH",
            lambda value: (_ for _ in ()).throw(ValueError("bad pssh")),
        )
    else:
        monkeypatch.setattr(plugin_module, "PSSH", lambda value: value)

    with pytest.raises(PluginError, match=message):
        plugin._get_streams()

    if failure == "open":
        assert cdm.closed == []
    else:
        assert cdm.closed == [b"session"]
