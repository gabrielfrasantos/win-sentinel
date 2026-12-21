import hashlib
import io
import json
import threading

import pytest

from winsentinel import authenticode, updater
from winsentinel.report import Cancelled

PAYLOAD = b"MZ fake installer" * 1000
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()
NAME = "win-sentinel-0.2.0-windows-setup.exe"
LEAF = "aa" * 32
CA = "bb" * 32
PIN = updater.PinnedSigner("Test Signer", CA.upper())
GOOD = authenticode.Signature(authenticode.SIGNED, "Test Signer", (LEAF, CA))


def signed_by(sig):
    """download() kwargs: one pinned signer, and a verifier that reports ``sig``."""
    seen = []

    def verify(path):
        seen.append(path)
        return sig

    return {"pins": (PIN,), "verify": verify}, seen


PINNED, _ = signed_by(GOOD)


def release_json(**asset_extra):
    asset = {
        "name": NAME,
        "browser_download_url": f"https://example.invalid/{NAME}",
        "size": len(PAYLOAD),
        **asset_extra,
    }
    return {
        "tag_name": "v0.2.0",
        "html_url": "https://github.com/gabrielfrasantos/win-sentinel/releases/tag/v0.2.0",
        "body": "## Features\n* things",
        "assets": [
            asset,
            {"name": f"{NAME}.sha256", "browser_download_url": "https://example.invalid/sum"},
        ],
    }


class Response(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def web(monkeypatch):
    pages = {}

    def urlopen(request, timeout=None):
        return Response(pages[request.full_url])

    monkeypatch.setattr(updater, "_urlopen", urlopen)
    return pages


def test_parse_release_with_github_digest():
    r = updater.parse_release(release_json(digest=f"sha256:{DIGEST.upper()}"))
    assert (r.version, r.installer_name, r.sha256, r.installable) == ("0.2.0", NAME, DIGEST, True)
    assert updater.is_newer(r, "0.1.9") and not updater.is_newer(r, "0.2.0")
    assert updater.parse_release({**release_json(), "draft": True}) is None
    assert not updater.parse_release({**release_json(), "assets": []}).installable


def test_parse_version():
    assert updater.parse_version("v1.10.2") == (1, 10, 2)
    assert updater.parse_version("1.2.3-beta") == (0,)


def test_latest_release(web):
    web[updater.RELEASES_API] = json.dumps(release_json()).encode()
    r = updater.latest_release()
    assert r.version == "0.2.0" and r.checksum_url == "https://example.invalid/sum"


def test_download_verifies_with_checksum_file(web, tmp_path):
    r = updater.parse_release(release_json())
    web[r.installer_url] = PAYLOAD
    web[r.checksum_url] = f"{DIGEST}  {NAME}\n".encode()
    progress = []
    path = updater.download(r, lambda d, t: progress.append((d, t)), dest=tmp_path, **PINNED)
    assert path.read_bytes() == PAYLOAD and path.name == NAME
    assert progress[-1] == (len(PAYLOAD), len(PAYLOAD))
    assert not list(tmp_path.glob("*.part"))


def test_download_rejects_a_tampered_file(web, tmp_path):
    r = updater.parse_release(release_json(digest="sha256:" + "0" * 64))
    web[r.installer_url] = PAYLOAD
    with pytest.raises(updater.UpdateError, match="checksum mismatch"):
        updater.download(r, dest=tmp_path, **PINNED)
    assert list(tmp_path.iterdir()) == []


def test_download_without_checksum_is_refused(web, tmp_path):
    data = release_json()
    data["assets"] = data["assets"][:1]
    r = updater.parse_release(data)
    assert not r.installable
    with pytest.raises(updater.UpdateError, match="no checksum"):
        updater.download(r, dest=tmp_path, **PINNED)


def test_download_can_be_cancelled(web, tmp_path):
    r = updater.parse_release(release_json(digest=f"sha256:{DIGEST}"))
    web[r.installer_url] = PAYLOAD
    stop = threading.Event()
    stop.set()
    with pytest.raises(Cancelled):
        updater.download(r, stop=stop, dest=tmp_path, **PINNED)
    assert list(tmp_path.iterdir()) == []


def test_install_command_is_silent_and_relaunches(tmp_path):
    cmd = updater.install_command(tmp_path / NAME)
    assert cmd[0].endswith(NAME)
    assert {
        "/SILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/CLOSEAPPLICATIONS",
        "/RELAUNCH=1",
    } <= set(cmd)


def signed_release(web):
    r = updater.parse_release(release_json(digest=f"sha256:{DIGEST}"))
    web[r.installer_url] = PAYLOAD
    return r


def test_pinned_signer_is_accepted(web, tmp_path):
    kwargs, seen = signed_by(GOOD)
    path = updater.download(signed_release(web), dest=tmp_path, **kwargs)
    assert path.read_bytes() == PAYLOAD
    assert seen == [str(path)]


def test_hash_match_with_wrong_signer_is_rejected_and_deleted(web, tmp_path):
    wrong = authenticode.Signature(authenticode.SIGNED, "Someone Else", (LEAF, "cc" * 32))
    kwargs, seen = signed_by(wrong)
    with pytest.raises(updater.UpdateError, match="not by a pinned signer"):
        updater.download(signed_release(web), dest=tmp_path, **kwargs)
    assert seen  # the hash matched, so the signature was checked
    assert list(tmp_path.iterdir()) == []


def test_pinned_thumbprint_with_other_subject_is_rejected(web, tmp_path):
    other = authenticode.Signature(authenticode.SIGNED, "Someone Else", (LEAF, CA))
    kwargs, _ = signed_by(other)
    with pytest.raises(updater.UpdateError, match="not by a pinned signer"):
        updater.download(signed_release(web), dest=tmp_path, **kwargs)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("status", [authenticode.UNSIGNED, authenticode.INVALID])
def test_unsigned_or_invalid_installer_is_rejected(web, tmp_path, status):
    kwargs, _ = signed_by(authenticode.Signature(status))
    with pytest.raises(updater.UpdateError, match=status):
        updater.download(signed_release(web), dest=tmp_path, **kwargs)
    assert list(tmp_path.iterdir()) == []


def test_no_pinned_signer_refuses_before_downloading(web, tmp_path):
    r = signed_release(web)
    with pytest.raises(updater.UpdateError, match="Updates require a signed installer"):
        updater.download(r, dest=tmp_path, pins=())
    assert list(tmp_path.iterdir()) == []
    assert not updater.can_install(True, ())
    assert updater.can_install(False, ())


def test_signature_optional_when_not_required(web, tmp_path):
    kwargs, seen = signed_by(authenticode.Signature(authenticode.UNSIGNED))
    path = updater.download(
        signed_release(web), dest=tmp_path, require_signed=False, pins=(), verify=kwargs["verify"]
    )
    assert path.exists() and seen == []


def test_launch_rechecks_the_signature(tmp_path, monkeypatch):
    installer = tmp_path / NAME
    installer.write_bytes(PAYLOAD)
    started = []
    monkeypatch.setattr(updater.winapi, "spawn_detached", started.append)
    kwargs, _ = signed_by(authenticode.Signature(authenticode.SIGNED, "Someone Else", (LEAF,)))
    with pytest.raises(updater.UpdateError):
        updater.launch_installer(installer, **kwargs)
    assert started == [] and not installer.exists()
    installer.write_bytes(PAYLOAD)
    updater.launch_installer(installer, **PINNED)
    assert started and started[0][0] == str(installer)
    assert started[0][-1] == f"/LOG={tmp_path / 'install.log'}"


def test_signer_trusted():
    assert updater.signer_trusted(GOOD, (PIN,))
    assert updater.signer_trusted(GOOD, (updater.PinnedSigner("Test Signer", "AA:" * 31 + "AA"),))
    assert not updater.signer_trusted(GOOD, ())
    assert not updater.signer_trusted(authenticode.Signature(authenticode.SIGNED), (PIN,))


def test_clean_downloads_only_removes_installers(tmp_path):
    keep = tmp_path / NAME
    keep.write_bytes(b"x")
    (tmp_path / "win-sentinel-0.1.0-windows-setup.exe.part").write_bytes(b"x")
    (tmp_path / "other.txt").write_bytes(b"x")
    (tmp_path / "win-sentinel-0.0.1-windows-setup.exe").mkdir()
    updater.clean_downloads(keep=keep, folder=tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(
        [NAME, "other.txt", "win-sentinel-0.0.1-windows-setup.exe"]
    )


def test_updates_dir_is_secured_under_program_data(tmp_path, monkeypatch):
    secured = []
    monkeypatch.setattr(updater.winapi, "known_folder", lambda name: tmp_path / name)
    monkeypatch.setattr(updater.winapi, "secure_folder", lambda p: (secured.append(p), p.mkdir()))
    (tmp_path / "ProgramData").mkdir()
    monkeypatch.setenv("APPDATA", str(tmp_path / "elsewhere"))
    folder = updater.updates_dir()
    assert folder == tmp_path / "ProgramData" / "win-sentinel" / "updates"
    assert secured == [folder.parent, folder]


def test_unexpected_installer_name_is_refused(web, tmp_path):
    r = updater.Release(
        "0.2.0", "p", installer_name="..\\evil.exe", installer_url="u", sha256=DIGEST
    )
    with pytest.raises(updater.UpdateError, match="unexpected installer name"):
        updater.download(r, dest=tmp_path, **PINNED)
