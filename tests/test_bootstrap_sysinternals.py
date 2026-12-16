"""Offline tests for the Sysinternals (Microsoft CA-chain) install path."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MS_SUBJECT = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
PCA_2011 = "F252E794FE438E35ACE6E53762C0A234A2C52135"
PCA_2024 = "5039C8DC9ACE1CE039587E43486DE073FA459222"
ROOT_2011 = "8F43288AD272F3103B6FB1428485EA3014C0BCFE"
LEAF = "AB172913A2960A224809EE8A0C371CD47A079B72"
OTHER = "C" * 40



def pe_image(tag: bytes, machine: int = 0x8664) -> bytes:
    """A minimal PE header (MZ, e_lfanew 0x40, PE00, Machine) followed by a tag."""
    header = bytearray(0x40)
    header[:2] = b"MZ"
    header[0x3C:0x40] = (0x40).to_bytes(4, "little")
    return bytes(header) + b"PE\0\0" + machine.to_bytes(2, "little") + tag


TESTED = pe_image(b"tested-autorunsc64")
NEWER = pe_image(b"newer-autorunsc64")
X86 = pe_image(b"32-bit-autorunsc", 0x014C)
ARM64 = pe_image(b"arm64-autorunsc", 0xAA64)


def load(name: str, filename: str) -> object:
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


TOOLS = load("bootstrap_tools_sysint_test", "bootstrap_tools.py")
SIG = sys.modules["bootstrap_signature"]
SYSINT = sys.modules["bootstrap_sysinternals"]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def manifest(**trust_overrides: object) -> dict:
    trust = {
        "signer_subject": MS_SUBJECT,
        "original_filename": "autoruns.exe",
        "product_name": "Sysinternals autoruns",
        "intermediate_thumbprints": [PCA_2011, PCA_2024],
        "root_thumbprints": [ROOT_2011],
        "require_timestamp": True,
        "revoked_thumbprints": [],
    }
    trust.update(trust_overrides)
    return {
        "schema_version": "1.0",
        "policy": {"auto_download": False, "bootstrap_script": "bootstrap_tools.py", "instructions": "t"},
        "tools": [
            {
                "id": "autorunsc",
                "stable_relative_path": "Sysinternals Suite/autorunsc64.exe",
                "sha256": sha(TESTED),
                "version": "14.31",
                "download": {
                    "url": "https://download.sysinternals.com/files/Autoruns.zip",
                    "license": "Sysinternals Software License Terms",
                    "max_archive_size": 1024 * 1024,
                    "members": {"autorunsc64.exe": "autorunsc64.exe", "Eula.txt": "Eula.txt"},
                },
                "ca_signature_trust": trust,
            }
        ],
    }


def make_root(temp: Path, doc: dict, exe: bytes = TESTED) -> tuple[Path, Path]:
    root = temp / "root"
    (root / "External Tools").mkdir(parents=True)
    (root / "Sysinternals Suite").mkdir()
    (root / "External Tools" / "external_tools_manifest.json").write_text(json.dumps(doc), encoding="utf-8")
    archives = temp / "archives"
    archives.mkdir()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("autorunsc64.exe", exe)
        archive.writestr("autorunsc.exe", b"32-bit, never installed")
        archive.writestr("Eula.txt", b"eula")
    (archives / "Autoruns.zip").write_bytes(buffer.getvalue())
    return root, archives


class Checker:
    """A fake Authenticode check; each field can be changed per case."""

    def __init__(self) -> None:
        self.status = "Valid"
        self.subject = MS_SUBJECT
        self.timestamp = True
        self.chain: tuple[str, ...] = (LEAF, PCA_2024, ROOT_2011)
        self.version = "14.31.0.0"
        self.original_filename = "autoruns.exe"
        self.product_name = "Sysinternals autoruns"
        self.calls = 0

    def __call__(self, paths: list[Path]) -> dict:
        self.calls += 1
        return {
            path.resolve(): SIG.SignatureInfo(
                status=self.status,
                status_message="",
                subject=self.subject,
                issuer="CN=Microsoft Code Signing PCA 2024",
                thumbprint=self.chain[0] if self.chain else None,
                has_timestamp=self.timestamp,
                file_version="14.31",
                original_filename=self.original_filename,
                product_name=self.product_name,
                chain_thumbprints=self.chain,
                file_version_numeric=self.version,
            )
            for path in paths
        }


def install(root: Path, archives: Path, *extra: str) -> int:
    return TOOLS.install_tools(
        root,
        ["autorunsc"],
        accept_licenses=True,
        from_dir=archives,
        force="--force" in extra,
        upgrade="--upgrade" in extra,
        fetcher=TOOLS.network_fetcher,
        trust_thumbprint=None,
    )


def check_tested_install(temp: Path) -> None:
    root, archives = make_root(temp / "tested", manifest())
    checker = Checker()
    SIG.set_signature_checker(checker)
    assert install(root, archives) == 0
    folder = root / "Sysinternals Suite"
    assert (folder / "autorunsc64.exe").read_bytes() == TESTED
    assert (folder / "Eula.txt").read_bytes() == b"eula"
    # Only the declared members: the 32-bit build is never installed.
    assert not (folder / "autorunsc.exe").exists()
    pins = json.loads((root / "External Tools" / "local_pins.json").read_text(encoding="utf-8"))
    assert pins["tools"]["autorunsc"]["sha256"] == sha(TESTED) and pins["tools"]["autorunsc"]["tested"] is True
    # A tested build's signature is still checked.
    assert checker.calls == 1
    assert install(root, archives) == 0, "a second install is a no-op"
    assert TOOLS.verify_installed(root) == 0


def check_untested_build(temp: Path) -> None:
    root, archives = make_root(temp / "newer", manifest(), exe=NEWER)
    checker = Checker()
    checker.version = "14.32.0.0"
    SIG.set_signature_checker(checker)
    assert install(root, archives) == 0
    pins = json.loads((root / "External Tools" / "local_pins.json").read_text(encoding="utf-8"))
    entry = pins["tools"]["autorunsc"]
    assert entry["sha256"] == sha(NEWER) and entry["tested"] is False and entry["version"] == "14.32.0.0"
    assert TOOLS.verify_installed(root) == 0

    # The display version can disagree with the numeric one (14.31 displays "14.31"); always compare numeric fields.
    root, archives = make_root(temp / "older", manifest(), exe=NEWER)
    checker.version = "14.29.0.0"
    assert install(root, archives) == 1
    assert not (root / "Sysinternals Suite" / "autorunsc64.exe").exists()


def refused(temp: Path, name: str, change: object, **trust: object) -> None:
    root, archives = make_root(temp / name, manifest(**trust), exe=NEWER)
    checker = Checker()
    checker.version = "15.0.0.0"
    change(checker)  # type: ignore[operator]
    SIG.set_signature_checker(checker)
    assert install(root, archives) == 1, name
    assert not (root / "Sysinternals Suite" / "autorunsc64.exe").exists(), name


def check_refusals(temp: Path) -> None:
    refused(temp, "invalid", lambda c: setattr(c, "status", "HashMismatch"))
    refused(temp, "subject", lambda c: setattr(c, "subject", "CN=Microsoft Corporation (fake)"))
    refused(temp, "no_timestamp", lambda c: setattr(c, "timestamp", False))
    refused(temp, "other_ca", lambda c: setattr(c, "chain", (LEAF, OTHER, ROOT_2011)))
    refused(temp, "other_root", lambda c: setattr(c, "chain", (LEAF, PCA_2011, OTHER)))
    refused(temp, "long_chain", lambda c: setattr(c, "chain", (LEAF, OTHER, PCA_2011, ROOT_2011)))
    refused(temp, "short_chain", lambda c: setattr(c, "chain", (LEAF, ROOT_2011)))
    # Another program Microsoft signed through the same CA, renamed autorunsc64.exe.
    refused(temp, "other_program", lambda c: setattr(c, "original_filename", "msbuild.exe"))
    refused(temp, "other_product", lambda c: setattr(c, "product_name", "Microsoft Visual Studio"))
    refused(temp, "no_version_resource", lambda c: setattr(c, "original_filename", None))
    refused(temp, "revoked_leaf", lambda c: None, revoked_thumbprints=[LEAF])
    refused(temp, "revoked_ca", lambda c: None, revoked_thumbprints=[PCA_2024])


def check_architecture(temp: Path) -> None:
    # A signed 32-bit or ARM64 build renamed autorunsc64.exe is refused.
    for name, payload in (("x86", X86), ("arm64", ARM64), ("not_pe", b"plain bytes")):
        root, archives = make_root(temp / name, manifest(), exe=payload)
        checker = Checker()
        checker.version = "15.0.0.0"
        SIG.set_signature_checker(checker)
        assert install(root, archives) == 1, name
        assert not (root / "Sysinternals Suite" / "autorunsc64.exe").exists(), name
        assert checker.calls == 0, "the architecture is checked before the signature"


def check_pin_recovery(temp: Path) -> None:
    # A verified newer build already in place but without its local pin (an
    # interrupted install, a lost local_pins.json) gets its pin back.
    root, archives = make_root(temp / "recover", manifest(), exe=NEWER)
    checker = Checker()
    checker.version = "14.32.0.0"
    SIG.set_signature_checker(checker)
    (root / "Sysinternals Suite" / "autorunsc64.exe").write_bytes(NEWER)
    assert install(root, archives, "--force") == 0
    pins = json.loads((root / "External Tools" / "local_pins.json").read_text(encoding="utf-8"))
    assert pins["tools"]["autorunsc"]["sha256"] == sha(NEWER)
    assert TOOLS.verify_installed(root) == 0


def check_existing_files(temp: Path) -> None:
    root, archives = make_root(temp / "existing", manifest())
    SIG.set_signature_checker(Checker())
    exe = root / "Sysinternals Suite" / "autorunsc64.exe"
    exe.write_bytes(b"someone else's build")
    assert install(root, archives) == 1, "an unknown build is not overwritten"
    assert exe.read_bytes() == b"someone else's build"
    assert TOOLS.verify_installed(root) == 1
    assert install(root, archives, "--force") == 0
    assert exe.read_bytes() == TESTED

    # A DLL next to the tools makes --verify report the folder local-forensic refuses.
    (root / "Sysinternals Suite" / "version.dll").write_bytes(b"planted")
    state = TOOLS.installed_state(root, manifest()["tools"][0])
    assert state.startswith("UNSAFE FOLDER") and "version.dll" in state, state
    assert TOOLS.verify_installed(root) == 1


def check_spec_validation() -> None:
    base = manifest()["tools"][0]

    def bad(mutate: object) -> None:
        entry = json.loads(json.dumps(base))
        mutate(entry)  # type: ignore[operator]
        try:
            SYSINT.parse_sysinternals_spec(entry)
        except ValueError:
            return
        raise AssertionError(f"accepted: {entry}")

    bad(lambda e: e["download"].__setitem__("url", "https://live.sysinternals.com/autorunsc64.exe"))
    bad(lambda e: e["download"].__setitem__("url", "http://download.sysinternals.com/files/Autoruns.zip"))
    bad(lambda e: e["download"].__setitem__("url", "https://download.sysinternals.com/files/../x.zip"))
    bad(lambda e: e["download"]["members"].__setitem__("autorunsc64.dll", "version.dll"))
    bad(lambda e: e.__setitem__("stable_relative_path", "External Tools/Sysinternals/autorunsc64.exe"))
    bad(lambda e: e.__setitem__("stable_relative_path", "Sysinternals Suite/sub/autorunsc64.exe"))
    bad(lambda e: e["ca_signature_trust"].__setitem__("root_thumbprints", []))
    bad(lambda e: e["ca_signature_trust"].__setitem__("intermediate_thumbprints", ["not-hex"]))
    bad(lambda e: e.__setitem__("signature_trust", {"signer_subject": "x"}))
    bad(lambda e: e["download"].__setitem__("archive_sha256", "0" * 64))
    bad(lambda e: e["ca_signature_trust"].pop("original_filename"))
    bad(lambda e: e["ca_signature_trust"].__setitem__("product_name", " "))
    assert SYSINT.parse_sysinternals_spec(json.loads(json.dumps(base))).tool_id == "autorunsc"


def check_redirects_refused() -> None:
    handler = SYSINT._RefuseRedirects()
    try:
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/Autoruns.zip")
    except ValueError as exc:
        assert "redirect refused" in str(exc)
    else:
        raise AssertionError("a redirect must be refused")


def main() -> None:
    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            check_tested_install(temp)
            check_untested_build(temp)
            check_refusals(temp)
            check_architecture(temp)
            check_pin_recovery(temp)
            check_existing_files(temp)
        check_spec_validation()
        check_redirects_refused()
    finally:
        SIG.set_signature_checker(None)
    print("bootstrap Sysinternals tests passed.")


if __name__ == "__main__":
    main()
