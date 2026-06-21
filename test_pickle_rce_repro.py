"""
Reproduction & verification for GHSA-33xw-247w-6hmc — Insecure Deserialization
in BentoML
============================================================================

**Vulnerability**: PickleSerde.deserialize_value() calls pickle.loads() on
untrusted data.  An attacker sends Content-Type: application/vnd.bentoml+pickle
with a malicious pickle payload.

**Fix applied**:
  1. PickleSerde removed from ALL_SERDE so it is no longer reachable via
     Content-Type negotiation on HTTP requests.
  2. The server-side guard in ServiceAppFactory.api_endpoint now blocks
     pickle on ALL servers (not just is_main), rejecting the media type
     unconditionally.

**How to run** (verifies the fix):
    python test_pickle_rce_repro.py

**Expected output (patched)**:
    - PickleSerde is NOT in ALL_SERDE → PASS
    - Server guard blocks pickle on all servers (no is_main condition) → PASS
    - RESULT: PATCHED
"""

import os
import inspect
import pickle
import sys
import tempfile


def build_rce_payload(marker_path: str) -> bytes:
    """Return a pickle payload that writes a marker file when deserialized."""

    class _Exploit:
        def __reduce__(self):
            cmd = f"echo PWNED > {marker_path}"
            return (os.system, (cmd,))

    return pickle.dumps(_Exploit(), protocol=5)


def test_pickle_removed_from_all_serde():
    """Verify PickleSerde is no longer registered in ALL_SERDE."""
    from _bentoml_impl.serde import ALL_SERDE

    if "application/vnd.bentoml+pickle" in ALL_SERDE:
        print("[FAIL] PickleSerde is still registered in ALL_SERDE — VULNERABLE")
        return False
    else:
        print("[PASS] PickleSerde is NOT in ALL_SERDE — cannot be reached via HTTP Content-Type")
        return True


def test_server_guard_all_servers():
    """Verify the server guard blocks pickle on ALL servers, not just main.

    Before the fix, the guard was:
        if self.is_main and media_type == "application/vnd.bentoml+pickle"
    After the fix, the guard is:
        if media_type == "application/vnd.bentoml+pickle"
    (no is_main condition).
    """
    from _bentoml_impl.server.app import ServiceAppFactory

    source = inspect.getsource(ServiceAppFactory.api_endpoint)

    has_pickle_guard = 'media_type == "application/vnd.bentoml+pickle"' in source
    still_conditional_on_main = (
        has_pickle_guard and "self.is_main" in source.split(
            'media_type == "application/vnd.bentoml+pickle"'
        )[0].split("\n")[-1]
    )

    if not has_pickle_guard:
        print("[FAIL] No pickle guard found in api_endpoint")
        return False
    if still_conditional_on_main:
        print("[FAIL] Pickle guard is still conditional on self.is_main — workers are exposed")
        return False

    print("[PASS] Server guard blocks pickle on all servers (no is_main condition)")
    return True


def test_pickle_serde_rce_blocked():
    """Verify that PickleSerde is no longer reachable through ALL_SERDE.

    Direct instantiation of PickleSerde still calls pickle.loads (it is
    used internally for inter-process communication), but attackers cannot
    reach it via HTTP because it is removed from ALL_SERDE.
    """
    from _bentoml_impl.serde import ALL_SERDE

    marker = tempfile.mktemp(prefix="bentoml_rce_", suffix=".txt")
    malicious_bytes = build_rce_payload(marker)

    media_type = "application/vnd.bentoml+pickle"
    serde_cls = ALL_SERDE.get(media_type)

    if serde_cls is not None:
        print(f"[FAIL] ALL_SERDE still maps '{media_type}' — RCE is possible")
        return False

    print(f"[PASS] ALL_SERDE does not map '{media_type}' — attacker cannot trigger pickle deserialization via HTTP")

    if os.path.exists(marker):
        os.unlink(marker)
    return True


if __name__ == "__main__":
    repo_root = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.join(repo_root, "src"))

    print("=" * 70)
    print("GHSA-33xw-247w-6hmc — BentoML Insecure Pickle Deserialization")
    print("Verification (post-fix)")
    print("=" * 70)

    r1 = test_pickle_removed_from_all_serde()
    r2 = test_server_guard_all_servers()
    r3 = test_pickle_serde_rce_blocked()

    print("\n" + "=" * 70)
    if r1 and r2 and r3:
        print("RESULT: PATCHED — all checks passed")
    else:
        print("RESULT: STILL VULNERABLE — one or more checks failed")
    print("=" * 70)

    sys.exit(0 if (r1 and r2 and r3) else 1)
