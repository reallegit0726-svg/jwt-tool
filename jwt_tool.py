#!/usr/bin/env python3
"""
jwt-tool — decode, inspect, and modify JWT tokens.

Usage:
  jwt-tool decode <token>
  jwt-tool modify <token> [--payload key=value ...] [--header key=value ...]
                          [--secret <secret>] [--alg <alg>]
  jwt-tool verify <token> --secret <secret>
  jwt-tool none <token>          # strip signature, set alg=none (testing)
  jwt-tool forge <token> --secret <secret>  # re-sign with new secret
  jwt-tool edit <token> [--secret <secret>]  # interactive field editor

Supported algorithms: HS256, HS384, HS512, none
"""

import argparse
import base64
import hashlib
import hmac
import json
import sys
import textwrap
from datetime import datetime, timezone


# ── base64url helpers ────────────────────────────────────────────────────────

def b64url_decode(s: str) -> bytes:
    s = s.replace("-", "+").replace("_", "/")
    pad = 4 - len(s) % 4
    if pad != 4:
        s += "=" * pad
    return base64.b64decode(s)


def b64url_encode(data: bytes) -> str:
    return base64.b64encode(data).decode().replace("+", "-").replace("/", "_").rstrip("=")


# ── JWT parsing ──────────────────────────────────────────────────────────────

def split_token(token: str):
    token = token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        sys.exit(f"Error: expected 3 JWT parts, got {len(parts)}")
    return parts


def decode_part(part: str) -> dict:
    try:
        return json.loads(b64url_decode(part))
    except Exception as e:
        sys.exit(f"Error decoding JWT part: {e}")


def encode_part(obj: dict) -> str:
    return b64url_encode(json.dumps(obj, separators=(",", ":")).encode())


# ── signing ──────────────────────────────────────────────────────────────────

HASH_MAP = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


def sign(header_b64: str, payload_b64: str, secret: str, alg: str) -> str:
    alg = alg.upper()
    if alg == "NONE":
        return ""
    if alg not in HASH_MAP:
        sys.exit(f"Error: unsupported algorithm '{alg}'. Supported: {', '.join(HASH_MAP)}, none")
    msg = f"{header_b64}.{payload_b64}".encode()
    key = secret.encode() if isinstance(secret, str) else secret
    sig = hmac.new(key, msg, HASH_MAP[alg]).digest()
    return b64url_encode(sig)


def verify_sig(header_b64: str, payload_b64: str, sig_b64: str, secret: str, alg: str) -> bool:
    expected = sign(header_b64, payload_b64, secret, alg)
    return hmac.compare_digest(expected, sig_b64)


# ── display helpers ──────────────────────────────────────────────────────────

CLAIM_LABELS = {
    "iss": "Issuer",
    "sub": "Subject",
    "aud": "Audience",
    "exp": "Expires",
    "nbf": "Not Before",
    "iat": "Issued At",
    "jti": "JWT ID",
}

TIME_CLAIMS = {"exp", "nbf", "iat"}


def fmt_time(ts) -> str:
    try:
        dt = datetime.fromtimestamp(int(ts), tz=timezone.utc)
        now = datetime.now(tz=timezone.utc)
        diff = dt - now
        total = int(diff.total_seconds())
        if total < 0:
            rel = f"expired {-total // 3600}h {(-total % 3600) // 60}m ago"
        else:
            rel = f"in {total // 3600}h {(total % 3600) // 60}m"
        return f"{dt.strftime('%Y-%m-%d %H:%M:%S UTC')} ({rel})"
    except Exception:
        return str(ts)


def pretty_json(obj: dict) -> str:
    return json.dumps(obj, indent=2, default=str)


def print_section(title: str, obj: dict, annotate_times=False):
    bar = "─" * 50
    print(f"\n┌─ {title} {bar[len(title)+3:]}")
    for k, v in obj.items():
        label = CLAIM_LABELS.get(k, k)
        if annotate_times and k in TIME_CLAIMS:
            print(f"│  {label:15s}: {fmt_time(v)}")
        else:
            display = json.dumps(v) if not isinstance(v, str) else v
            print(f"│  {label:15s}: {display}")
    print(f"└{'─' * 52}")


def print_raw(title: str, obj: dict):
    bar = "─" * 50
    print(f"\n┌─ {title} {bar[len(title)+3:]}")
    for line in pretty_json(obj).splitlines():
        print(f"│  {line}")
    print(f"└{'─' * 52}")


# ── commands ─────────────────────────────────────────────────────────────────

def cmd_decode(args):
    h_b64, p_b64, sig = split_token(args.token)
    header = decode_part(h_b64)
    payload = decode_part(p_b64)

    print("\n=== JWT Decoded ===")
    print_section("Header", header)
    print_section("Payload", payload, annotate_times=True)

    alg = header.get("alg", "").upper()
    if alg == "NONE" or not sig:
        print("\n[!] Signature: NONE (unsigned token)")
    else:
        print(f"\n[~] Signature ({len(sig)} chars, base64url):")
        print(f"    {sig}")
        print(f"\n    Algorithm: {alg}")
        print("    Use 'verify' command to check the signature.")

    if args.raw:
        print_raw("Header (raw JSON)", header)
        print_raw("Payload (raw JSON)", payload)


def cmd_verify(args):
    h_b64, p_b64, sig = split_token(args.token)
    header = decode_part(h_b64)
    alg = header.get("alg", "HS256")

    ok = verify_sig(h_b64, p_b64, sig, args.secret, alg)
    if ok:
        print(f"[+] Signature VALID  (alg={alg})")
    else:
        print(f"[-] Signature INVALID (alg={alg})")
        sys.exit(1)


def cmd_modify(args):
    # No fields specified — drop into the interactive editor
    if not args.payload and not args.header and not args.alg:
        cmd_edit(args)
        return

    h_b64, p_b64, sig = split_token(args.token)
    header = decode_part(h_b64)
    payload = decode_part(p_b64)

    # Apply header overrides
    for kv in (args.header or []):
        k, _, v = kv.partition("=")
        header[k.strip()] = _parse_value(v)

    # Apply payload overrides
    for kv in (args.payload or []):
        k, _, v = kv.partition("=")
        payload[k.strip()] = _parse_value(v)

    # Override alg in header if requested
    alg = args.alg or header.get("alg", "HS256")
    header["alg"] = alg

    new_h = encode_part(header)
    new_p = encode_part(payload)

    if args.secret:
        new_sig = sign(new_h, new_p, args.secret, alg)
    elif alg.upper() == "NONE":
        new_sig = ""
    else:
        new_sig = sig  # keep original sig (will be invalid)
        print("[!] Warning: no --secret provided — signature is unchanged and likely invalid.")

    token = f"{new_h}.{new_p}.{new_sig}"
    print("\n=== Modified Token ===")
    print(token)
    if args.show:
        print_section("Header", header)
        print_section("Payload", payload, annotate_times=True)


def cmd_none(args):
    """Strip signature and set alg=none (common CTF/pentest technique)."""
    h_b64, p_b64, _ = split_token(args.token)
    header = decode_part(h_b64)
    original_alg = header.get("alg", "?")
    header["alg"] = "none"

    new_h = encode_part(header)
    token = f"{new_h}.{p_b64}."

    print(f"\n[*] Original alg: {original_alg} → none (signature stripped)")
    print("\n=== Unsigned Token ===")
    print(token)
    print("\n[!] This token has no signature. Only valid if the server accepts alg=none.")


def cmd_forge(args):
    """Re-sign an existing token with a new secret (keeps header/payload)."""
    h_b64, p_b64, _ = split_token(args.token)
    header = decode_part(h_b64)

    alg = args.alg or header.get("alg", "HS256")
    header["alg"] = alg
    new_h = encode_part(header)
    new_sig = sign(new_h, p_b64, args.secret, alg)

    token = f"{new_h}.{p_b64}.{new_sig}"
    print(f"\n[+] Forged token (alg={alg}, secret='{args.secret}'):")
    print(token)


# ── value parser ─────────────────────────────────────────────────────────────

def _parse_value(s: str):
    """Try to parse as JSON (number, bool, null, object, array), fallback str."""
    s = s.strip()
    try:
        return json.loads(s)
    except (json.JSONDecodeError, ValueError):
        return s


# ── interactive editor ────────────────────────────────────────────────────────

def _display_fields(header: dict, payload: dict) -> list:
    """Print all fields numbered and return an index list of (section, key, elem_idx, nested_key).

    elem_idx is the position within a list value, or None for scalar/dict fields.
    nested_key is the key within a nested dict, or None for top-level fields.
    """
    bar = "─" * 52
    index = []

    print(f"\n┌─ Header {bar[8:]}")
    for k, v in header.items():
        if isinstance(v, list):
            print(f"│  {'':4s}{k}:")
            for i, elem in enumerate(v):
                n = len(index) + 1
                print(f"│    [{n:2d}] {json.dumps(elem)}")
                index.append(("header", k, i, None))
        elif isinstance(v, dict):
            n = len(index) + 1
            print(f"│  [{n:2d}] {k:15s}: {{...}}")
            index.append(("header", k, None, None))
            for nk, nv in v.items():
                n = len(index) + 1
                display = json.dumps(nv) if not isinstance(nv, str) else nv
                print(f"│    [{n:2d}] .{nk:13s}: {display}")
                index.append(("header", k, None, nk))
        else:
            n = len(index) + 1
            display = json.dumps(v) if not isinstance(v, str) else v
            print(f"│  [{n:2d}] {k:15s}: {display}")
            index.append(("header", k, None, None))
    print(f"└{bar}")

    print(f"\n┌─ Payload {bar[9:]}")
    for k, v in payload.items():
        label = CLAIM_LABELS.get(k, k)
        if isinstance(v, list):
            print(f"│  {'':4s}{label}:")
            for i, elem in enumerate(v):
                n = len(index) + 1
                print(f"│    [{n:2d}] {json.dumps(elem)}")
                index.append(("payload", k, i, None))
        elif isinstance(v, dict):
            n = len(index) + 1
            print(f"│  [{n:2d}] {label:15s}: {{...}}")
            index.append(("payload", k, None, None))
            for nk, nv in v.items():
                n = len(index) + 1
                display = json.dumps(nv) if not isinstance(nv, str) else nv
                print(f"│    [{n:2d}] .{nk:13s}: {display}")
                index.append(("payload", k, None, nk))
        else:
            n = len(index) + 1
            if k in TIME_CLAIMS:
                display = fmt_time(v)
            else:
                display = json.dumps(v) if not isinstance(v, str) else v
            print(f"│  [{n:2d}] {label:15s}: {display}")
            index.append(("payload", k, None, None))
    print(f"└{bar}")

    return index


def _print_help():
    print("""
Commands:
  <number>            Edit field by number (nested dict fields shown as sub-items)
  <n1> <n2> ...       Edit multiple fields at once
  add header <key>    Add a new header field
  add payload <key>   Add a new payload field
  del <number>        Delete a field
  append <number>     Add a new item to the list that field belongs to
  append header/payload <key>  Add a new item to a named list field
  alg <algorithm>     Change algorithm (HS256/HS384/HS512/none)
  none                Set alg=none and strip signature
  show                Redisplay all fields
  done                Finish and output the token
  quit / q            Quit without outputting
""")


def cmd_edit(args):
    """Interactive field editor."""
    h_b64, p_b64, original_sig = split_token(args.token)
    header = decode_part(h_b64)
    payload = decode_part(p_b64)

    print("\n=== JWT Interactive Editor ===")
    print("Type 'help' for commands.\n")

    index = _display_fields(header, payload)
    modified = False

    while True:
        try:
            raw = input("\njwt-edit> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nAborted.")
            return

        if not raw:
            continue

        parts = raw.split()
        cmd = parts[0].lower()

        if cmd in ("quit", "q"):
            print("Quit without output.")
            return

        if cmd == "help":
            _print_help()
            continue

        if cmd == "show":
            index = _display_fields(header, payload)
            continue

        if cmd == "done":
            break

        if cmd == "alg":
            if len(parts) < 2:
                print("Usage: alg <algorithm>")
                continue
            new_alg = parts[1].upper()
            header["alg"] = new_alg
            modified = True
            print(f"  alg set to {new_alg}")
            index = _display_fields(header, payload)
            continue

        if cmd == "add":
            if len(parts) < 3 or parts[1].lower() not in ("header", "payload"):
                print("Usage: add header <key>  |  add payload <key>")
                continue
            section = parts[1].lower()
            key = parts[2]
            try:
                val_raw = input(f"  Value for '{key}': ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nCancelled.")
                continue
            val = _parse_value(val_raw)
            if section == "header":
                header[key] = val
            else:
                payload[key] = val
            modified = True
            print(f"  Added {section}['{key}'] = {json.dumps(val)}")
            index = _display_fields(header, payload)
            continue

        if cmd == "del":
            if len(parts) < 2:
                print("Usage: del <number>")
                continue
            try:
                n = int(parts[1]) - 1
                section, key, elem_idx, _ = index[n]
            except (ValueError, IndexError):
                print("Invalid field number.")
                continue
            obj = header if section == "header" else payload
            if elem_idx is not None:
                obj[key].pop(elem_idx)
                if not obj[key]:
                    del obj[key]
                print(f"  Deleted {section}['{key}'][{elem_idx}]")
            else:
                del obj[key]
                print(f"  Deleted {section}['{key}']")
            modified = True
            index = _display_fields(header, payload)
            continue

        if cmd == "none":
            original_alg = header.get("alg", "?")
            header["alg"] = "none"
            modified = True
            print(f"  alg: {original_alg} → none  (signature will be stripped on output)")
            index = _display_fields(header, payload)
            continue

        if cmd == "append":
            # Two forms:
            #   append <field_number>           → append to the list that field belongs to
            #   append header/payload <key>     → append to a named list field
            if len(parts) >= 2 and parts[1].isdigit():
                try:
                    n = int(parts[1]) - 1
                    section, key, _, _nk = index[n]
                except (ValueError, IndexError):
                    print("  Invalid field number.")
                    continue
                obj = header if section == "header" else payload
                if not isinstance(obj.get(key), list):
                    print("  Field is not a list.")
                    continue
            elif len(parts) >= 3 and parts[1].lower() in ("header", "payload"):
                section = parts[1].lower()
                key = parts[2]
                obj = header if section == "header" else payload
                if key not in obj or not isinstance(obj[key], list):
                    print(f"  '{key}' is not an existing list field.")
                    continue
            else:
                print("Usage: append <number>  |  append header/payload <key>")
                continue
            try:
                val_raw = input(f"  New item for '{key}': ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nCancelled.")
                continue
            obj[key].append(_parse_value(val_raw))
            modified = True
            print(f"  Appended to {section}['{key}']")
            index = _display_fields(header, payload)
            continue

        # Try to parse as one or more field numbers
        nums = []
        valid = True
        for token_part in parts:
            try:
                nums.append(int(token_part))
            except ValueError:
                valid = False
                break

        if valid and nums:
            for n in nums:
                try:
                    section, key, elem_idx, nested_key = index[n - 1]
                except IndexError:
                    print(f"  No field #{n}.")
                    continue
                obj = header if section == "header" else payload
                if nested_key is None and isinstance(obj.get(key), dict):
                    print(f"  [{section}] {key} is a dict — select a sub-field to edit.")
                    continue
                if elem_idx is not None:
                    current = json.dumps(obj[key][elem_idx])
                    prompt = f"  [{section}] {key}[{elem_idx}] = {current}\n  New value: "
                elif nested_key is not None:
                    current = json.dumps(obj[key][nested_key]) if not isinstance(obj[key][nested_key], str) else obj[key][nested_key]
                    prompt = f"  [{section}] {key}.{nested_key} = {current}\n  New value: "
                else:
                    current = json.dumps(obj[key]) if not isinstance(obj[key], str) else obj[key]
                    prompt = f"  [{section}] {key} = {current}\n  New value: "
                try:
                    val_raw = input(prompt).strip()
                except (EOFError, KeyboardInterrupt):
                    print("\nCancelled.")
                    break
                if val_raw == "":
                    print(f"  Skipped.")
                    continue
                new_val = _parse_value(val_raw)
                if elem_idx is not None:
                    obj[key][elem_idx] = new_val
                    print(f"  Set {section}['{key}'][{elem_idx}] = {json.dumps(new_val)}")
                elif nested_key is not None:
                    obj[key][nested_key] = new_val
                    print(f"  Set {section}['{key}'].{nested_key} = {json.dumps(new_val)}")
                else:
                    obj[key] = new_val
                    print(f"  Set {section}['{key}'] = {json.dumps(new_val)}")
                modified = True
            index = _display_fields(header, payload)
            continue

        print(f"Unknown command '{raw}'. Type 'help' for commands.")

    # Build the new token
    alg = header.get("alg", "HS256")
    new_h = encode_part(header)
    new_p = encode_part(payload)

    if args.secret:
        new_sig = sign(new_h, new_p, args.secret, alg)
    elif alg.upper() == "NONE":
        new_sig = ""
    else:
        new_sig = original_sig
        if modified:
            print("\n[!] Warning: no --secret provided — signature is unchanged and likely invalid.")

    token = f"{new_h}.{new_p}.{new_sig}"
    print("\n=== Output Token ===")
    print(token)
    if args.show:
        print_section("Header", header)
        print_section("Payload", payload, annotate_times=True)


# ── CLI ───────────────────────────────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        prog="jwt-tool",
        description="Decode, inspect, and modify JWT tokens.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              jwt-tool decode eyJhb...
              jwt-tool verify eyJhb... --secret mysecret
              jwt-tool modify eyJhb... --payload sub=admin --secret newsecret
              jwt-tool modify eyJhb... --payload exp=9999999999 --alg HS256 --secret ""
              jwt-tool none   eyJhb...
              jwt-tool forge  eyJhb... --secret cracked
        """),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # decode
    p_dec = sub.add_parser("decode", help="Decode and display a JWT")
    p_dec.add_argument("token")
    p_dec.add_argument("--raw", action="store_true", help="Also show raw JSON blocks")

    # verify
    p_ver = sub.add_parser("verify", help="Verify JWT signature")
    p_ver.add_argument("token")
    p_ver.add_argument("--secret", required=True)

    # modify
    p_mod = sub.add_parser("modify", help="Modify header/payload and optionally re-sign")
    p_mod.add_argument("token")
    p_mod.add_argument("--payload", nargs="+", metavar="key=value",
                       help="Set payload claims (e.g. sub=admin exp=9999999999)")
    p_mod.add_argument("--header", nargs="+", metavar="key=value",
                       help="Set header fields (e.g. alg=HS256 kid=0)")
    p_mod.add_argument("--secret", default=None, help="Secret to sign the new token with")
    p_mod.add_argument("--alg", default=None, help="Algorithm override (HS256/HS384/HS512/none)")
    p_mod.add_argument("--show", action="store_true", help="Print modified header/payload too")

    # none
    p_none = sub.add_parser("none", help="Set alg=none and strip signature")
    p_none.add_argument("token")

    # forge
    p_forge = sub.add_parser("forge", help="Re-sign token with a new secret")
    p_forge.add_argument("token")
    p_forge.add_argument("--secret", required=True)
    p_forge.add_argument("--alg", default=None, help="Override algorithm")

    # edit (interactive)
    p_edit = sub.add_parser("edit", help="Interactive field editor")
    p_edit.add_argument("token")
    p_edit.add_argument("--secret", default=None, help="Secret to sign the output token")
    p_edit.add_argument("--show", action="store_true", help="Print decoded header/payload after edit")

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "decode": cmd_decode,
        "verify": cmd_verify,
        "modify": cmd_modify,
        "none":   cmd_none,
        "forge":  cmd_forge,
        "edit":   cmd_edit,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
