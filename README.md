# jwt-tool

A command-line tool to decode, inspect, verify, and modify JWT (JSON Web Tokens).

## Features

- **Decode** — pretty-print header and payload, with human-readable timestamps
- **Verify** — check a JWT signature against a known secret
- **Modify** — change payload claims or header fields and optionally re-sign
- **None attack** — strip signature and set `alg=none` (for CTF/pentest testing)
- **Forge** — re-sign a token with a new secret
- **Interactive editor** — edit fields interactively in the terminal

## Requirements

- Python 3.6+
- No external dependencies (stdlib only)

## Usage

```bash
python jwt_tool.py <command> <token> [options]
```

### Commands

#### `decode`
Decode and display a JWT.
```bash
python jwt_tool.py decode eyJhbGciOiJIUzI1NiJ9...
python jwt_tool.py decode eyJhbGciOiJIUzI1NiJ9... --raw   # also show raw JSON
```

#### `verify`
Verify the JWT signature against a secret.
```bash
python jwt_tool.py verify eyJhbGciOiJIUzI1NiJ9... --secret mysecret
```

#### `modify`
Modify header/payload fields and optionally re-sign.
```bash
python jwt_tool.py modify eyJhbGciOiJIUzI1NiJ9... --payload sub=admin --secret newsecret
python jwt_tool.py modify eyJhbGciOiJIUzI1NiJ9... --payload exp=9999999999 --alg HS256 --secret ""
python jwt_tool.py modify eyJhbGciOiJIUzI1NiJ9... --header kid=0 --payload role=admin --secret s
```

#### `none`
Strip the signature and set `alg=none`.
```bash
python jwt_tool.py none eyJhbGciOiJIUzI1NiJ9...
```

#### `forge`
Re-sign an existing token with a new secret (keeps header/payload intact).
```bash
python jwt_tool.py forge eyJhbGciOiJIUzI1NiJ9... --secret crackedsecret
```

#### `edit`
Open an interactive editor to modify fields one by one.
```bash
python jwt_tool.py edit eyJhbGciOiJIUzI1NiJ9...
python jwt_tool.py edit eyJhbGciOiJIUzI1NiJ9... --secret mysecret
```

## Supported Algorithms

- `HS256`, `HS384`, `HS512`
- `none` (unsigned)

## Notes

- This tool is intended for security research, CTF challenges, and authorized penetration testing.
- The `none` and `forge` commands produce tokens that are only valid against servers with vulnerable JWT implementations.
