# API Security

For pasted responses: api_response_inspector.py. For a single authorized endpoint: api_auth_matrix.py. Never use production credentials or scan arbitrary IDs.

## Scripts

### `api_auth_matrix.py`

Compare one fixed HTTP GET endpoint with no token, token A and token B.

Run: `python3 api_auth_matrix.py`. The script asks for a file path or text when needed.

### `api_response_inspector.py`

Offline inspection of pasted API JSON, raw HTTP responses and JWTs.

Run: `python3 api_response_inspector.py`. The script asks for a file path or text when needed.

## Kali requirements

This folder has its own `apt-packages.txt`, `requirements.txt`, and `install.sh`.

To install required system packages on Kali (review before running):

```bash
cd 03_API_Security
bash install.sh
```

These scripts were tested on example inputs. Tool versions, codecs and challenge formats vary. Optional executables may not be installed.

## Security boundary

Operate only on your own local challenge files or explicitly approved competition targets. Outputs are hints, not guaranteed findings or flags.
