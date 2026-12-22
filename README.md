# HashCheck

Hash local files and look up their SHA-256 against VirusTotal's database.
**Only the hash is sent — the file contents are never uploaded.**

> **Disclaimer:** This software is provided "as is", without warranty of any kind, express or implied. The copyright owner, author, and publisher are not liable for any claim, damages, or other liability arising from the use of this software or from reliance on results returned by VirusTotal. A "no report found" result does not mean a file is safe, and a "found" result is not a security verdict.

## Install

```bash
python -m pip install -r requirements.txt
```

Get a free API key from VirusTotal → profile menu → **API Key**.

## Usage

```powershell
$env:VT_API_KEY="your-key"
python hashcheck.py file1.exe file2.pdf
python hashcheck.py --folder ./downloads --csv results.csv
python hashcheck.py --json --verbose suspicious.exe
```

Example output:

```text
file1.exe  a3f5...  FOUND   malicious=3 suspicious=1 undetected=60 harmless=0
file2.pdf  9b2c...  UNKNOWN No report found
```

## Options

- `--folder PATH` — recursively add all files in a folder
- `--csv FILE` — write results to a CSV file
- `--delay N` — seconds between live lookups (default 15, 0 disables regular spacing)
- `--strict` — exit 1 on rate limits
- `--verbose` / `-v` — show per-engine detections
- `--json` — JSON output
- `--no-cache` — ignore the local cache
- `--self-test` — run offline self-tests

## Exit codes

- `0` — all files processed without hard errors
- `1` — at least one lookup failed (or rate limit with `--strict`)
- `2` — usage / missing API key / no files / CSV write error

## Self-tests

```bash
python hashcheck.py --self-test
```

Expected: **26 passed, 0 failed**.

## How it works

1. `hashcheck.py` computes SHA-256 locally in 1 MB chunks.
2. It calls `https://www.virustotal.com/api/v3/files/{hash}` with your key.
3. Results are cached in `~/.vt_hash_cache.json` for 24 h to protect your
   API quota.

## Example VirusTotal scan

Example scan with the EICAR Anti Malware Testfile. The file is harmless, so the detections are expected.

   ([The EICAR Anti Malware Testfile](https://www.eicar.org/download-anti-malware-testfile/))
   
   ![VirusTotal result for the EICAR file](example-scan.png)

## Limitations

- **"No report found" ≠ safe.** VirusTotal only knows files someone submitted.
- **Free API limits:** 4 requests/minute, 500/day.
- **Only the hash is sent — but the hash itself is stored.** Any hash queried
  via the VirusTotal API is added to the VirusTotal dataset and may be visible
  to the community. Do not query hashes of sensitive, confidential, or
  personally identifiable files. The file contents are never uploaded, but the
  hash lookup itself is not private.
- **API key is never stored** by this tool. Keep it out of your repo.
- This is a lookup tool, **not** a malware scanner or a security verdict.

## Author

bendirci

## Publisher

bendirci

## Copyright

Copyright (c) 2026 bendirci

## License

MIT
