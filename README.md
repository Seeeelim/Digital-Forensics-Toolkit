# Digital Forensics Toolkit

**Windows memory forensics and file triage on Google Cloud** · [Selim Harzallah](https://github.com/Seeeelim)

I built this toolkit to bring file metadata, hash reputation and Windows memory analysis into one investigation view. Upload a file through the Flask dashboard or directly to Cloud Storage. The ingestion function creates a Firestore record with the available evidence, a triage label and the reasons behind it.

[View all 12 screenshots (PDF)](./Project%E2%80%99s%20screenshots.pdf) · [Trace the pipeline](#how-the-pipeline-works) · [Run the scoring example](#run-the-scoring-example)

![Evidence dashboard showing a memory dump marked for manual review, its metadata and the Windows process list](docs/evidence-dashboard.png)

## Why this dump went to manual review

The dashboard above shows a **511.94 MiB Windows memory image**. It has no file hashes or VirusTotal result, yet the toolkit assigned a score of **2**. Here’s how that happened.

1. The dump exceeded the 200 MiB hashing threshold. The ingestion function skipped hashing and the reputation lookup, then sent the storage path to the Volatility engine.
2. The `windows.malfind` output included a region with read, write and execute permissions in `explorer.exe` (PID 452). The scoring rule added two points.
3. The result was `needs-manual-review`. I would check the process ancestry, command line, loaded modules and network activity before drawing a conclusion about that region.

![Original malfind table showing explorer.exe, PID 452, and a PAGE_EXECUTE_READWRITE region](docs/memory-region.png)

**Analyst note.** The dashboard calls this view “Malicious memory regions.” I treat each row as a lead. Memory permissions alone cannot establish code injection.

<details>
<summary><strong>Screenshot guide</strong> · Cloud setup, ingestion logs and all six analysis views</summary>

| [Screenshot PDF](./Project%E2%80%99s%20screenshots.pdf) | What to look for |
| --- | --- |
| Page 1 | Cloud Run services, IAM configuration and storage buckets |
| Page 2 | Firestore evidence records and logs after an upload |
| Page 3 | The triage decision, active processes and process scan |
| Page 4 | Network endpoints and memory regions flagged for review |
| Page 5 | Process command lines and loaded DLLs |

</details>

## How the pipeline works

```mermaid
flowchart TD
    A["Browser or direct upload"] --> B["Cloud Storage"]
    B -->|Object finalized| C["Ingestion function"]
    C -->|File hash| D["VirusTotal lookup"]
    C -->|Memory image path| E["Volatility 3 on Cloud Run"]
    C -->|Metadata| F["Score and assemble record"]
    D -->|Detection counts| F
    E -->|Plugin output| F
    F --> G["Firestore evidence record"]
    G --> H["Flask dashboard"]
```

| Component | Responsibility |
| --- | --- |
| [Ingestion function](cf-ingest/main.py) | Reads object metadata, computes SHA-256 and MD5 where applicable, extracts image EXIF, requests analysis and scores the results. |
| [Volatility engine](volatility-engine/analyse.py) | Downloads the memory image, runs six Windows plugins and returns exit codes, output and errors as JSON. |
| [Flask dashboard](dfir-dashboard/app.py) | Uploads files, lists the 100 most recent records and presents the [evidence detail view](dfir-dashboard/templates/detail.html). |

### What gets analyzed

| Input | Processing |
| --- | --- |
| Objects under `dumps/` or files ending in `.raw`, `.mem`, `.dmp`, `.bin` or `.vmem` | Run Volatility when configured. At or below 200 MiB, also hash in 8 MiB chunks and attempt a reputation lookup. |
| Other images | Compute hashes and attempt a reputation lookup. For images under 10 MiB, also read available EXIF metadata. |
| Other files | Read the file into memory, compute both hashes and attempt a reputation lookup. |

VirusTotal lookups are optional. The ingestion function queries by SHA-256 first and falls back to MD5. Only the hash is sent to VirusTotal.

<details>
<summary><strong>Volatility 3</strong> · Six plugins and the questions they answer</summary>

| Plugin | Analyst question |
| --- | --- |
| `windows.pslist` | Which processes appear in the active process list, and who are their parents? |
| `windows.psscan` | Which process objects can be recovered by scanning memory? |
| `windows.netscan` | Which network endpoints and process IDs appear in the capture? |
| `windows.malfind` | Which memory regions warrant closer inspection? |
| `windows.cmdline` | What arguments were passed to each process? |
| `windows.dlllist` | Which libraries were loaded into a process? |

The dashboard template also has tabs for `psxview` and `svcscan`. The current engine runs only the six plugins listed above.

</details>

## Run the scoring example

Reproduce the dashboard’s two-point decision with synthetic input. This example uses Python 3.11 and a Bash shell. It mocks both Google Cloud clients, so it requires no cloud credentials, memory image or VirusTotal key.

```bash
git clone https://github.com/Seeeelim/Digital-Forensics-Toolkit.git
cd Digital-Forensics-Toolkit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r cf-ingest/requirements.txt
cd cf-ingest
python - <<'PY'
from unittest.mock import patch

with patch("google.cloud.storage.Client"), patch("google.cloud.firestore.Client"):
    from main import compute_verdict

sample = {"malfind_stdout": "PAGE_EXECUTE_READWRITE"}
result = compute_verdict(None, sample)
print(result["label"], result["score"])
print(result["reasons"][0])
PY
```

Expected output

```text
needs-manual-review 2
Suspicious executable memory regions detected by malfind.
```

<details>
<summary><strong>Scoring rules</strong> · How the stored verdict is calculated</summary>

[The ingestion function](cf-ingest/main.py#L226) adds points once per signal category.

| Signal | Points |
| --- | ---: |
| At least three malicious VirusTotal detections, or at least one malicious and two suspicious detections | +3 |
| A matching memory protection or `VadTag` string in the memory scan | +2 |
| A configured command-line marker | +2 |
| A configured DLL marker | +1 |

A score of 4 or higher produces `malicious`. A zero score produces `benign` only when VirusTotal returned a result with zero malicious and suspicious detections. Other scored cases receive `needs-manual-review`. If neither integration returns a result, ingestion stores no verdict.

The rules match text. A column heading such as `VadTag` can trigger a match, so check the underlying rows and plugin errors before relying on a label.

</details>

## Cloud lab setup

<details>
<summary><strong>Deployment checklist</strong> · Components, configuration and a first upload</summary>

Use a dedicated Google Cloud project with a Cloud Storage bucket and a Firestore database. Provision the infrastructure and service identities separately.

1. **Storage.** Set `EVIDENCE_BUCKET` in [the dashboard](dfir-dashboard/app.py) to your lab bucket. The engine’s optional upload helper has a separate `BUCKET_NAME` constant. Both are currently defined in code.
2. **Analysis.** Build [the engine container](volatility-engine/Dockerfile) from `volatility-engine/`. Its runtime identity needs read access to the memory images. The ingestion function passes a storage path to `POST /analyze`.
3. **Ingestion.** Use `cf-ingest/` as the function source, `dfir_ingest` as the entry point and an object-finalized trigger on the bucket. Grant the function access to read objects and create records in the `evidence` collection.
4. **Dashboard.** From `dfir-dashboard/`, install its [requirements](dfir-dashboard/requirements.txt) and serve `app:app` with Gunicorn. The timeline and detail views read Firestore. Uploads write to Cloud Storage. Comments and reputation refreshes require Firestore writes.
5. **Verification.** Upload a unique, non-sensitive text file. Confirm the record contains its size, timestamps and hashes. Then use an authorized Windows lab capture to check the plugin exit codes and output.

| Setting | Where | Purpose |
| --- | --- | --- |
| `VOL_ENGINE_URL` | Ingestion | Engine base URL, without `/analyze`. If omitted, ingestion skips memory analysis. |
| `VT_API_KEY` | Ingestion and optionally the dashboard | Enables reputation queries for the configured component. Supply the key through a secret manager. |

**Access control.** Keep both services restricted. The current ingestion client does not attach a service identity token to its request. Add authenticated invocation before connecting it to an IAM-protected Cloud Run engine. The dashboard relies on deployment-level access control.

</details>

## Investigation limits

- **Output is partial.** The engine retains up to 4,000 characters of standard output and 1,000 characters of error output per plugin. Check exit codes and use the original capture for a complete review.
- **Preserve originals separately.** Dashboard uploads reuse `uploads/<filename>`. Repeated filenames can overwrite an object. Keep independent hashes and custody records for original evidence.
- **Some views are incomplete.** The hash search route references a missing `search.html` template. Whitespace parsing can also misalign fields containing spaces, so compare table entries with the raw JSON.
