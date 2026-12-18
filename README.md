# Digital Forensics Cloud Toolkit

**Automated evidence ingestion and Windows memory forensics on Google Cloud**  
[Selim Harzallah](https://github.com/Seeeelim) · Python · Flask · Volatility 3 · VirusTotal

I built this digital forensics and incident response (DFIR) toolkit to automate the first steps of an investigation. Upload a document, image or Windows memory dump to see its metadata, available hash reputation and memory analysis in one place.

The serverless pipeline runs on Google Cloud. The Flask dashboard shows which signals contributed to each triage decision so an investigator can check the evidence behind it.

[View all 12 screenshots (PDF)](./Project%E2%80%99s%20screenshots.pdf) · [Architecture](#1-project-architecture) · [Security model](#3-security-model) · [Try it locally](#run-the-scoring-example) · [Deployment](#6-installation-and-deployment)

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

## 1. Project architecture

Four managed services form the core of the pipeline. Cloud Storage holds the files, a second-generation Cloud Function processes uploads, Cloud Run hosts the Volatility engine and Flask dashboard, and Firestore stores the results. Eventarc delivers storage events. Secret Manager can supply the optional VirusTotal key.

```mermaid
flowchart TD
    A["Browser or direct upload"] --> B["Cloud Storage"]
    B -->|Object finalized| C["Ingestion function"]
    C -->|Optional hash lookup| D["VirusTotal lookup"]
    C -->|Memory images only| E["Volatility 3 on Cloud Run"]
    C -->|Metadata| F["Score and assemble record"]
    D -->|Detection counts| F
    E -->|Plugin output| F
    F --> G["Firestore evidence record"]
    G --> H["Flask dashboard"]
```

## 2. Components overview

### Cloud Storage · Evidence bucket

The browser writes to `gs://<evidence-bucket>/uploads/`. A direct upload to the bucket also triggers `dfir_ingest` when the object is finalized. The function uses the object name to recognize possible memory images, then uses the MIME type to distinguish other images from ordinary files.

| Input | Processing |
| --- | --- |
| Objects under `dumps/` or names ending in `.raw`, `.mem`, `.dmp`, `.bin` or `.vmem` | Request Windows memory analysis if configured. At or below 200 MiB, also compute hashes and attempt a reputation lookup. |
| Other images, including JPEG and PNG | Compute hashes and attempt a reputation lookup. Under 10 MiB, also try to extract EXIF metadata. |
| PDF, TXT and other files | Read the file into memory, compute both hashes and attempt a reputation lookup. |

A generic `.bin` file follows the memory path even if it contains no Windows memory image. Check the plugin results before interpreting it.

### Cloud Functions Gen 2 · [Evidence ingestion](cf-ingest/main.py)

| Task | Data stored in the Firestore `evidence` collection |
| --- | --- |
| Identify the object | Bucket, storage path, filename, extension, MIME type, size, creation and processing times |
| Hash the contents | SHA-256 and MD5. Eligible dumps are downloaded to a temporary file and hashed in 8 MiB chunks. |
| Read EXIF | Dimensions, camera make and model, timestamp, orientation, exposure, ISO and raw GPS data when available and parseable |
| Query VirusTotal | Malicious, suspicious, harmless and undetected counts, plus a report link when available |
| Request memory analysis | Volatility plugin output, error text and exit codes |
| Classify the evidence | Verdict label, numeric score and reasons when analysis results are available |

VirusTotal receives the SHA-256 hash first, with MD5 as a fallback. The lookup does not upload the evidence file.

### Cloud Run · [Volatility 3 engine](volatility-engine/analyse.py)

The containerized Python service accepts a Cloud Storage path at `POST /analyze`. It downloads the image to a temporary file, runs each plugin through a subprocess wrapper and returns JSON to the ingestion function. The [Dockerfile](volatility-engine/Dockerfile) starts Gunicorn with one worker, eight threads and a 600-second timeout.

### Cloud Run · [Flask dashboard](dfir-dashboard/app.py)

The dashboard lets an investigator upload evidence, browse the 100 most recently processed records and open an [evidence detail view](dfir-dashboard/templates/detail.html). Each record presents available metadata, file hashes, EXIF fields, VirusTotal counts and the automatic verdict. The Volatility tabs include the returned JSON for review or copying into a report.

<details>
<summary><strong>Original lab configuration</strong> · Resource names, accounts and environment variables</summary>

These values document the original project. Use your own resources in the deployment example.

| Resource | Original configuration |
| --- | --- |
| Project and region | `digital-forensic-toolkit` · `us-central1` |
| Upload prefix | `gs://dfir-evidence-digital-forensic-toolkit/uploads/` |
| Function and Python entry point | `dfir_ingest` |
| Function identity | `cf-dfir@digital-forensic-toolkit.iam.gserviceaccount.com` |
| Cloud Run engine | `volatility-engine` · default runtime service account in the original design |
| Cloud Run dashboard | `dfir-dashboard` · `digital-forensic-toolkit@appspot.gserviceaccount.com` |
| `VOL_ENGINE_URL` | `https://volatility-engine-1003013388283.us-central1.run.app` |
| `VT_API_KEY` | Optional. Supply a Secret Manager reference at deployment time. |

The bucket names are constants in the dashboard and engine. The ingestion function reads the bucket from the event and the two settings above from its environment.

</details>

## 3. Security model

The design applies least privilege and Zero Trust principles by separating evidence storage, processing and investigator access. The actual permissions depend on the deployed IAM policies. The repository does not provision or verify those policies.

| Identity | Intended permissions | How the code uses them |
| --- | --- | --- |
| Ingestion function | Storage Object Viewer, Datastore User, Secret Manager Secret Accessor for the selected secret, Cloud Run Invoker on the engine | Reads evidence, stores results, optionally queries VirusTotal and calls the engine |
| Eventarc trigger | Eventarc Event Receiver and permission to invoke the destination | Delivers object-finalized events. The original lab grouped this with the function identity. |
| Volatility engine | Storage Object Viewer on the evidence bucket for analysis. No Firestore role required. | Reads the dump from Cloud Storage. Its optional upload helper would also need object creation rights. |
| Dashboard | A Firestore viewer role such as Datastore Viewer for browsing. Add object creation for uploads. | Viewing, uploading, writing comments and refreshing reputation data have different access requirements. The last two write to Firestore. |

<details>
<summary><strong>Access boundaries</strong> · How to enforce the original security goals</summary>

- **Limit engine access to ingestion.** Require authenticated invocation and restrict the engine’s invoker policy to the function identity. The current HTTP client needs an ID token for a private engine.
- **Protect original evidence.** A browsing-only dashboard needs no bucket write access. For uploads, separate the intake location from preserved evidence and withhold overwrite and delete permissions. Access to the dashboard itself also needs enforcement.
- **Separate upload from analysis.** A browser upload passes through Flask. Direct storage uploads keep dump bytes out of the web service. The normal analysis pipeline passes a storage path to the engine. A legacy dashboard analysis route also exists.
- **Keep secrets scoped.** Grant each runtime identity access only to the secrets it consumes. A deployment can inject `VT_API_KEY` from Secret Manager. The code reads the resulting environment variable.

The original deployment examples allowed unauthenticated requests. The lab commands below use private services. Verify the deployed policies before handling sensitive evidence.

</details>

## 4. Volatility 3 analysis

The [engine](volatility-engine/analyse.py#L69) runs six Windows plugins. The last two rows describe additional views in the dashboard template.

| Plugin | What an investigator can examine | Status |
| --- | --- | --- |
| `windows.pslist` | Active processes in the EPROCESS list, parent IDs and creation times | Runs |
| `windows.psscan` | Process objects recovered by pool scanning, including possible remnants of terminated processes | Runs |
| `windows.netscan` | TCP and UDP endpoints, local and remote addresses, ports, state and owning PID where available | Runs |
| `windows.malfind` | Suspicious executable memory regions and virtual address descriptors (VADs) that warrant an injection review | Runs |
| `windows.cmdline` | Command-line arguments recovered for individual processes | Runs |
| `windows.dlllist` | DLL names and paths associated with each process | Runs |
| `windows.psxview` | Cross-view discrepancies that may justify investigating a hidden process | UI tab only |
| `windows.svcscan` | Windows service records recovered from memory | UI tab only |

The original notes called the service scanner `svcsan`. Its tab is named `svcscan`. The engine currently leaves both additional tabs empty.

## 5. Automatic verdict system

The dashboard displays the result of [`compute_verdict`](cf-ingest/main.py#L226). Each signal category contributes points at most once.

| Signal | Points |
| --- | ---: |
| At least three malicious VirusTotal detections, or at least one malicious and two suspicious detections | +3 |
| `PAGE_EXECUTE_READWRITE` or `VadTag` in the returned memory scan | +2 |
| A configured command-line marker | +2 |
| A configured DLL marker | +1 |

| Stored label | Decision rule |
| --- | --- |
| `malicious` | Score of 4 or higher |
| `benign` | Score of 0 with a VirusTotal result reporting zero malicious and zero suspicious detections |
| `needs-manual-review` | Every other scored case, including the two-point example above |
| No verdict | Neither integration returned a result |

The rules match text. A column heading such as `VadTag` can add points. Check plugin exit codes and the underlying rows before acting on the label.

<details>
<summary><strong>Original four-category model</strong> · Threat, suspicious, benign and unknown</summary>

The ingestion function still calls [`classify_evidence`](cf-ingest/main.py#L132). Its four categories explain the original design. The dashboard reads the separate `compute_verdict` result from Firestore.

| Original category | Earlier helper behavior |
| --- | --- |
| Threat | `threat` at 4 or more points |
| Suspicious | `suspicious` at 2–3 points |
| Benign | `probably_benign` at 0 points with a reputation result |
| Unknown | `unknown` for the remaining cases, including missing reputation data with no other signal |

The earlier helper adds four points for five or more malicious detections, three for one to four, or one for suspicious detections alone. An established connection adds one point. The broader design also considered unusual processes, hidden connections, cross-view inconsistencies, suspicious memory regions, DLLs and command lines. The stored score uses only the four signals in the first table. A skipped hash does not prevent a memory-based verdict.

</details>

## 6. Installation and deployment

### Run the scoring example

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

### Deploy a Google Cloud lab

Use an isolated project with billing enabled, the required build and runtime APIs, a Cloud Storage bucket, a Firestore database, and provisioned service accounts. Configure the Google Cloud CLI for that project. The steps below assume a regional bucket in `us-central1` and a Bash shell. Cloud resources can incur charges.

<details>
<summary><strong>Deployment commands</strong> · Configure the lab, deploy three components and upload a test file</summary>

**1. Configure the project.** Start in the repository root after cloning. If you just ran the scoring example, run `cd ..` first. Replace the example values with existing resources and grant the roles described in [Security model](#3-security-model).

```bash
PROJECT_ID="your-project-id"
REGION="us-central1"
BUCKET="your-evidence-bucket"
INGEST_SA="cf-dfir@${PROJECT_ID}.iam.gserviceaccount.com"
ENGINE_SA="volatility-engine@${PROJECT_ID}.iam.gserviceaccount.com"
DASHBOARD_SA="dfir-dashboard@${PROJECT_ID}.iam.gserviceaccount.com"
TRIGGER_SA="dfir-trigger@${PROJECT_ID}.iam.gserviceaccount.com"
```

Set `EVIDENCE_BUCKET` in [the dashboard](dfir-dashboard/app.py) and `BUCKET_NAME` in [the engine](volatility-engine/analyse.py) to your bucket name. The shell variable alone does not change either Python constant.

**2. Deploy the engine first** so its URL is available to the function.

```bash
gcloud run deploy volatility-engine \
  --project="$PROJECT_ID" --region="$REGION" \
  --source=./volatility-engine --service-account="$ENGINE_SA" \
  --timeout=600s --no-allow-unauthenticated

VOL_ENGINE_URL="$(gcloud run services describe volatility-engine \
  --project="$PROJECT_ID" --region="$REGION" --format='value(status.url)')"

gcloud run services add-iam-policy-binding volatility-engine \
  --project="$PROJECT_ID" --region="$REGION" \
  --member="serviceAccount:$INGEST_SA" --role=roles/run.invoker
```

**3. Configure ingestion.** For a private engine, add `google-auth` to [the function requirements](cf-ingest/requirements.txt). In your local copy of [`_run_volatility`](cf-ingest/main.py), replace the existing `requests.post(...)` assignment inside the `try` block with this [authenticated request](https://cloud.google.com/run/docs/authenticating/service-to-service). Keep the existing response handling.

```python
from google.auth.transport.requests import Request
from google.oauth2.id_token import fetch_id_token

audience = VOL_ENGINE_URL.rstrip("/")
token = fetch_id_token(Request(), audience)
resp = requests.post(
    f"{audience}/analyze",
    json={"gcs_path": gcs_path},
    headers={"Authorization": f"Bearer {token}"},
    timeout=600,
)
```

The deployment below assumes that change. For a metadata-only lab, omit the `VOL_ENGINE_URL` option on first deployment. For reputation lookups, create the named secret, grant the function access and uncomment the secret option.

```bash
OPTIONS=(--set-env-vars="VOL_ENGINE_URL=$VOL_ENGINE_URL")
# OPTIONS+=(--set-secrets="VT_API_KEY=vt-api-key:1")

gcloud functions deploy dfir_ingest \
  --gen2 --project="$PROJECT_ID" --region="$REGION" \
  --runtime=python311 --source=./cf-ingest --entry-point=dfir_ingest \
  --trigger-bucket="$BUCKET" --trigger-service-account="$TRIGGER_SA" \
  --service-account="$INGEST_SA" --memory=1Gi --timeout=540s \
  "${OPTIONS[@]}"
```

Use the engine base URL without `/analyze`. The function appends that path. An existing deployment can retain earlier configuration, so check its environment and secret bindings when redeploying.

**4. Deploy the Flask dashboard.** The service uses [its own dependencies](dfir-dashboard/requirements.txt) and the Python module `app.py`. The buildpack entry point starts Gunicorn with the Flask object `app:app`.

```bash
gcloud run deploy dfir-dashboard \
  --project="$PROJECT_ID" --region="$REGION" \
  --source=./dfir-dashboard --service-account="$DASHBOARD_SA" \
  --set-build-env-vars='GOOGLE_ENTRYPOINT=gunicorn --bind :$PORT app:app' \
  --no-allow-unauthenticated
```

Grant approved investigators permission to invoke the dashboard. If you enable its VirusTotal refresh route, configure secret access separately for that service.

**5. Check the pipeline.** Upload a harmless text file and verify the hashes, size and timestamps in the Firestore record. With authenticated analysis configured, repeat with an authorized Windows lab image and check the plugin exit codes.

```bash
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
printf 'DFIR lab check\n' > "check-$RUN_ID.txt"
gcloud storage cp "check-$RUN_ID.txt" "gs://$BUCKET/uploads/check-$RUN_ID.txt"

# Optional memory image upload
# gcloud storage cp dump.raw "gs://$BUCKET/uploads/dump-$RUN_ID.raw"
# Equivalent legacy command
# gsutil cp dump.raw "gs://$BUCKET/uploads/dump-$RUN_ID.raw"
```

Google Cloud references · [Function deployment](https://cloud.google.com/sdk/gcloud/reference/functions/deploy) · [Cloud Run deployment](https://cloud.google.com/sdk/gcloud/reference/run/deploy) · [Python entry points](https://cloud.google.com/docs/buildpacks/python)

</details>

## 7. Project limitations

- **Output is partial.** The engine retains up to 4,000 characters of standard output and 1,000 characters of error output per plugin. Check exit codes and use the original capture for a complete review.
- **Preserve originals separately.** Dashboard uploads reuse `uploads/<filename>`. Repeated filenames can overwrite an object. Keep independent hashes and custody records for original evidence.
- **Some views are incomplete.** The hash search route references a missing `search.html` template. Whitespace parsing can also misalign fields containing spaces, so compare table entries with the raw JSON.
- **Coverage.** The upload timeline records processing order. The toolkit does not reconstruct a full incident timeline, extract browser history or registry artifacts, or establish which person performed an action.
- **Large files.** Memory dumps over 200 MiB skip hashing and consequently skip VirusTotal. Other files are read into memory. Storage, memory and temporary disk capacity constrain larger captures.
- **Quotas and timeouts.** VirusTotal rate limits can leave reputation unavailable. Six sequential plugin runs share the request window. The 540-second function timeout can expire before the engine’s 600-second timeout.

## 8. Why this project matters

The example above shows why I kept memory analysis independent of file reputation. Even when a dump exceeds the hashing threshold, an investigator can still trace a flag to a specific process and memory region.

For **DFIR research and memory forensics training**, the project connects Windows process, network and memory evidence in one dashboard. For **cloud engineering and cybersecurity portfolios**, it demonstrates event-driven ingestion, a containerized Volatility service, Firestore persistence and the access boundaries between services. Production use would require verified IAM policies, authenticated service calls, evidence preservation controls and workload testing.

---

**Author** · [Selim Harzallah](https://github.com/Seeeelim)  
[Original project notes and deployment examples](https://github.com/Seeeelim/Digital-Forensics-Toolkit/blob/d78d18b4a36a8ab8481eb5801031ee91f7979972/README.md) · [All project screenshots](./Project%E2%80%99s%20screenshots.pdf)
