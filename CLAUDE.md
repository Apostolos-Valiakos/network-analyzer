# CLAUDE.md

PENM (Privacy Enhanced Network Profiler/Monitor), a University of Thessaly research platform (XTRUST-6G) that analyses 5G/6G traffic: role classification of IPs (gNB, AMF, UPF, UE, O-RAN…), UE identity extraction, clustering, privacy metrics, continuous monitoring from a capture sensor, and Nmap probing.

Ask clarifying questions before making code changes in this repo (the user's standing request).

## Layout

| Path | What |
|---|---|
| `server/` | Flask backend (Python 3.10 in Docker). Entry: `app.py` (`create_app()`), `wsgi.py` (gunicorn) |
| `server/blueprints/` | All HTTP routes, one blueprint per area: auth, pcaps, privacy, clustering, analysis, monitoring, scan, history. No URL prefixes |
| `server/docs/*.yml` | Swagger (flasgger, Swagger 2.0) per route, attached with `@swag_from(doc("x.yml"))` |
| `server/migrations/` | Alembic (Flask-Migrate). `0001_baseline` is idempotent against pre-Alembic databases |
| `pages/`, `components/`, `store/`, `plugins/`, `utils/`, `layouts/`, `middleware/` | Nuxt 2 / Vue 2.7 / Vuetify 2 SPA (`ssr: false`, built with `nuxt generate`, served by nginx) |
| `Host Files/` | Capture sensor scripts: `pcap_server.py` (:5005 pcap slices + Nmap), `zeek_agent.py` (ships `conn.log` to the backend), `publisher.py` (:5002 raw WebSocket for the Real Time page), `hubble_agent.py` (pod identities from Hubble Relay to `/v1/ingest/hubble`, `HUBBLE_ENABLED=true`, Kubernetes only), `k8s_api_agent.py` (fallback without Hubble: pod/Service lists of `K8S_NAMESPACES` from the Kubernetes API, same endpoint with `source: k8s-api`; namespace-scoped Roles in `deploy/k8s/20-penm/sensor-rbac.yaml`; `K8S_API_ENABLED=true`), `tuning.zeek`, `start_sensor.sh` (bare-metal start; settings in `sensor.env` next to it, from `sensor.env.example`, git-ignored; needs `pcap_repair.py` copied next to it or `../server`) |
| `tests/backend/`, `tests/frontend/` | pytest and jest suites |
| `docker-compose.yml` | Production-style stack: `db` (TimescaleDB pg14), `backend`, `frontend` |
| `docker-compose.sensor.yml` | Sensor container (host network), built from `deploy/k8s/images/sensor/Dockerfile` |
| `deploy/k8s/` | Single-node Kubernetes testbed: Open5GS, srsRAN, FlexRIC (`10-5g`) and PENM (`20-penm`), image Dockerfiles, `scripts/build-images.sh` |
| `r13/` | XTRUST-6G R13 (C-XDR Cluster Manager) worker-node integration. **Gitignored**: no history, back up before big edits |
| `docs/` | Documentation, start at `docs/index.html`: `deployment.html`, `user-guide.html`, `api-guide.html`, `developer-guide.html` (in git, placeholders only: the repo is **public**). `docs/local/` (site notes with real addresses, Kubernetes testbed guide, R13 guide, architecture review) and `docs/archive/` (superseded docs) are gitignored |

## Commands

```bash
# Backend tests (from repo root; pytest.ini points at tests/backend)
pip install -r server/requirements.txt -r tests/requirements.txt
pytest                              # all
pytest -m "not integration"         # skip tests needing real tshark / scapy
pytest --update-snapshots           # re-record golden files; review the diff before committing
PENM_TEST_POSTGRES_URL=postgresql://.../penm_test pytest   # also run Postgres-only tests (DB name must contain "test"; it is wiped)

# Frontend tests
npx jest --config tests/frontend/jest.config.js

# Run locally
python server/app.py                # dev server on :5555 (needs JWT_SECRET_KEY, DATABASE_URL)
npm run dev                         # Nuxt dev server
NODE_OPTIONS=--openssl-legacy-provider npm run generate   # needed on Node 17+ (webpack 4)

# Docker
docker compose up -d --build
docker compose -f docker-compose.sensor.yml up -d
```

There is no CI and no linter config; run the relevant tests yourself.

## Backend architecture

- **App factory**: `create_app(init_database=True)` builds the app with no import side effects. Pipeline child processes (`multiprocessing`, in `Preprocess.py`) re-import modules and use `db_setup.database_only_app()`. On start, `db_setup.init_database` runs migrations, enables TimescaleDB (`flow_statistics` hypertable) and seeds the admin from `ADMIN_USERNAME`/`ADMIN_PASSWORD`, under a Postgres advisory lock.
- **Production**: gunicorn with **1 worker, 100 threads** (`server/Dockerfile`). One worker on purpose: Socket.IO clients and the rate limiter live in process memory.
- **Extensions** (`extensions.py`): `jwt`, `limiter`, `socketio`, created unbound and bound in `create_app`.
- **Auth**: flask-jwt-extended, `Authorization: Bearer <JWT>`, 8 h tokens from `POST /auth/login`. Admin checks in `access.py`. Sensor <-> backend calls use `X-Internal-Token` = `SECRET_TOKEN` (`settings.sensor_headers()`, checked with `settings.token_matches`); `/v1/ingest/zeek` takes that token, not a JWT.
- **Settings** (`settings.py`): absolute output dirs (`uploads`, `generated_pcaps`, `cluster_analysis`, `results`), `doc()`, and `sensor_url()` / `secret_token()` read from the environment **on every call** (tests rely on this).
- **One tshark pass per capture** (`packet_table.py`): a `tshark -T fields` run extracts the union of all modules' fields into a cached `<pcap>.packets.tsv`. The header holds size/mtime/field list, so a changed capture or field list re-extracts. Roles, privacy, graph, clustering features and UE extraction all read it. UE IPv4 addresses come from the PDU Session Establishment Accept, linked to the IMSI through the HTTP/2 stream's `/ue-contexts/imsi-…` URL (SBI) or the RAN UE NGAP ID (unciphered NGAP), see `ueAnalysis.ue_addresses`. `tshark.py` finds tshark (`TSHARK_PATH`, PATH, Windows registry/defaults). The backend has no other packet library: pyshark and Scapy are gone (`/analyze-saved-pcap`'s per-IP protocol stacks come from `frame.protocols` via `pcap_analysis.protocol_label`). The sensor's `publisher.py` still uses Scapy, installed in the sensor image only.
- **Role engine** (`role_engine.py`, evidence collection in `role_evidence.py`, which has no Flask/DB imports; stage-1 observations serialize and merge, `_infer_cross_ip` runs once at the end): direction-aware evidence (NGAP 38412 listener = AMF, E2AP 36421/36422 = RIC, PFCP direction from message type, SBI `:path` destination serves that NF; NRF status-notify excluded; ICMP frames skipped; self-declared identities: an NFProfile's `nfType` + `ipv4Addresses` from `json.path_with_value` (0.93, only single-profile bodies, the listed address not the sender), NG/E2 Setup names, PFCP Node ID; association-only PFCP nodes stay `PFCP_NODE` because EPC SGW-C/SGW-U announce CP/UP features too; an SCTP association on 38412 or 36421/36422 with no NGAP/E2AP message, e.g. heartbeats of an idle association set up before the capture, still gives AMF/gNB and NEAR_RT_RIC/E2_NODE at 0.70), then a declarative rule table gives one best role per IP with confidence, reasoning and runner-ups.
- **5G signalling report** (`signalling_report.py`, names in `signalling_names.py` from `tshark -G values`, no Flask/DB imports): NGAP/NAS-5GS/E2AP/PFCP/GTPv2/SBI message counts per capture and IP pair, SBI requests by templated path (`{supi}`, `{id}`; no identifiers kept), procedures with result `success`/`reject`/`failure`/`incomplete`/`unknown` (ciphered answer), failures with cause, and a timeline per NGAP UE context (IMSI when known). NAS counts only inside NGAP; NGAP only on SCTP 38412 (E2 Setup quotes NGAP). Lists capped at 50 UEs × 200 messages, 50 failures, 50 procedures, with exact totals and a warning. Built in the pipeline worker, so `/run_pipeline`, `/v1/analyze_live`, upload and re-analysis return it as `signalling`; a failure is a warning, not a failed analysis.
- **Monitoring** (`blueprints/monitoring.py`): Zeek flows ingested into `flow_statistics` (naive UTC datetimes), statistics/export as JSON or CSV, and pcap endpoints that proxy the sensor's `/get-pcap`. `snapshot_scheduler` (one background thread, started from `wsgi.py`) fetches the sensor's last `SNAPSHOT_INTERVAL_SECONDS` (default 60, at least 60; `settings.snapshot_interval_seconds()`, warns when a round overruns) every interval into `results/latest_snapshot.pcap`, stores the role engine's result as `RoleSnapshot` rows (served by `/v1/network/roles/latest`, pruned after `SNAPSHOT_RETENTION_HOURS`), and `/v1/analyze_live` analyses that file. `SNAPSHOT_ENABLED=false` turns it off. conftest stubs this module; its tests load the real file. DPI runs only in the backend: the sensor's live DPI (`dpi_agent.py`, `/v1/ingest/dpi`, `live_roles.py`) was removed (migration 0005 dropped its tables and its `source='dpi'` snapshots); `RoleSnapshot.source` is always `pcap`, and `/v1/network/roles/latest?source=dpi` is a 400.
- **Kubernetes identity** (`k8s_identity.py`, `role_fusion.py`): `/v1/ingest/hubble` stores pod/Service sightings as time spans per IP (`pod_ip_sightings` with `source` hubble or k8s-api, `service_ip_sightings`; another pod on the IP starts a new span) and per-minute `hubble_flows`. `role_fusion.annotate` adds a `k8s` object to role results when they are read (latest roles, `/run_pipeline`, `/v1/analyze_live`) using `k8s_role_hints.json`: the traffic decides the role; an agreeing pod adds 0.10 confidence (max 0.99), a disagreeing one sets `k8s_mismatch`, Unidentified gets `suggested_role`. With no sightings stored it does nothing (snapshots unchanged). `evaluate_roles.py` (CLI) scores stored snapshots against the pods. Frontend: `components/RoleDetailsTable.vue`; the history result (`/v1/history/pcap/<id>/result`) gains `role_details` (role cache + pods) only when pods are known for the capture.
- **Profile, then scan** (`profile_scan.py`, routes in `blueprints/scan.py`): `POST /v1/profile-scan` starts a stored job (`profile_scan_jobs`) in a background thread: roles from a capture (`source: pcap`, the pipeline) or the newest live snapshot (`source: live`), then the sensor's Nmap (`/run-nmap-async`, profile `deep` by default) on every IPv4 IP whose role is not Unidentified (`roles`/`ips` narrow it; max `PROFILE_SCAN_MAX_TARGETS` 256), polled until done; `GET /v1/profile-scan/<id>` gives the unified per-IP result as JSON or CSV (one row per IP). One job at a time (in-process set; one gunicorn worker), `/v1/scan/start` is 409 while one runs, a job fails if the sensor is already scanning, and a job left by a restart reads as failed. Tests fake the sensor by patching `profile_scan.requests.request`.
- **WP5 notices** (`wp5_notices.py`): the analyzer's own alerts as Zeek `Notice::Info` JSON lines in `WP5_NOTICE_LOG`, forwarded to R13. Never let tests or experiments write to the real log.

## Conventions and gotchas

- **Swagger**: every route has a `server/docs/<name>.yml`. Protected routes need `security: [{Bearer: []}]` there, or Swagger UI will not send the token. In `/apidocs` the user must enter `Bearer <token>`: the scheme is `apiKey`, so the value is sent verbatim.
- **Snapshot tests** (`tests/backend/snapshot_utils.py`, `snapshots/*.json`) pin current behaviour, including `web_*` snapshots of the route table, the Swagger spec and CORS. Changing a route, a Swagger yml or analysis output means re-recording with `--update-snapshots` and reviewing the diff. Snapshots record tool versions (tshark). The main file was recorded on the dev machine with tshark 4.6; the dev machine now runs tshark 5.0, recorded as a `same_output_with` mark. The production image's version (tshark 4.4) is recorded either as a `same_output_with` mark in the main file or as a `<name>.tshark-4.4.json` variant. Unrecorded versions **skip** (not fail). After changing analysis output, re-record locally first (a changed main file drops its marks), then in the production image:
  ```bash
  docker run --rm -v "<repo>:/repo" -w /repo --entrypoint sh network-analyzer-backend:latest \
    -c 'pip install -q -r tests/requirements.txt && python -m pytest --update-snapshots'
  ```
  The snapshot fixtures are `sample.pcap` and `ppc_5g_and_oran.pcap`. `open5gs_nrf_pfcp.pcap` (NRF registrations, PFCP association; cut from a testbed capture, session messages left out because they carry an IMSI) is used by `test_role_engine.py` only. It is not in git (`.gitignore`): copy it in locally; that test skips without it.
- **Patching in tests**: patch where it is used, e.g. `blueprints.<area>.X`. The pipeline is patched as both `analysis_service.run_ip_role_pipeline` and `blueprints.analysis.run_ip_role_pipeline`. Do not alias blueprint objects to module names in `blueprints/__init__.py`, or patching breaks.
- **Test isolation**: `conftest.py` forces `WP5_NOTICE_LOG` to a temp file. It also turns rate limiting off (`limiter.enabled = False`). Tests running the pipeline must monkeypatch `settings.RESULTS_OUTPUT_DIR`.
- **Partial failures**: never swallow an exception silently. Log it with a traceback (`logger.exception`). If the rest of the request still succeeds, add a user-readable message to a `warnings` list in the response. Add the key only when non-empty, so normal responses and snapshots stay unchanged. The frontend shows it with `components/WarningsAlert.vue`. Role detection passes warnings through `get_or_compute_roles(..., warnings=[])` and the pipeline report, and partial roles are not cached. Bad request parameters are 400, server errors 500.
- **Time**: stored datetimes are naive UTC; API timestamps are Unix epoch seconds. tshark 4.6 and later `-T json` gives `frame.time_epoch` as an ISO string (use `-T fields`).
- **Frontend**: call the backend through `plugins/api.js` (`this.$api.url()`, `.json()`, `$apiFetch`, which adds the Bearer token and logs out on any 401). `API_BASE_URL` and `WS_URL` are **baked in at build time**, and nginx's CSP (`nginx.conf.template`) allows only those addresses, so changing either means rebuilding the frontend image. `WS_URL` is the Real Time page's `publisher.py` address, not Socket.IO. Use `$api.json(path, options, fallbackMessage)` for JSON requests; `$apiFetch` only for file downloads and where the status code matters. Jest uses `@vue/vue2-jest`: templates cannot use `?.`. Use Vuetify 2 props and classes (`outlined`, `dense`, `large`, `depressed`, `<v-icon left>`, `primary--text`); Vuetify 3 forms (`variant=`, `density=`, `size=` on buttons, `prepend-icon` on buttons, `text-primary`) silently do nothing. Large pages are split into components: `components/realtime/`, `components/history/`, `components/monitoring/`, `components/stepper/`, `components/analyze/` (the Analyze page: `/automated-analysis` returns summary, `role_details`, `ue_sessions`, `signalling` (shown by `SignallingSection`); the page then loads `/analyze-saved-pcap/<file>` and clustering in the background and caches all of it in localStorage; clustering is not re-run from the cache because each run is stored in History; `ProfileScanDialog` drives `/v1/profile-scan`; subscriber identifiers are masked until revealed).
- **`package-lock.json` is committed** and the frontend image uses `npm ci`: it pins webpack 4, which Nuxt 2 needs (webpack 5 breaks the build). Update it with `npm install` and commit the change.
- **Incomplete captures**: a capture copied mid-write ends in a partial record or zeros. `pcap_repair.trim_incomplete_tail` trims stored files (on upload, Real Time save, scheduler download, and on load in `packet_table._load`). Never trim the file dumpcap is writing: the sensor uses `pcap_repair.complete_length` and sends or merges only the complete prefix. The sensor image copies `server/pcap_repair.py` (see `deploy/k8s/images/sensor/Dockerfile.dockerignore`).
- **Sensor**: `pcap_server.py` picks ring files `continuous_capture_*.pcap` from `Host Files/generated_pcaps` by time window. Backend env `SENSOR_URL` (default `http://172.18.0.1:5005`, the Docker bridge to the host) must reach it, and `SECRET_TOKEN` must match on both sides.
- **Secrets**: never commit `.env`, tokens, `r13/secrets/`, or Open5GS hnet keys. `SECRET_TOKEN` has no default anywhere: the backend (`settings.token_matches`, constant-time) and the sensor refuse every request while it is unset, and `start_sensor.sh` / `zeek_agent.py` refuse to start. An old default is still in git history: treat it as compromised.
- **Dev machine** (Windows): tshark at `E:\Wireshark`, and the C: drive is nearly full (Docker Desktop and `%TEMP%` live there), so large builds or uploads can fail for lack of space.

## Deployment notes

- **Production server** (Docker Compose): images are built on a workstation, shipped with `docker save | gzip`, then `docker load` and `docker compose up -d --no-build backend frontend` run from the folder that holds `docker-compose.yml`. Procedure, backup and rollback are in `docs/deployment.html` §8; the sensor is in §6. Real addresses: `docs/local/site-notes.html`.
- **Kubernetes testbed**: `docs/local/kubernetes-testbed.html` is the step-by-step guide. Namespaces `team-5g` / `team-penm`, Cilium with Hubble, and pinned CU/DU/FlexRIC versions (keep them).
- **R13**: see `r13/README.md` and `r13/INTEGRATION_GUIDE.md`. The node registers as engine `penm`, role `worker`, over HTTPS with OCSP stapling, ships alerts with syslog-ng over TLS on 6514, and is controlled through `penmctl` over SSH on 2222. There is deliberately no switch to skip the TLS/OCSP checks.
