# Authorized Port Scanner

## Local port scan

Set `PORT_SCAN_TARGET` to a loopback IP address to enable scan-only mode. The
scanner rejects non-loopback targets in this mode. Set the inclusive port range
and worker count, then run `go run .`:

```powershell
$env:PORT_SCAN_TARGET = "127.0.0.1"
$env:START_PORT = "1"
$env:END_PORT = "1024"
$env:WORKER_COUNT = "100"
go run .
```

This mode prints scan results and does not send them to Splunk or a Flask
receiver. `START_PORT` and `END_PORT` must be between 1 and 65535, and
`WORKER_COUNT` must be greater than zero.

## JPEG validation

`ValidateJPEG` checks that in-memory data starts with the JPEG marker `FF D8 FF`
and ends with `FF D9`. The commonly cited 15 MB size is a guideline, not an
enforced maximum.

## Offline file carving

The carver scans a user-selected regular image file in read-only mode and writes
recovered JPEG, PNG, PDF, ZIP, and ELF files to a separate output directory. It
does not open raw devices or modify the source image. JPEG, PNG, PDF, and ZIP
carves end at their listed footer markers; the 15 MB JPEG figure is only a
guideline and those types have no enforced size cap. ZIP-based DOCX and XLSX
files are recovered with a `.zip` extension because the local-file signature
does not identify their specific document type.

ELF files have no footer, so each ELF carve extends to EOF or the configured
limit, whichever comes first. The default limit is 15 MiB per ELF and can be
changed with `-carve-elf-max-bytes`. Recovery events include the start offset,
file size, and SHA-256 hash; file contents are not sent to Splunk.

Set `SPLUNK_HEC_URL` and `SPLUNK_HEC_TOKEN`, then run:

```text
go run main.go nodezero.go splunk_ship.go xbow.go tracking.go carver.go -carve-image disk.img -carve-output recovered
```

The output directory must differ from the image's directory. Existing carved
file names are never overwritten. Recovered files are written before their
metadata is shipped; if Splunk shipping fails, the files remain in the output
directory and the command reports the error.

## NodeZero configuration

Set these environment variables to configure the Horizon3 NodeZero client:

| Variable | Description |
| --- | --- |
| `H3_AUTH_URL` | Authentication endpoint |
| `H3_GRAPHQL_URL` | GraphQL endpoint used to retrieve attack paths |
| `H3_API_KEY` | API key generated in the Horizon3/XBOW portal |

Example values:

```text
H3_AUTH_URL=https://api.gateway.horizon3.ai/v1/auth
H3_GRAPHQL_URL=https://api.gateway.horizon3.ai/v1/graphql
H3_API_KEY=your_nodezero_api_key
```

Set `H3_API_KEY` to your own key; do not commit real credentials to the repository.
The application accepts custom endpoint URLs through `H3_AUTH_URL` and
`H3_GRAPHQL_URL`. Confirm the correct endpoint domain for your account before
running it.

NodeZero API endpoints must use HTTPS. HTTP is accepted only for local tests
using `localhost` or `127.0.0.1`. Endpoint URLs must not contain embedded
credentials, query strings, or fragments.

## XBOW findings

Set `XBOW_API_KEY` and `XBOW_ASSET_ID`, then run:

```powershell
go run . -xbow-findings
```

`XBOW_API_URL` defaults to `https://api.xbow.com/api/v1`. The command writes
one JSON object per line to `security_events.log`. If `SPLUNK_HEC_URL` and
`SPLUNK_HEC_TOKEN` are both set, it also ships that log to Splunk. If
`XDR_ENDPOINT_URL` and `XDR_API_KEY` are both set, it forwards each finding to
XDR. The existing `FetchAndLogFindings` method remains available; new callers
can use `FetchAndLogFindingsContext` for cancellation and deadlines.

The repository includes a `go.work` that uses both the root module and the
nested `cctv-monitor` module. To run the XBOW collector in the cctv-monitor
Docker Compose stack, configure the XBOW variables in `cctv-monitor/.env` and
start the optional profile:

```powershell
docker compose --profile xbow up --build authorized-port-scanner
```

## Splunk HEC configuration

Set these variables to ship NodeZero attack-path metadata to Splunk:

| Variable | Description |
| --- | --- |
| `SPLUNK_HEC_URL` | Splunk HEC URL, such as `https://your-splunk-instance:8088/services/collector` |
| `SPLUNK_HEC_TOKEN` | Token created in Splunk Web under **Settings > Data Inputs > HTTP Event Collector** |

Keep the HEC token private and do not commit it to the repository.
The default event flow, NodeZero-to-Splunk mode, and carving mode require a
configured real token; empty, whitespace-only, and placeholder tokens are
rejected. Splunk URLs must use HTTPS, except HTTP URLs on loopback for local
testing. The example token below is a placeholder and must be replaced.

For other PowerShell workflows, set the HEC URL and token in the current session.
Replace the example host and token with your Splunk instance and HEC token:

```powershell
$env:SPLUNK_HEC_URL = "https://your-splunk-host:8088"
$env:SPLUNK_HEC_TOKEN = "replace-with-your-hec-token"
```

The collector path `/services/collector` is added automatically when it is
omitted. These environment values apply only to the current PowerShell session.

To send NodeZero attack-path metadata, set the URL and run the secure launcher
from the repository root. It prompts for the NodeZero API key and, unless the
token is already set in the environment, the HEC token as secure strings. It
restores or removes the temporary API-key and token environment values when it
finishes:

```powershell
$env:SPLUNK_HEC_URL = "https://your-splunk-instance:8088/services/collector"
.\nodezero-to-splunk.ps1
```

NodeZero HEC events use `source="authorized-port-scanner"` and
`sourcetype="_json"`. Search for them with:

```spl
index=* source="authorized-port-scanner"
```

## XDR forwarding

Set both `XDR_ENDPOINT_URL` and `XDR_API_KEY` to enable optional XDR forwarding.
The endpoint must use HTTPS except for loopback tests, and the API key is sent
as a bearer token. When configured, the default `SECURITY_SCAN_EVENT` and
NodeZero attack-path metadata are forwarded to XDR alongside existing
destinations. If either variable is set without the other, forwarding reports
a configuration error.

## Local tracking endpoint

Run `go run main.go nodezero.go splunk_ship.go xbow.go tracking.go -tracking-server`
to start opt-in local endpoints. `/track` logs the direct peer IP address and
ignores `X-Forwarded-For`; `/location-example` returns the supplied static
Lagos, Nigeria geolocation sample and does not look up or enrich the requesting
IP. The listener is bound to loopback and is not exposed to other machines by
default.
