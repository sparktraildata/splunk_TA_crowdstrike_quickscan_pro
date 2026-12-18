# CrowdStrike Quick Scan Pro Add-on for Splunk

Splunk add-on that collects **CrowdStrike Falcon Quick Scan Pro** scan results through the Falcon API and indexes them as JSON events (`sourcetype = crowdstrike:quickscanpro:result`).

- **Identities**: configure one or more Falcon API clients (client ID, client secret stored encrypted, API URL per cloud).
- **Inputs**: name, identity, destination index and execution schedule per input.
- **Incremental collection**: each run collects everything since the previous run (checkpointed, de-duplicated), so the window follows the schedule automatically.
- Event `_time` is the scan's `scan.updated_timestamp`.

Built with Splunk's [UCC framework](https://splunk.github.io/addonfactory-ucc-generator/). Bundled libraries are pinned to versions compatible with Splunk 9.x (Python 3.9).

## Download

Download the installable package: **[dist/TA-crowdstrike-quickscanpro-1.0.1.tar.gz](dist/TA-crowdstrike-quickscanpro-1.0.1.tar.gz)** (on that page, click **Download raw file**).

The rest of this repository is the source project and is not directly installable; see **Build from source**.

## Install

| Node | Install? | Notes |
|---|---|---|
| Heavy forwarder / IDM | Yes | Runs the inputs. Needs outbound HTTPS to your Falcon API URL. |
| Search heads | Yes | Search-time JSON extraction only. Don't create inputs here. |
| Indexers | No | No index-time settings. |

Install via **Apps > Manage Apps > Install app from file**, then restart Splunk.

## Configure

1. In the Falcon console, create an API client with the **Quick Scan Pro: Read** scope.
2. Create the destination index on your indexers (and define it on the forwarder if you want it listed in the Index dropdown).
3. **Configuration > Identities > Add**: identity name, client ID, client secret, API URL (US-1, US-2, EU-1, US-GOV-1 or custom).
4. Optional: **Configuration > Proxy** (HTTP proxies) and **Logging**.
5. **Inputs > Create New Input**: input name, identity, index, execution schedule.
   Optional: first-run lookback, time field (`updated_timestamp` / `created_timestamp`), additional FQL filter (e.g. `status:'done'`).

Run each input on **one** node only.

### How collection works

- Window = previous run's end minus a 5-minute overlap → now minus 60 s. First run uses the configured lookback.
- Windows are queried in slices the length of the schedule (max 1 hour); slices with more than 10,000 results are split automatically (API offset limit).
- Checkpoint saved after every slice: `$SPLUNK_HOME/var/lib/splunk/modinputs/crowdstrike_quickscanpro/qsp_<input>.json`.
- De-duplication key: scan `id` + `updated_timestamp`, so a scan that is updated later is indexed again.

### Verify / troubleshoot

```
index=<your index> sourcetype=crowdstrike:quickscanpro:result
| stats count by result.verdict, result.file_type_short

index=_internal source=*ta-crowdstrike-quickscanpro_*.log (ERROR OR "Collection window")
```

## Test the API without Splunk

`tools/quickscan.sh` gets a token, lists scan IDs from the last 24 hours and prints one full result. Works on Linux, WSL and Git Bash; no `jq` required.

```bash
export BASE=https://api.us-2.crowdstrike.com
export FALCON_CLIENT_ID=<client id>
bash tools/quickscan.sh      # prompts for the client secret
```

## Build from source

```bash
pip install splunk-add-on-ucc-framework
ucc-gen build --source package --ta-version <version>
ucc-gen package --path output/TA-crowdstrike-quickscanpro
```

`globalConfig.json` defines the Configuration and Inputs pages; collection logic is in `package/bin/qsp_collector.py`.

## Disclaimer

Not affiliated with or supported by CrowdStrike or Splunk.
