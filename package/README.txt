CrowdStrike Quick Scan Pro Add-on for Splunk
============================================

Collects CrowdStrike Falcon Quick Scan Pro scan results through the Falcon API and
writes them to Splunk as JSON events (sourcetype crowdstrike:quickscanpro:result).

Install
-------
Install on the instance that will run the inputs (usually a heavy forwarder or IDM),
and on search heads for search-time JSON extraction (no inputs there).
Run each input on ONE node only.

Configure
---------
1. Falcon console: create an API client with scope "Quick Scan Pro: Read".
2. Splunk: Apps > CrowdStrike Quick Scan Pro Add-on > Configuration > Identities > Add
   - Identity name, Client ID, Client secret (stored encrypted), API URL (pick your cloud).
   You can add several identities (e.g. one per Falcon tenant/CID).
3. Optional: Configuration > Proxy (HTTP proxy) and Logging (log level).
4. Inputs > Create New Input:
   - Input name, Identity, Index (must already exist), Execution schedule.
   - First run: how far back the very first run goes (default: same as the schedule).
   - Time field: updated_timestamp (default) or created_timestamp.
   - Additional FQL filter: optional, e.g. status:'done'

How collection follows the schedule
-----------------------------------
- Every run collects everything from where the previous run stopped up to now
  (minus 60 s for API write latency), with a 5-minute overlap that is de-duplicated.
- The window is queried in slices the size of the schedule (max 1 hour per slice).
  Slices with more than 10,000 results are split automatically (API offset limit).
- The checkpoint is saved after every slice, so a failed run resumes, not restarts.
- If the input was disabled for a while, the next run catches up the whole gap.
- Event _time = scan.updated_timestamp (or scan.created_timestamp) from the result.

Troubleshooting
---------------
  index=_internal source=*ta-crowdstrike-quickscanpro_*.log
Errors such as "Token request failed: HTTP 401 invalid client ID/secret" or
"HTTP 308 wrong API URL/cloud" are logged there.

Checkpoints: $SPLUNK_HOME/var/lib/splunk/modinputs/crowdstrike_quickscanpro/qsp_<input>.json
Delete an input's checkpoint file to re-collect its first-run lookback.
