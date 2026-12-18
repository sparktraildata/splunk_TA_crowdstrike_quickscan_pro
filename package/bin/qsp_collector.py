"""
CrowdStrike Falcon Quick Scan Pro collector (no Splunk dependencies - stdlib only).

Collection model per run:
  window_start = previous checkpoint - overlap   (first run: now - initial lookback)
  window_end   = now - lag
  The window is walked in slices; each slice is queried with an FQL time filter, paged
  with offset/limit, and recursively split if it holds more results than offset paging
  can reach. IDs are resolved to full results in batches. The checkpoint is saved after
  every slice, so a failed run resumes where it stopped.
"""

import json
import logging
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

FQL_TS_FMT = "%Y-%m-%dT%H:%M:%SZ"

DEFAULTS = {
    "overlap_seconds": 300,          # re-read this much before the checkpoint (deduped)
    "lag_seconds": 60,               # stay this far behind "now" for API write latency
    "max_slice_seconds": 3600,       # longest time slice queried at once
    "max_results_per_slice": 10000,  # offset paging ceiling -> split slice above this
    "page_limit": 5000,              # API max
    "get_batch_size": 100,           # ids per entities call
    "sort": "created_timestamp|asc",
}


# --------------------------------------------------------------------------- helpers
def fmt_ts(dt):
    return dt.astimezone(timezone.utc).strftime(FQL_TS_FMT)


def parse_ts(value):
    """Parse an ISO-8601 timestamp (any fractional precision) into an aware datetime."""
    if not value or not isinstance(value, str):
        return None
    v = value.strip().replace("Z", "+00:00")
    if "." in v:
        head, rest = v.split(".", 1)
        n = 0
        while n < len(rest) and rest[n].isdigit():
            n += 1
        frac, tz = rest[:n], rest[n:]
        v = "{}.{}{}".format(head, (frac + "000000")[:6], tz)
    try:
        dt = datetime.fromisoformat(v)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def scan_field(scan, field):
    """Read a field from a scan result. Timestamps live under the nested "scan" object
    (e.g. scan.updated_timestamp); fall back to the top level just in case."""
    inner = scan.get("scan") if isinstance(scan.get("scan"), dict) else {}
    return inner.get(field) or scan.get(field)


def build_fql(time_field, start, end, extra_filter=""):
    fql = "{f}:>='{s}'+{f}:<'{e}'".format(f=time_field, s=fmt_ts(start), e=fmt_ts(end))
    if extra_filter and extra_filter.strip():
        fql += "+" + extra_filter.strip()
    return fql


# --------------------------------------------------------------------------- checkpoint
class FileCheckpoint(object):
    def __init__(self, directory, name):
        self.path = os.path.join(directory, "qsp_{}.json".format(name))

    def load(self):
        try:
            with open(self.path) as f:
                return json.load(f)
        except (IOError, OSError, ValueError):
            return {}

    def save(self, data):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, self.path)


# --------------------------------------------------------------------------- API client
class FalconClient(object):
    def __init__(self, base_url, client_id, client_secret, logger, proxy_url=None,
                 verify_ssl=True, sort=DEFAULTS["sort"]):
        self.base_url = base_url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.log = logger
        self.sort = sort
        self.token = None
        self.token_expiry = 0
        handlers = [urllib.request.ProxyHandler(
            {"https": proxy_url, "http": proxy_url} if proxy_url else {})]
        ctx = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)

    def authenticate(self):
        body = urllib.parse.urlencode({"client_id": self.client_id,
                                       "client_secret": self.client_secret}).encode()
        req = urllib.request.Request(self.base_url + "/oauth2/token", data=body, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "Accept": "application/json"})
        try:
            with self.opener.open(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            hint = {301: "wrong API URL/cloud", 302: "wrong API URL/cloud", 308: "wrong API URL/cloud",
                    401: "invalid client ID/secret", 403: "client blocked (IP allowlist or scope)"}.get(e.code, "")
            raise RuntimeError("Token request failed: HTTP {} {} {}".format(e.code, hint, detail))
        self.token = data["access_token"]
        self.token_expiry = time.time() + int(data.get("expires_in", 1799)) - 60
        self.log.info("OAuth2 token acquired base_url=%s", self.base_url)

    def get(self, path, params, max_retries=5):
        if not self.token or time.time() >= self.token_expiry:
            self.authenticate()
        url = self.base_url + path + "?" + urllib.parse.urlencode(params, doseq=True)
        for attempt in range(1, max_retries + 1):
            req = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token,
                                                      "Accept": "application/json"})
            try:
                with self.opener.open(req, timeout=120) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:500]
                if e.code == 401 and attempt < max_retries:
                    self.log.warning("HTTP 401, refreshing token")
                    self.authenticate()
                    continue
                if e.code == 429 and attempt < max_retries:
                    retry_at = e.headers.get("X-RateLimit-RetryAfter")
                    wait = max(1, int(retry_at) - int(time.time())) if retry_at else 2 ** attempt
                    self.log.warning("HTTP 429 rate limited, waiting %ss", wait)
                    time.sleep(min(wait, 120))
                    continue
                if e.code >= 500 and attempt < max_retries:
                    self.log.warning("HTTP %s, retrying (attempt %s)", e.code, attempt)
                    time.sleep(2 ** attempt)
                    continue
                raise RuntimeError("HTTP {} on {}: {}".format(e.code, path, detail))
            except urllib.error.URLError as e:
                if attempt < max_retries:
                    self.log.warning("Network error %r, retrying (attempt %s)", e, attempt)
                    time.sleep(2 ** attempt)
                    continue
                raise
        raise RuntimeError("Exhausted retries for " + path)

    def query_scan_ids(self, fql, limit, offset):
        params = {"filter": fql, "limit": limit, "offset": offset}
        if self.sort:
            params["sort"] = self.sort
        return self.get("/quickscanpro/queries/scans/v1", params)

    def get_scan_results(self, ids):
        return self.get("/quickscanpro/entities/scans/v1", {"ids": ids})


# --------------------------------------------------------------------------- collector
class Collector(object):
    def __init__(self, client, checkpoint, logger, time_field="updated_timestamp",
                 extra_filter="", settings=None):
        self.client = client
        self.cp = checkpoint
        self.log = logger
        self.time_field = time_field or "updated_timestamp"
        self.extra_filter = extra_filter or ""
        self.s = dict(DEFAULTS)
        self.s.update(settings or {})
        self.client.sort = self.s["sort"]

    def _collect_ids(self, start, end):
        fql = build_fql(self.time_field, start, end, self.extra_filter)
        first = self.client.query_scan_ids(fql, self.s["page_limit"], 0)
        total = int((first.get("meta") or {}).get("pagination", {}).get("total", 0) or 0)

        if total > self.s["max_results_per_slice"] and (end - start) > timedelta(seconds=2):
            mid = start + (end - start) / 2
            self.log.info("Splitting window total=%s start=%s end=%s", total, fmt_ts(start), fmt_ts(end))
            return self._collect_ids(start, mid) + self._collect_ids(mid, end)

        ids = list(first.get("resources") or [])
        offset = len(ids)
        while offset < total:
            page = self.client.query_scan_ids(fql, self.s["page_limit"], offset)
            batch = page.get("resources") or []
            if not batch:
                break
            ids.extend(batch)
            offset += len(batch)
        return ids

    def run(self, interval_seconds, initial_lookback_seconds, write_event, now=None):
        """Collect everything since the last run. write_event(scan_dict, epoch_time) is called
        once per new/changed scan result. Returns the number of events written."""
        now = now or datetime.now(timezone.utc)
        state = self.cp.load()
        window_end = now - timedelta(seconds=self.s["lag_seconds"])

        if state.get("last_end") and parse_ts(state["last_end"]):
            window_start = parse_ts(state["last_end"]) - timedelta(seconds=self.s["overlap_seconds"])
            mode = "incremental"
        else:
            window_start = now - timedelta(seconds=initial_lookback_seconds or interval_seconds)
            mode = "initial"

        if window_start >= window_end:
            self.log.info("Nothing to collect yet (window not open)")
            return 0

        self.log.info("Collection window mode=%s start=%s end=%s schedule=%ss",
                      mode, fmt_ts(window_start), fmt_ts(window_end), interval_seconds)

        seen = set(state.get("recent_keys", []))   # keys emitted in the previous overlap
        key_times = {}                               # key -> datetime, for this run
        overlap = timedelta(seconds=self.s["overlap_seconds"])
        written = 0

        # Slice size follows the schedule (a 5-min schedule queries 5-min slices, a daily
        # schedule hour-long slices); large slices are split automatically anyway.
        slice_len = timedelta(seconds=max(60, min(interval_seconds, self.s["max_slice_seconds"])))
        s_start = window_start
        while s_start < window_end:
            s_end = min(s_start + slice_len, window_end)
            ids = list(dict.fromkeys(self._collect_ids(s_start, s_end)))
            bs = self.s["get_batch_size"]
            for i in range(0, len(ids), bs):
                resp = self.client.get_scan_results(ids[i:i + bs])
                for err in resp.get("errors") or []:
                    self.log.warning("Entity error: %r", err)
                for scan in resp.get("resources") or []:
                    ts_val = scan_field(scan, self.time_field) or scan_field(scan, "created_timestamp")
                    key = "{}|{}".format(scan.get("id"), ts_val)
                    ts = parse_ts(ts_val)
                    key_times[key] = ts or now
                    if key in seen:
                        continue
                    seen.add(key)
                    write_event(scan, ts.timestamp() if ts else time.time())
                    written += 1
            # checkpoint after each slice
            floor = s_end - overlap
            self.cp.save({"last_end": fmt_ts(s_end),
                          "recent_keys": sorted(k for k, t in key_times.items() if t >= floor),
                          "updated": fmt_ts(datetime.now(timezone.utc))})
            s_start = s_end

        return written
