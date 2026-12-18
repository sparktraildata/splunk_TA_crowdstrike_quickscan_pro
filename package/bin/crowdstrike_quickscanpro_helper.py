import json
import logging
import urllib.parse

import import_declare_test  # noqa: F401  (sets up the bundled lib path)
from solnlib import conf_manager, log
from splunklib import modularinput as smi

from qsp_collector import Collector, FalconClient, FileCheckpoint

ADDON_NAME = "TA-crowdstrike-quickscanpro"
ACCOUNT_CONF = "ta_crowdstrike_quickscanpro_account"
SETTINGS_CONF = "ta_crowdstrike_quickscanpro_settings"
SOURCETYPE = "crowdstrike:quickscanpro:result"


def logger_for_input(input_name: str) -> logging.Logger:
    return log.Logs().get_logger(f"{ADDON_NAME.lower()}_{input_name}")


def get_identity(session_key: str, identity_name: str) -> dict:
    cfm = conf_manager.ConfManager(
        session_key,
        ADDON_NAME,
        realm=f"__REST_CREDENTIAL__#{ADDON_NAME}#configs/conf-{ACCOUNT_CONF}",
    )
    identity = cfm.get_conf(ACCOUNT_CONF).get(identity_name)
    if not identity:
        raise ValueError(f"Identity '{identity_name}' not found. Check Configuration > Identities.")
    return identity


def get_proxy_url(session_key: str, logger: logging.Logger):
    """Build a proxy URL from Configuration > Proxy (HTTP proxies only)."""
    try:
        cfm = conf_manager.ConfManager(
            session_key,
            ADDON_NAME,
            realm=f"__REST_CREDENTIAL__#{ADDON_NAME}#configs/conf-{SETTINGS_CONF}",
        )
        proxy = cfm.get_conf(SETTINGS_CONF).get("proxy") or {}
    except Exception:  # settings conf may not exist until saved once
        return None
    if str(proxy.get("proxy_enabled", "0")).lower() not in ("1", "true"):
        return None
    if not proxy.get("proxy_url"):
        return None
    ptype = (proxy.get("proxy_type") or "http").lower()
    if ptype != "http":
        logger.warning("Proxy type %s is not supported; only HTTP proxies are used. Proxy ignored.", ptype)
        return None
    auth = ""
    if proxy.get("proxy_username"):
        auth = "{}:{}@".format(urllib.parse.quote(proxy["proxy_username"], safe=""),
                               urllib.parse.quote(proxy.get("proxy_password") or "", safe=""))
    port = f":{proxy['proxy_port']}" if proxy.get("proxy_port") else ""
    return f"http://{auth}{proxy['proxy_url']}{port}"


def validate_input(definition: smi.ValidationDefinition):
    params = definition.parameters
    interval = str(params.get("interval", "")).strip()
    if not interval.isdigit() or int(interval) < 60:
        raise ValueError("Execution schedule must be a number of seconds, 60 or more.")
    lookback = str(params.get("initial_lookback") or "schedule").strip()
    if lookback != "schedule" and not lookback.isdigit():
        raise ValueError("First-run lookback must be 'schedule' or a number of seconds.")


def stream_events(inputs: smi.InputDefinition, event_writer: smi.EventWriter):
    for input_name, input_item in inputs.inputs.items():
        normalized_input_name = input_name.split("/")[-1]
        logger = logger_for_input(normalized_input_name)
        try:
            session_key = inputs.metadata["session_key"]
            log_level = conf_manager.get_log_level(
                logger=logger,
                session_key=session_key,
                app_name=ADDON_NAME,
                conf_name=SETTINGS_CONF,
            )
            logger.setLevel(log_level)
            log.modular_input_start(logger, normalized_input_name)

            identity_name = input_item.get("account")
            identity = get_identity(session_key, identity_name)
            index = input_item.get("index")
            interval = int(input_item.get("interval") or 300)
            lookback_raw = (input_item.get("initial_lookback") or "schedule").strip()
            initial_lookback = interval if lookback_raw == "schedule" else int(lookback_raw)

            client = FalconClient(
                base_url=identity.get("base_url") or "https://api.crowdstrike.com",
                client_id=identity.get("client_id"),
                client_secret=identity.get("client_secret"),
                logger=logger,
                proxy_url=get_proxy_url(session_key, logger),
            )
            checkpoint = FileCheckpoint(inputs.metadata["checkpoint_dir"], normalized_input_name)
            collector = Collector(
                client,
                checkpoint,
                logger,
                time_field=input_item.get("time_field") or "updated_timestamp",
                extra_filter=input_item.get("fql_filter") or "",
            )

            def write(scan, epoch):
                event_writer.write_event(
                    smi.Event(
                        data=json.dumps(scan, ensure_ascii=False, default=str, separators=(",", ":")),
                        time="%.3f" % epoch,
                        index=index,
                        sourcetype=SOURCETYPE,
                        source=f"crowdstrike_quickscanpro://{normalized_input_name}",
                    )
                )

            count = collector.run(interval, initial_lookback, write)
            log.events_ingested(
                logger,
                input_name,
                SOURCETYPE,
                count,
                index,
                account=identity_name,
            )
            log.modular_input_end(logger, normalized_input_name)
        except Exception as e:
            log.log_exception(
                logger, e, "QuickScanProCollectionError",
                msg_before="Exception raised while collecting Quick Scan Pro results: ",
            )
