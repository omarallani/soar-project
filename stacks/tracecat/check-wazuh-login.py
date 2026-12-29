"""Logs in to the Wazuh API with the password saved in Tracecat, as workflow 3 does.

Run by lab.sh inside the tc-executor container, which executes the workflow steps.
"""
import asyncio
import os

import httpx
from sqlmodel import select

from tracecat.db.engine import get_async_session_context_manager
from tracecat.db.schemas import Secret
from tracecat.secrets.encryption import decrypt_keyvalues


async def main():
    async with get_async_session_context_manager() as session:
        saved = (await session.exec(select(Secret).where(Secret.name == "wazuh"))).first()
    if saved is None:
        raise SystemExit("FAIL: there is no secret named wazuh")
    keys = {k.key: k.value.get_secret_value() for k in decrypt_keyvalues(
        saved.encrypted_keys, key=os.environ["TRACECAT__DB_ENCRYPTION_KEY"])}
    url = os.environ.get("LAB_WAZUH_URL", "https://wazuh.manager:55000") + "/security/user/authenticate"
    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        r = await client.post(url, auth=("wazuh-wui", keys.get("password", "")))
    if r.status_code != 200:
        raise SystemExit(f"FAIL: Wazuh refused the login (HTTP {r.status_code}): {r.text[:200]}")
    print("PASS: Tracecat can log in to the Wazuh API with the saved secret")


asyncio.run(main())
